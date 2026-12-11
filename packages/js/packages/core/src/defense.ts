/**
 * Shared Phinehas Request Evaluation Engine
 * Centralizes allowlist/whitelist precedence, BanStore, Global Feed, and Trap evaluation.
 */

import { ConsoleClient } from './console.ts';
import { ThreatEvaluator } from './evaluator.ts';
import { isIpAllowed, normalizeIp } from './ip.ts';
import { PhinehasLogger } from './logger.ts';
import { normalizePath } from './normalizer.ts';
import { MemoryStore, RedisStore } from './store/index.ts';
import type {
  BanAction,
  BanStore,
  IngestBatchResponse,
  PhinehasOptions,
  RuleMatched,
  SdkSyncResponse,
  StrikeEvent,
  VerdictSource,
  VerifyKeyResponse
} from './types.ts';

export interface DefenseEngineConfig {
  options?: PhinehasOptions;
  defaultAction?: BanAction;
  defaultAllowList?: string[];
  sdkIdentifier?: string;
}

export interface RequestCheckInput {
  ip: string;
  path: string;
  method?: string;
  headers?: Record<string, string>;
}

export interface DefenseDecision {
  isBlocked: boolean;
  action: BanAction;
  ruleMatched?: RuleMatched;
  source?: VerdictSource;
  normalizedPath: string;
}

export class PhinehasDefenseEngine {
  private readonly evaluator: ThreatEvaluator;
  private readonly logger: PhinehasLogger;
  private readonly store: BanStore;
  private readonly storeDriverName: string;
  private readonly localAction: BanAction;
  private readonly explicitAction: boolean;
  private readonly localAllowList: string[];
  private readonly banTtl: number | null;
  private readonly explicitBanTtl: boolean;
  private readonly explicitExcludeDefaults: boolean;
  private readonly consoleClient: ConsoleClient | null;

  constructor(config: DefenseEngineConfig = {}) {
    const opts = config.options;
    this.evaluator = new ThreatEvaluator(opts?.honeypots);
    this.logger = new PhinehasLogger(opts?.logging);
    this.explicitAction = opts?.action !== undefined;
    this.localAction = opts?.action ?? config.defaultAction ?? 'terminate';
    this.localAllowList = opts?.allowList ?? config.defaultAllowList ?? [];
    this.explicitBanTtl = opts?.storage?.ttl !== undefined;
    this.banTtl = opts?.storage?.ttl !== undefined ? opts.storage.ttl : 3600;
    this.explicitExcludeDefaults = opts?.honeypots?.excludeDefaults !== undefined;

    this.storeDriverName = opts?.storage?.driver ?? 'memory';
    if (opts?.storage?.driver === 'redis' && opts.storage.client) {
      this.store = new RedisStore({
        client: opts.storage.client,
        keyPrefix: opts.storage.keyPrefix,
        defaultTtlSeconds: this.banTtl
      });
    } else {
      this.store = new MemoryStore({ defaultTtlSeconds: this.banTtl });
    }

    if (opts?.console?.apiKey && opts.console.apiKey.trim().length > 0) {
      this.consoleClient = new ConsoleClient({
        options: opts.console,
        sdkIdentifier: config.sdkIdentifier
      });
      this.consoleClient.start();
    } else {
      this.consoleClient = null;
    }
  }

  private effectiveAction(): BanAction {
    if (this.explicitAction || !this.consoleClient?.state.hasSynced) {
      return this.localAction;
    }
    return this.consoleClient.state.settings.default_action || this.localAction;
  }

  private effectiveBanTtl(): number | null {
    if (this.explicitBanTtl || !this.consoleClient?.state.hasSynced) {
      return this.banTtl;
    }
    const remote = this.consoleClient.state.settings.ban_duration_seconds;
    return remote > 0 ? remote : this.banTtl;
  }

  private emitStrike(params: {
    ip: string;
    path: string;
    normalizedPath: string;
    method: string;
    headers: Record<string, string>;
    ruleMatched: RuleMatched;
    source: VerdictSource;
    action: BanAction;
    ttl: number | null;
    sendToConsole: boolean;
    isRepeatBlock?: boolean;
  }): void {
    const strike: StrikeEvent = {
      ip: params.ip,
      path: params.path,
      normalizedPath: params.normalizedPath,
      method: params.method,
      headers: params.headers,
      ruleMatched: params.ruleMatched,
      source: params.source,
      timestamp: new Date().toISOString()
    };

    this.logger.logStrike({
      strike,
      actionTaken: params.action,
      banStoreName: this.storeDriverName,
      banTtlSeconds: params.ttl,
      userAgent: params.headers['user-agent'],
      host: params.headers.host
    });

    if (params.sendToConsole && this.consoleClient) {
      const payload = {
        strike,
        actionTaken: params.action,
        banStoreName: this.storeDriverName,
        banTtlSeconds: params.ttl,
        userAgent: params.headers['user-agent'],
        host: params.headers.host
      };
      if (params.isRepeatBlock) {
        this.consoleClient.enqueueRepeatBlock(payload);
      } else {
        this.consoleClient.enqueueStrike(payload);
      }
    }
  }

  /**
   * Executes the canonical 4-step defense evaluation order with fail-open safety.
   */
  public async evaluateRequest(input: RequestCheckInput): Promise<DefenseDecision> {
    const action = this.effectiveAction();
    const ttl = this.effectiveBanTtl();
    const normalizedIp = normalizeIp(input.ip);
    const headers = input.headers ?? {};
    const method = input.method || 'GET';

    // 1. Local allowList U Synced project whitelist ALWAYS wins
    if (isIpAllowed(normalizedIp, this.localAllowList)) {
      return { isBlocked: false, action, normalizedPath: input.path };
    }
    if (
      this.consoleClient?.state.hasSynced &&
      isIpAllowed(normalizedIp, this.consoleClient.state.settings.whitelist)
    ) {
      return { isBlocked: false, action, normalizedPath: input.path };
    }

    // 2. Local BanStore check
    const isBanned = await this.store.isBanned(normalizedIp);
    if (isBanned) {
      const normalizedPath = normalizePath(input.path);
      this.emitStrike({
        ip: normalizedIp,
        path: input.path,
        normalizedPath,
        method,
        headers,
        ruleMatched: 'explicit_trap',
        source: 'local_rule',
        action,
        ttl,
        sendToConsole: true,
        isRepeatBlock: true
      });
      return {
        isBlocked: true,
        action,
        ruleMatched: 'explicit_trap',
        source: 'local_rule',
        normalizedPath
      };
    }

    // 3. Synced Global Threat IP Feed check
    if (
      this.consoleClient?.state.hasSynced &&
      this.consoleClient.state.settings.global_feed_enabled &&
      !this.consoleClient.state.globalFeedPaused &&
      this.consoleClient.state.globalIps.has(normalizedIp)
    ) {
      await this.store.ban(normalizedIp, ttl);
      this.emitStrike({
        ip: normalizedIp,
        path: input.path,
        normalizedPath: input.path,
        method,
        headers,
        ruleMatched: 'global_feed',
        source: 'global_feed',
        action,
        ttl,
        sendToConsole: true
      });
      return {
        isBlocked: true,
        action,
        ruleMatched: 'global_feed',
        source: 'global_feed',
        normalizedPath: input.path
      };
    }

    // 4. Local + Synced Honeypot Traps
    const syncedCustomTraps = this.consoleClient?.state.hasSynced
      ? this.consoleClient.state.settings.custom_traps
      : undefined;
    const excludeDefaultsOverride =
      !this.explicitExcludeDefaults && this.consoleClient?.state.hasSynced
        ? this.consoleClient.state.settings.exclude_default_traps
        : undefined;

    const evalRes = this.evaluator.evaluate(
      input.path,
      syncedCustomTraps,
      excludeDefaultsOverride
    );

    if (evalRes.isBlocked && evalRes.ruleMatched) {
      await this.store.ban(normalizedIp, ttl);
      this.emitStrike({
        ip: normalizedIp,
        path: input.path,
        normalizedPath: evalRes.normalizedPath,
        method,
        headers,
        ruleMatched: evalRes.ruleMatched,
        source: 'local_rule',
        action,
        ttl,
        sendToConsole: true
      });
      return {
        isBlocked: true,
        action,
        ruleMatched: evalRes.ruleMatched,
        source: 'local_rule',
        normalizedPath: evalRes.normalizedPath
      };
    }

    return {
      isBlocked: false,
      action,
      normalizedPath: evalRes.normalizedPath
    };
  }

  public async verify(projectIdOverride?: string): Promise<VerifyKeyResponse> {
    if (!this.consoleClient) {
      throw new Error('Phinehas verify() requires console.apiKey to be configured.');
    }
    return this.consoleClient.verify(projectIdOverride);
  }

  public async sync(): Promise<SdkSyncResponse | null> {
    if (!this.consoleClient) return null;
    return this.consoleClient.syncOnce();
  }

  public async flush(): Promise<IngestBatchResponse | null> {
    if (!this.consoleClient) return null;
    return this.consoleClient.flush();
  }

  public async close(): Promise<void> {
    if (this.consoleClient) {
      await this.consoleClient.close();
    }
    if (typeof this.store.close === 'function') {
      await this.store.close();
    }
  }
}
