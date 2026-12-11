/**
 * Phinehas Console & Ingestion Engine Client
 * Non-blocking strike telemetry batching, API key verification, and rule/feed ETag sync.
 */

import { normalizeIp } from './ip.ts';
import type {
  BanAction,
  ConsoleOptions,
  IncomingStrikeEvent,
  IngestBatchResponse,
  SdkSyncResponse,
  StrikeEvent,
  SyncedProjectSettings,
  VerifyKeyResponse
} from './types.ts';

const DEFAULT_ENDPOINT = 'https://ingest.phinehas.dev';
const MAX_SERVER_BATCH_SIZE = 100;

export interface SyncState {
  hasSynced: boolean;
  etag?: string;
  configVersion: number;
  settings: SyncedProjectSettings;
  globalIps: Set<string>;
  globalFeedPaused: boolean;
}

export interface ConsoleClientConfig {
  options: ConsoleOptions;
  sdkIdentifier?: string;
}

function defaultEnvironment(): string {
  if (typeof process !== 'undefined' && process.env && process.env.NODE_ENV) {
    return process.env.NODE_ENV;
  }
  return 'production';
}

function generateEventId(): string {
  if (typeof globalThis.crypto?.randomUUID === 'function') {
    return globalThis.crypto.randomUUID();
  }
  return `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 12)}`;
}

function unrefTimer(handle: ReturnType<typeof setInterval> | ReturnType<typeof setTimeout>): void {
  if (typeof handle === 'object' && handle !== null && 'unref' in handle) {
    const maybeTimer = handle as { unref?: () => void };
    maybeTimer.unref?.();
  }
}

export class ConsoleClient {
  public readonly apiKey: string;
  private readonly projectId?: string;
  private readonly service: string;
  private readonly environment: string;
  private readonly endpoint: string;
  private readonly sdkIdentifier: string;
  private readonly syncGlobalFeed: boolean;
  private readonly syncSettings: boolean;
  private readonly syncIntervalMs: number;
  private readonly batchSize: number;
  private readonly flushIntervalMs: number;
  private readonly maxQueueSize: number;
  private readonly verifyOnStart: boolean;
  private readonly onSyncError?: (err: Error) => void;
  private readonly fetchImpl: typeof fetch;

  private readonly queue: IncomingStrikeEvent[] = [];
  private readonly repeatBuffer = new Map<string, IncomingStrikeEvent>();
  private flushTimer: ReturnType<typeof setInterval> | null = null;
  private syncTimer: ReturnType<typeof setTimeout> | null = null;
  private inFlightFlush: Promise<IngestBatchResponse | null> | null = null;
  private inFlightSync: Promise<SdkSyncResponse | null> | null = null;
  private closed = false;

  public state: SyncState = {
    hasSynced: false,
    configVersion: 0,
    settings: {
      whitelist: [],
      custom_traps: [],
      exclude_default_traps: false,
      default_action: 'terminate',
      ban_duration_seconds: 3600,
      global_feed_enabled: true
    },
    globalIps: new Set<string>(),
    globalFeedPaused: false
  };

  constructor(config: ConsoleClientConfig) {
    const opts = config.options;
    if (!opts.apiKey || !opts.apiKey.trim()) {
      throw new Error('ConsoleClient requires console.apiKey.');
    }

    this.apiKey = opts.apiKey.trim();
    this.projectId = opts.projectId?.trim() || undefined;
    this.service = opts.service?.trim() || 'default';
    this.environment = opts.environment?.trim() || defaultEnvironment();
    this.endpoint = (opts.endpoint?.trim() || DEFAULT_ENDPOINT).replace(/\/+$/, '');
    this.sdkIdentifier = config.sdkIdentifier || '@phinehas/core@1.0.0';
    this.syncGlobalFeed = opts.syncGlobalFeed ?? true;
    this.syncSettings = opts.syncSettings ?? true;
    this.syncIntervalMs = Math.max(1_000, opts.syncIntervalMs ?? 60_000);
    this.batchSize = Math.min(MAX_SERVER_BATCH_SIZE, Math.max(1, opts.batchSize ?? 50));
    this.flushIntervalMs = Math.max(100, opts.flushIntervalMs ?? 2_000);
    this.maxQueueSize = Math.max(1, opts.maxQueueSize ?? 1_000);
    this.verifyOnStart = opts.verifyOnStart ?? false;
    this.onSyncError = opts.onSyncError;
    this.fetchImpl = opts.fetchImpl ?? globalThis.fetch.bind(globalThis);
  }

  private reportError(err: unknown): void {
    if (!this.onSyncError) return;
    try {
      this.onSyncError(err instanceof Error ? err : new Error(String(err)));
    } catch {
      // Never propagate user callback failures
    }
  }

  private authHeaders(extra?: Record<string, string>): Record<string, string> {
    const headers: Record<string, string> = {
      Authorization: `Bearer ${this.apiKey}`,
      ...(extra ?? {})
    };
    if (this.projectId) {
      headers['X-Phinehas-Project-Id'] = this.projectId;
    }
    return headers;
  }

  /**
   * Starts non-blocking background flush and sync loops.
   */
  public start(): void {
    if (this.closed || this.flushTimer !== null) return;

    this.flushTimer = setInterval(() => {
      void this.flush();
    }, this.flushIntervalMs);
    unrefTimer(this.flushTimer);

    if (this.verifyOnStart) {
      void this.verify().catch((err) => this.reportError(err));
    }

    if (this.syncGlobalFeed || this.syncSettings) {
      void this.syncOnce().finally(() => {
        this.scheduleNextSync();
      });
    }
  }

  private scheduleNextSync(delayMs?: number): void {
    if (this.closed || (!this.syncGlobalFeed && !this.syncSettings)) return;
    if (this.syncTimer !== null) {
      clearTimeout(this.syncTimer);
    }
    const waitMs = Math.max(1_000, delayMs ?? this.syncIntervalMs);
    this.syncTimer = setTimeout(() => {
      void this.syncOnce().finally(() => {
        this.scheduleNextSync();
      });
    }, waitMs);
    unrefTimer(this.syncTimer);
  }

  /**
   * Validates the configured API key against POST /v1/ingest/verify.
   */
  public async verify(projectIdOverride?: string): Promise<VerifyKeyResponse> {
    const targetProject = projectIdOverride?.trim() || this.projectId;
    const response = await this.fetchImpl(`${this.endpoint}/v1/ingest/verify`, {
      method: 'POST',
      headers: this.authHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify(targetProject ? { project_id: targetProject } : {})
    });

    if (!response.ok) {
      const text = await response.text().catch(() => '');
      throw new Error(`Phinehas verify failed (${response.status}): ${text || response.statusText}`);
    }

    return (await response.json()) as VerifyKeyResponse;
  }

  /**
   * Polls GET /v1/sdk/sync with If-None-Match ETag caching. Never throws on transient failure.
   */
  public syncOnce(): Promise<SdkSyncResponse | null> {
    if (this.closed) return Promise.resolve(null);
    if (this.inFlightSync !== null) {
      return this.inFlightSync;
    }

    this.inFlightSync = (async () => {
      try {
        const headers = this.authHeaders();
        if (this.state.etag) {
          headers['If-None-Match'] = this.state.etag;
        }

        const response = await this.fetchImpl(`${this.endpoint}/v1/sdk/sync`, {
          method: 'GET',
          headers
        });

        if (response.status === 304) {
          this.state.hasSynced = true;
          return null;
        }

        if (!response.ok) {
          const text = await response.text().catch(() => '');
          this.reportError(
            new Error(
              `Phinehas sdk/sync failed (${response.status}): ${text || response.statusText}`
            )
          );
          return null;
        }

        const payload = (await response.json()) as SdkSyncResponse;
        const nextEtag = response.headers?.get?.('etag') || payload.etag;

        this.state = {
          hasSynced: true,
          etag: nextEtag || this.state.etag,
          configVersion: payload.config_version ?? this.state.configVersion,
          settings: this.syncSettings
            ? {
                whitelist: payload.settings?.whitelist ?? [],
                custom_traps: payload.settings?.custom_traps ?? [],
                exclude_default_traps: Boolean(payload.settings?.exclude_default_traps),
                default_action: payload.settings?.default_action ?? 'terminate',
                ban_duration_seconds: payload.settings?.ban_duration_seconds ?? 3600,
                global_feed_enabled: payload.settings?.global_feed_enabled ?? true
              }
            : this.state.settings,
          globalIps: this.syncGlobalFeed
            ? new Set((payload.global_ips ?? []).map((ip) => normalizeIp(ip)))
            : new Set<string>(),
          globalFeedPaused: Boolean(payload.global_feed_paused)
        };

        return payload;
      } catch (err) {
        this.reportError(err);
        return null;
      } finally {
        this.inFlightSync = null;
      }
    })();

    return this.inFlightSync;
  }

  /**
   * Non-blocking ring-buffer strike enqueue (drops oldest event if buffer is at capacity).
   */
  public enqueueStrike(params: {
    strike: StrikeEvent;
    actionTaken: BanAction;
    banStoreName: string;
    banTtlSeconds: number | null;
    userAgent?: string;
    host?: string;
  }): void {
    if (this.closed) return;

    const { strike, actionTaken, banStoreName, banTtlSeconds, userAgent, host } = params;
    const ua = userAgent || strike.headers['user-agent'];
    const targetHost = host || strike.headers.host;

    const event: IncomingStrikeEvent = {
      event_id: generateEventId(),
      timestamp: strike.timestamp,
      event: 'PHINEHAS_SPEAR_STRIKE',
      actor: {
        ip: strike.ip,
        ...(ua ? { user_agent: ua } : {})
      },
      target: {
        path: strike.path,
        ...(strike.normalizedPath ? { normalized_path: strike.normalizedPath } : {}),
        method: strike.method,
        ...(targetHost ? { host: targetHost } : {})
      },
      verdict: {
        rule_matched: strike.ruleMatched,
        action_taken: actionTaken,
        ban_store: banStoreName,
        ...(banTtlSeconds && banTtlSeconds > 0 ? { ban_ttl_seconds: banTtlSeconds } : {}),
        source: strike.source ?? (strike.ruleMatched === 'global_feed' ? 'global_feed' : 'local_rule')
      }
    };

    if (this.queue.length >= this.maxQueueSize) {
      this.queue.shift();
    }
    this.queue.push(event);

    if (this.queue.length >= this.batchSize) {
      void this.flush();
    }
  }

  /**
   * Aggregates repeat blocks from already-banned IPs keyed by (ip, normalizedPath, actionTaken)
   * over the current flush window so live streams and quotas reflect every blocked request cleanly.
   */
  public enqueueRepeatBlock(params: {
    strike: StrikeEvent;
    actionTaken: BanAction;
    banStoreName: string;
    banTtlSeconds: number | null;
    userAgent?: string;
    host?: string;
  }): void {
    if (this.closed) return;

    const { strike, actionTaken, banStoreName, banTtlSeconds, userAgent, host } = params;
    const normPath = strike.normalizedPath || strike.path;
    const key = `${strike.ip}|${normPath}|${actionTaken}`;
    const existing = this.repeatBuffer.get(key);

    if (existing) {
      existing.verdict.repeat_count = (existing.verdict.repeat_count ?? 1) + 1;
      existing.timestamp = strike.timestamp;
      if (!existing.actor.user_agent && (userAgent || strike.headers['user-agent'])) {
        existing.actor.user_agent = userAgent || strike.headers['user-agent'];
      }
      if (!existing.target.host && (host || strike.headers.host)) {
        existing.target.host = host || strike.headers.host;
      }
      return;
    }

    if (this.repeatBuffer.size >= this.maxQueueSize) {
      const oldestKey = this.repeatBuffer.keys().next().value;
      if (oldestKey !== undefined) {
        this.repeatBuffer.delete(oldestKey);
      }
    }

    const ua = userAgent || strike.headers['user-agent'];
    const targetHost = host || strike.headers.host;
    this.repeatBuffer.set(key, {
      event_id: generateEventId(),
      timestamp: strike.timestamp,
      event: 'PHINEHAS_REPEAT_BLOCK',
      actor: {
        ip: strike.ip,
        ...(ua ? { user_agent: ua } : {})
      },
      target: {
        path: strike.path,
        ...(strike.normalizedPath ? { normalized_path: strike.normalizedPath } : {}),
        method: strike.method,
        ...(targetHost ? { host: targetHost } : {})
      },
      verdict: {
        rule_matched: strike.ruleMatched,
        action_taken: actionTaken,
        ban_store: banStoreName,
        ...(banTtlSeconds && banTtlSeconds > 0 ? { ban_ttl_seconds: banTtlSeconds } : {}),
        source: strike.source ?? 'local_rule',
        repeat_count: 1
      }
    });
  }

  public get queuedCount(): number {
    return this.queue.length + this.repeatBuffer.size;
  }

  /**
   * Drains up to batchSize queued events (including aggregated repeat blocks) and posts to POST /v1/ingest/strikes.
   */
  public flush(): Promise<IngestBatchResponse | null> {
    if (this.inFlightFlush !== null) {
      return this.inFlightFlush;
    }
    if (this.queue.length === 0 && this.repeatBuffer.size === 0) return Promise.resolve(null);

    const batch = this.queue.splice(0, this.batchSize);
    if (batch.length < this.batchSize && this.repeatBuffer.size > 0) {
      for (const [key, item] of this.repeatBuffer.entries()) {
        batch.push(item);
        this.repeatBuffer.delete(key);
        if (batch.length >= this.batchSize) {
          break;
        }
      }
    }
    this.inFlightFlush = (async () => {
      try {
        const response = await this.fetchImpl(`${this.endpoint}/v1/ingest/strikes`, {
          method: 'POST',
          headers: this.authHeaders({ 'Content-Type': 'application/json' }),
          body: JSON.stringify({
            service: this.service,
            environment: this.environment,
            sdk: this.sdkIdentifier,
            events: batch
          })
        });

        if (!response.ok) {
          const text = await response.text().catch(() => '');
          this.reportError(
            new Error(
              `Phinehas ingest/strikes failed (${response.status}): ${text || response.statusText}`
            )
          );
          return null;
        }

        return (await response.json()) as IngestBatchResponse;
      } catch (err) {
        this.reportError(err);
        return null;
      } finally {
        this.inFlightFlush = null;
      }
    })();

    return this.inFlightFlush;
  }

  /**
   * Stops background timers and flushes any remaining queued strikes.
   */
  public async close(): Promise<void> {
    this.closed = true;
    if (this.flushTimer !== null) {
      clearInterval(this.flushTimer);
      this.flushTimer = null;
    }
    if (this.syncTimer !== null) {
      clearTimeout(this.syncTimer);
      this.syncTimer = null;
    }
    if (this.inFlightFlush !== null) {
      await this.inFlightFlush;
    }
    while (this.queue.length > 0 || this.repeatBuffer.size > 0) {
      await this.flush();
    }
  }
}
