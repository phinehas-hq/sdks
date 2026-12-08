/**
 * Next.js Edge & Server Middleware Guard
 * Specification: Section 5.3
 */

import {
  PhinehasDefenseEngine,
  type PhinehasOptions,
  type RuleMatched,
  type VerifyKeyResponse,
  type SdkSyncResponse,
  type IngestBatchResponse
} from '@phinehas/core';
import { extractEdgeClientIp, type EdgeRequestLike } from './ip.ts';

export interface PhinehasEdgeResult {
  isBlocked: boolean;
  ruleMatched?: RuleMatched;
  normalizedPath: string;
  response?: Response;
}

export interface PhinehasEdgeGuard {
  check(req: EdgeRequestLike): Promise<PhinehasEdgeResult>;
  verify(projectIdOverride?: string): Promise<VerifyKeyResponse>;
  sync(): Promise<SdkSyncResponse | null>;
  flush(): Promise<IngestBatchResponse | null>;
  close(): Promise<void>;
}

function createForbiddenResponse(): Response {
  return new Response(null, {
    status: 403,
    statusText: 'Forbidden',
    headers: {
      'Content-Length': '0',
      Connection: 'close',
      'X-Phinehas-Verdict': 'blocked'
    }
  });
}

function extractPathname(req: EdgeRequestLike): string {
  if (req.nextUrl?.pathname) {
    return req.nextUrl.pathname;
  }

  try {
    const parsed = new URL(req.url, 'http://localhost');
    return parsed.pathname;
  } catch {
    return req.url || '/';
  }
}

function extractHeadersRecord(req: EdgeRequestLike): Record<string, string> {
  const result: Record<string, string> = {};
  if (!req.headers) return result;

  if (typeof (req.headers as Headers).forEach === 'function') {
    (req.headers as Headers).forEach((val, key) => {
      result[key.toLowerCase()] = val;
    });
    return result;
  }

  const record = req.headers as Record<string, string | string[] | undefined>;
  for (const [key, val] of Object.entries(record)) {
    if (typeof val === 'string') {
      result[key.toLowerCase()] = val;
    } else if (Array.isArray(val) && val[0]) {
      result[key.toLowerCase()] = val[0];
    }
  }

  return result;
}

/**
 * Creates a Phinehas Edge Guard for Next.js Middleware.
 */
export function createPhinehasEdgeGuard(options?: PhinehasOptions): PhinehasEdgeGuard {
  const engine = new PhinehasDefenseEngine({
    options,
    defaultAction: 'reject',
    defaultAllowList: ['127.0.0.1', '::1'],
    sdkIdentifier: '@phinehas/next@1.0.0'
  });

  return {
    async check(req: EdgeRequestLike): Promise<PhinehasEdgeResult> {
      const rawPath = extractPathname(req);

      try {
        const clientIp = extractEdgeClientIp(req, options?.proxy);
        const headers = extractHeadersRecord(req);
        const decision = await engine.evaluateRequest({
          ip: clientIp,
          path: rawPath,
          method: 'GET',
          headers
        });

        if (decision.isBlocked) {
          return {
            isBlocked: true,
            ruleMatched: decision.ruleMatched,
            normalizedPath: decision.normalizedPath,
            response: createForbiddenResponse()
          };
        }

        return {
          isBlocked: false,
          normalizedPath: decision.normalizedPath
        };
      } catch {
        // Graceful Fail-Open
        return {
          isBlocked: false,
          normalizedPath: rawPath
        };
      }
    },

    verify(projectIdOverride?: string) {
      return engine.verify(projectIdOverride);
    },

    sync() {
      return engine.sync();
    },

    flush() {
      return engine.flush();
    },

    close() {
      return engine.close();
    }
  };
}
