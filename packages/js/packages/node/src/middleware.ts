/**
 * Phinehas Node.js / Express Middleware
 * Specification: Section 5.1
 */

import type { IncomingMessage, ServerResponse } from 'node:http';
import {
  PhinehasDefenseEngine,
  type PhinehasOptions,
  type VerifyKeyResponse,
  type SdkSyncResponse,
  type IngestBatchResponse
} from '@phinehas/core';
import { extractClientIp } from './ip.ts';
import { executeAction } from './actions.ts';

export type NextFunction = (err?: any) => void;

export interface PhinehasMiddleware {
  (
    req: IncomingMessage & { originalUrl?: string },
    res: ServerResponse,
    next: NextFunction
  ): Promise<void>;
  verify(projectIdOverride?: string): Promise<VerifyKeyResponse>;
  sync(): Promise<SdkSyncResponse | null>;
  flush(): Promise<IngestBatchResponse | null>;
  close(): Promise<void>;
}

/**
 * Creates a Phinehas active-defense security middleware instance.
 */
export function phinehas(options?: PhinehasOptions): PhinehasMiddleware {
  const engine = new PhinehasDefenseEngine({
    options,
    defaultAction: 'terminate',
    sdkIdentifier: '@phinehas/node@1.0.0'
  });

  const middleware = async function phinehasMiddleware(
    req: IncomingMessage & { originalUrl?: string },
    res: ServerResponse,
    next: NextFunction
  ): Promise<void> {
    try {
      const clientIp = extractClientIp(req, options?.proxy);
      const targetPath = req.originalUrl || req.url || '/';
      const decision = await engine.evaluateRequest({
        ip: clientIp,
        path: targetPath,
        method: req.method || 'GET',
        headers: req.headers as Record<string, string>
      });

      if (decision.isBlocked) {
        executeAction(decision.action, { req, res });
        return;
      }

      next();
    } catch {
      // Graceful Fail-Open: security middleware must NEVER break the host application
      next();
    }
  } as PhinehasMiddleware;

  middleware.verify = (projectIdOverride?: string) => engine.verify(projectIdOverride);
  middleware.sync = () => engine.sync();
  middleware.flush = () => engine.flush();
  middleware.close = () => engine.close();

  return middleware;
}
