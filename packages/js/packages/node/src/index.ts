/**
 * @phinehas/node
 * Active Defense Security Middleware for Node.js & Express
 */

export { phinehas, type PhinehasMiddleware, type NextFunction } from './middleware.ts';
export { extractClientIp, normalizeIp, isIpAllowed } from './ip.ts';
export { executeAction, type ActionContext } from './actions.ts';

// Re-export core contracts
export type {
  PhinehasOptions,
  ConsoleOptions,
  VerifyKeyResponse,
  SyncedProjectSettings,
  SdkSyncResponse,
  IngestBatchResponse,
  StrikeEvent,
  BanAction,
  BanStore,
  StorageOptions,
  HoneypotsOptions,
  ProxyOptions,
  LoggingOptions,
  RuleMatched,
  VerdictSource
} from '@phinehas/core';
