/**
 * Phinehas NestJS Middleware Implementation
 * Specification: Section 5.2
 */

import { phinehas, type PhinehasMiddleware as NodeMiddleware } from '@phinehas/node';
import type {
  IngestBatchResponse,
  PhinehasOptions,
  SdkSyncResponse,
  VerifyKeyResponse
} from '@phinehas/core';

export interface NestMiddlewareLike {
  use(req: any, res: any, next: (error?: any) => void): any;
}

export type NestMiddlewareClass = new (...args: any[]) => NestMiddlewareLike;

export class PhinehasMiddleware implements NestMiddlewareLike {
  private readonly handler: NodeMiddleware;

  constructor(options?: PhinehasOptions) {
    this.handler = phinehas(options);
  }

  public use(req: any, res: any, next: (error?: any) => void): Promise<void> {
    return this.handler(req, res, next);
  }

  public verify(projectIdOverride?: string): Promise<VerifyKeyResponse> {
    return this.handler.verify(projectIdOverride);
  }

  public sync(): Promise<SdkSyncResponse | null> {
    return this.handler.sync();
  }

  public flush(): Promise<IngestBatchResponse | null> {
    return this.handler.flush();
  }

  public close(): Promise<void> {
    return this.handler.close();
  }

  public onModuleDestroy(): Promise<void> {
    return this.handler.close();
  }

  /**
   * Static factory enabling inline route configuration:
   * consumer.apply(PhinehasMiddleware.configure({ ... })).forRoutes('*')
   */
  public static configure(options: PhinehasOptions): NestMiddlewareClass {
    return class ConfiguredPhinehasMiddleware implements NestMiddlewareLike {
      private readonly handler: NodeMiddleware;

      constructor() {
        this.handler = phinehas(options);
      }

      public use(req: any, res: any, next: (error?: any) => void): Promise<void> {
        return this.handler(req, res, next);
      }
    };
  }
}
