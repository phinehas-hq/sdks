import test from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { phinehas, extractClientIp, isIpAllowed } from '../src/index.ts';

class MockSocket extends EventEmitter {
  public destroyed = false;
  public remoteAddress: string;

  constructor(remoteAddress = '127.0.0.1') {
    super();
    this.remoteAddress = remoteAddress;
  }

  public destroy() {
    this.destroyed = true;
    this.emit('close');
  }
}

class MockResponse extends EventEmitter {
  public statusCode = 200;
  public headers: Record<string, string> = {};
  public body = '';
  public headersSent = false;
  public finished = false;
  public socket: MockSocket;

  constructor(socket: MockSocket) {
    super();
    this.socket = socket;
  }

  public writeHead(statusCode: number, headers?: Record<string, string>) {
    this.statusCode = statusCode;
    if (headers) {
      Object.assign(this.headers, headers);
    }
    this.headersSent = true;
  }

  public write(chunk: string) {
    this.body += chunk;
  }

  public end(data?: string) {
    if (data) this.body += data;
    this.finished = true;
    this.emit('finish');
  }
}

function createMockContext(url: string, headers: Record<string, string> = {}, remoteIp = '127.0.0.1') {
  const socket = new MockSocket(remoteIp);
  const req: any = {
    url,
    originalUrl: url,
    method: 'GET',
    headers: { ...headers },
    socket
  };
  const res = new MockResponse(socket);
  return { req, res, socket };
}

test('Node IP Extraction & AllowList Resolution', () => {
  // Direct socket IP without proxy trust
  const { req: directReq } = createMockContext('/', { 'x-forwarded-for': '1.2.3.4' }, '10.0.0.5');
  assert.strictEqual(extractClientIp(directReq), '10.0.0.5');

  // Proxy trusted with custom cloud header (Cloudflare)
  const { req: cfReq } = createMockContext(
    '/',
    { 'cf-connecting-ip': '203.0.113.195', 'x-forwarded-for': '10.0.0.1' },
    '10.0.0.5'
  );
  assert.strictEqual(
    extractClientIp(cfReq, { trust: true, header: 'cf-connecting-ip' }),
    '203.0.113.195'
  );

  // X-Forwarded-For chain with depth resolution
  const { req: xffReq } = createMockContext(
    '/',
    { 'x-forwarded-for': '198.51.100.1, 10.0.0.2, 10.0.0.3' },
    '10.0.0.5'
  );
  // depth 1: rightmost hop before proxy -> 10.0.0.3
  assert.strictEqual(extractClientIp(xffReq, { trust: true, depth: 1 }), '10.0.0.3');
  // default: client (leftmost) -> 198.51.100.1
  assert.strictEqual(extractClientIp(xffReq, { trust: true }), '198.51.100.1');

  // Allowlist checks
  assert.strictEqual(isIpAllowed('127.0.0.1', ['127.0.0.1', '::1']), true);
  assert.strictEqual(isIpAllowed('::ffff:127.0.0.1', ['127.0.0.1']), true);
  assert.strictEqual(isIpAllowed('192.168.1.1', ['127.0.0.1', '::1']), false);
});

test('Node Middleware: Clean Route Pass-Through', async () => {
  const middleware = phinehas();
  const { req, res } = createMockContext('/api/v1/health');

  let nextCalled = false;
  await middleware(req, res as any, () => {
    nextCalled = true;
  });

  assert.strictEqual(nextCalled, true, 'Clean route must yield to next()');
  assert.strictEqual(res.socket.destroyed, false);
});

test('Node Middleware: Immediate Socket Severance (Action: terminate)', async () => {
  let strikeLogged = false;
  const attackerIp = '198.51.100.77';

  const middleware = phinehas({
    action: 'terminate',
    allowList: [], // Clear localhost exemption
    proxy: { trust: true, header: 'cf-connecting-ip' },
    logging: {
      enabled: false,
      onStrike: (strike) => {
        strikeLogged = true;
        assert.strictEqual(strike.ip, attackerIp);
        assert.strictEqual(strike.ruleMatched, 'rfc8615_wildcard');
      }
    }
  });

  const { req, res, socket } = createMockContext('/.env', { 'cf-connecting-ip': attackerIp });

  let nextCalled = false;
  await middleware(req, res as any, () => {
    nextCalled = true;
  });

  assert.strictEqual(nextCalled, false, 'next() must NOT be called on attack');
  assert.strictEqual(socket.destroyed, true, 'Socket must be severed immediately on attack');
  assert.strictEqual(strikeLogged, true, 'Strike event must be emitted');

  // Subsequent request from now-banned IP to clean route should also be immediately severed!
  const { req: followUpReq, res: followUpRes, socket: followUpSocket } = createMockContext(
    '/api/v1/status',
    { 'cf-connecting-ip': attackerIp }
  );

  let followUpNextCalled = false;
  await middleware(followUpReq, followUpRes as any, () => {
    followUpNextCalled = true;
  });

  assert.strictEqual(followUpNextCalled, false);
  assert.strictEqual(followUpSocket.destroyed, true, 'Subsequent request from banned IP must be severed');
});

test('Node Middleware: HTTP 403 Rejection (Action: reject)', async () => {
  const attackerIp = '203.0.113.44';

  const middleware = phinehas({
    action: 'reject',
    allowList: [],
    proxy: { trust: true, header: 'cf-connecting-ip' },
    logging: { enabled: false }
  });

  const { req, res, socket } = createMockContext('/wp-login.php', { 'cf-connecting-ip': attackerIp });

  let nextCalled = false;
  await middleware(req, res as any, () => {
    nextCalled = true;
  });

  assert.strictEqual(nextCalled, false);
  assert.strictEqual(socket.destroyed, false, 'Socket should not be abruptly destroyed in reject mode');
  assert.strictEqual(res.statusCode, 403);
  assert.strictEqual(res.finished, true);
  assert.strictEqual(res.headers['Content-Length'], '0');
});

test('Node Middleware: AllowList Exemption & RFC 8615 Pass-Through', async () => {
  const middleware = phinehas({
    allowList: ['127.0.0.1'],
    logging: { enabled: false }
  });

  // 1. RFC 8615 .well-known request must pass cleanly
  const { req: wkReq, res: wkRes } = createMockContext('/.well-known/acme-challenge/test');
  let wkNextCalled = false;
  await middleware(wkReq, wkRes as any, () => {
    wkNextCalled = true;
  });
  assert.strictEqual(wkNextCalled, true);
  assert.strictEqual(wkRes.socket.destroyed, false);

  // 2. Allowlisted IP probing dotfile should pass without being banned or severed
  const { req: allowedReq, res: allowedRes } = createMockContext('/.env', {}, '127.0.0.1');
  let allowedNextCalled = false;
  await middleware(allowedReq, allowedRes as any, () => {
    allowedNextCalled = true;
  });
  assert.strictEqual(allowedNextCalled, true, 'Allowlisted IP must bypass checks');
  assert.strictEqual(allowedRes.socket.destroyed, false);
});

test('Node Middleware: Console Verify, Sync, Whitelist Precedence & Strike Flush', async () => {
  let flushedCount = 0;
  const mockFetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    if (url.endsWith('/v1/ingest/verify')) {
      return new Response(
        JSON.stringify({
          valid: true,
          project_id: 'prj_node',
          workspace_id: 'ws_1',
          environment: 'production',
          plan: 'free',
          retention_days: 2,
          monthly_limit: 20000,
          monthly_used: 1,
          config_version: 1,
          server_time: '2026-12-08T19:00:00Z'
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }
    if (url.endsWith('/v1/sdk/sync')) {
      return new Response(
        JSON.stringify({
          etag: '"node-1"',
          config_version: 1,
          settings: {
            whitelist: ['10.0.0.0/8'],
            custom_traps: ['/node-secret'],
            exclude_default_traps: false,
            default_action: 'reject',
            ban_duration_seconds: 600,
            global_feed_enabled: true
          },
          global_ips: ['45.155.205.70'],
          global_feed_paused: false,
          sync_interval_seconds: 60
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }
    if (url.endsWith('/v1/ingest/strikes')) {
      const payload = JSON.parse(String(init?.body));
      flushedCount += payload.events.length;
      return new Response(
        JSON.stringify({ accepted: payload.events.length, deduplicated: 0, quota_remaining: 19999 }),
        { status: 202, headers: { 'Content-Type': 'application/json' } }
      );
    }
    return new Response(null, { status: 404 });
  }) as typeof fetch;

  const middleware = phinehas({
    allowList: [],
    logging: { enabled: false },
    console: {
      apiKey: 'phn_live_node',
      endpoint: 'https://ingest.test.local',
      fetchImpl: mockFetch,
      flushIntervalMs: 60_000,
      syncIntervalMs: 60_000
    }
  });

  const verified = await middleware.verify();
  assert.strictEqual(verified.project_id, 'prj_node');
  await middleware.sync();

  // Remote CIDR whitelist allows /node-secret
  const { req: wlReq, res: wlRes } = createMockContext('/node-secret', {}, '10.1.2.3');
  let wlNext = false;
  await middleware(wlReq, wlRes as any, () => {
    wlNext = true;
  });
  assert.strictEqual(wlNext, true);

  // Synced global_ips blocks clean path & emits strike
  const { req: feedReq, res: feedRes } = createMockContext('/home', {}, '45.155.205.70');
  let feedNext = false;
  await middleware(feedReq, feedRes as any, () => {
    feedNext = true;
  });
  assert.strictEqual(feedNext, false);
  assert.strictEqual(feedRes.statusCode, 403);

  await middleware.close();
  assert.strictEqual(flushedCount, 1);
});

test('Node Middleware: Localhost is NOT whitelisted by default', async () => {
  const middleware = phinehas({
    action: 'reject',
    logging: { enabled: false }
  });

  for (const ip of ['127.0.0.1', '::1']) {
    const { req, res } = createMockContext('/.env', {}, ip);
    let nextCalled = false;
    await middleware(req, res as any, () => {
      nextCalled = true;
    });
    assert.strictEqual(nextCalled, false, `Expected ${ip} to be blocked without explicit allowList`);
    assert.strictEqual(res.statusCode, 403);

    const { req: followReq, res: followRes } = createMockContext('/api/v1/health', {}, ip);
    let followNext = false;
    await middleware(followReq, followRes as any, () => {
      followNext = true;
    });
    assert.strictEqual(followNext, false, `Expected banned ${ip} to remain blocked`);
    assert.strictEqual(followRes.statusCode, 403);
  }

  await middleware.close();
});
