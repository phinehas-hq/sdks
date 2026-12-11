import test from 'node:test';
import assert from 'node:assert/strict';
import {
  ConsoleClient,
  PhinehasDefenseEngine,
  isIpAllowed,
  type SdkSyncResponse,
  type VerifyKeyResponse
} from '../src/index.ts';

function jsonResponse(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', ...headers }
  });
}

test('CIDR & Exact IP AllowList Matching (IPv4 and IPv6)', () => {
  assert.strictEqual(isIpAllowed('203.0.113.42', ['203.0.113.0/24']), true);
  assert.strictEqual(isIpAllowed('203.0.114.1', ['203.0.113.0/24']), false);
  assert.strictEqual(isIpAllowed('::ffff:10.24.8.15', ['10.24.0.0/16']), true);
  assert.strictEqual(isIpAllowed('2001:db8:abcd::12', ['2001:db8::/32']), true);
  assert.strictEqual(isIpAllowed('2001:db9::1', ['2001:db8::/32']), false);
});

test('ConsoleClient: verify, sync ETag/304, batching, ring overflow, and fail-open', async () => {
  const calls: Array<{ url: string; method: string; headers: Record<string, string>; body?: any }> =
    [];
  let syncCount = 0;

  const mockFetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method || 'GET';
    const headers = (init?.headers as Record<string, string>) || {};
    const body = init?.body ? JSON.parse(String(init.body)) : undefined;
    calls.push({ url, method, headers, body });

    if (url.endsWith('/v1/ingest/verify')) {
      const res: VerifyKeyResponse = {
        valid: true,
        project_id: 'prj_123',
        workspace_id: 'ws_123',
        environment: 'production',
        plan: 'pro',
        retention_days: 30,
        monthly_limit: 1_000_000,
        monthly_used: 42,
        config_version: 2,
        server_time: '2026-12-08T19:00:00Z'
      };
      return jsonResponse(res, 200);
    }

    if (url.endsWith('/v1/sdk/sync')) {
      syncCount += 1;
      if (syncCount === 1) {
        const res: SdkSyncResponse = {
          etag: '"cfg2-gip5"',
          config_version: 2,
          settings: {
            whitelist: ['10.10.0.0/16'],
            custom_traps: ['/secret-admin'],
            exclude_default_traps: false,
            default_action: 'reject',
            ban_duration_seconds: 1200,
            global_feed_enabled: true
          },
          global_ips: ['45.155.205.91'],
          global_feed_paused: false,
          sync_interval_seconds: 60
        };
        return jsonResponse(res, 200, { ETag: '"cfg2-gip5"' });
      }
      assert.strictEqual(headers['If-None-Match'], '"cfg2-gip5"');
      return new Response(null, { status: 304 });
    }

    if (url.endsWith('/v1/ingest/strikes')) {
      return jsonResponse({ accepted: body.events.length, deduplicated: 0, quota_remaining: 999 }, 202);
    }

    return new Response('not found', { status: 404 });
  }) as typeof fetch;

  const client = new ConsoleClient({
    sdkIdentifier: '@phinehas/core@1.0.0',
    options: {
      apiKey: 'phn_live_abc',
      projectId: 'prj_123',
      service: 'billing-api',
      environment: 'staging',
      endpoint: 'https://ingest.test.local/',
      batchSize: 2,
      maxQueueSize: 3,
      fetchImpl: mockFetch
    }
  });

  const verified = await client.verify();
  assert.strictEqual(verified.valid, true);
  assert.strictEqual(calls[0].headers.Authorization, 'Bearer phn_live_abc');
  assert.strictEqual(calls[0].headers['X-Phinehas-Project-Id'], 'prj_123');

  const s1 = await client.syncOnce();
  assert.ok(s1);
  assert.strictEqual(client.state.globalIps.has('45.155.205.91'), true);
  const s2 = await client.syncOnce();
  assert.strictEqual(s2, null); // 304 Not Modified handled cleanly
  assert.strictEqual(client.state.globalIps.has('45.155.205.91'), true);

  // Ring buffer capacity = 3 -> pushing 4 before flush drops oldest (/p1)
  for (let i = 1; i <= 4; i += 1) {
    client.enqueueStrike({
      strike: {
        ip: `198.51.100.${i}`,
        path: `/p${i}`,
        normalizedPath: `/p${i}`,
        method: 'GET',
        headers: { 'user-agent': 'scanner' },
        ruleMatched: 'rfc8615_wildcard',
        source: 'local_rule',
        timestamp: '2026-12-08T19:00:00Z'
      },
      actionTaken: 'reject',
      banStoreName: 'memory',
      banTtlSeconds: 1200
    });
  }

  await client.flush();
  await client.close();

  const ingestCalls = calls.filter((c) => c.url.endsWith('/v1/ingest/strikes'));
  assert.ok(ingestCalls.length >= 1);
  assert.strictEqual(ingestCalls[0].body.service, 'billing-api');
  assert.strictEqual(ingestCalls[0].body.environment, 'staging');
  assert.strictEqual(ingestCalls[0].body.sdk, '@phinehas/core@1.0.0');
  assert.strictEqual(ingestCalls[0].body.events[0].verdict.source, 'local_rule');
});

test('ConsoleClient: fail-open when Ingestion Engine returns 503 or throws', async () => {
  const errors: string[] = [];
  const brokenFetch = (async (input: string | URL | Request) => {
    const url = String(input);
    if (url.endsWith('/v1/sdk/sync')) {
      return jsonResponse({ error: 'paused' }, 503);
    }
    throw new Error('network timeout');
  }) as typeof fetch;

  const client = new ConsoleClient({
    options: {
      apiKey: 'phn_live_failopen',
      endpoint: 'https://ingest.test.local',
      fetchImpl: brokenFetch,
      onSyncError: (err) => errors.push(err.message)
    }
  });

  assert.strictEqual(await client.syncOnce(), null);
  client.enqueueStrike({
    strike: {
      ip: '198.51.100.88',
      path: '/.env',
      method: 'GET',
      headers: {},
      ruleMatched: 'rfc8615_wildcard',
      timestamp: '2026-12-08T19:00:00Z'
    },
    actionTaken: 'terminate',
    banStoreName: 'memory',
    banTtlSeconds: 3600
  });
  assert.strictEqual(await client.flush(), null);
  assert.strictEqual(errors.length, 2);
});

test('PhinehasDefenseEngine: strict whitelist > global_feed > remote traps + autonomous mode', async () => {
  let networkCalls = 0;
  const autonomous = new PhinehasDefenseEngine({
    options: { allowList: [], logging: { enabled: false } }
  });
  const localClean = await autonomous.evaluateRequest({ ip: '198.51.100.5', path: '/health' });
  assert.strictEqual(localClean.isBlocked, false);
  const localTrap = await autonomous.evaluateRequest({ ip: '198.51.100.6', path: '/.env' });
  assert.strictEqual(localTrap.isBlocked, true);
  assert.strictEqual(localTrap.ruleMatched, 'rfc8615_wildcard');
  await autonomous.close();

  let syncStatePaused = false;
  const mockFetch = (async (input: string | URL | Request, init?: RequestInit) => {
    networkCalls += 1;
    const url = String(input);
    if (url.endsWith('/v1/sdk/sync')) {
      return jsonResponse({
        etag: syncStatePaused ? '"v2"' : '"v1"',
        config_version: 5,
        settings: {
          whitelist: ['203.0.113.0/24'],
          custom_traps: ['/internal/backup.sql'],
          exclude_default_traps: false,
          default_action: 'reject',
          ban_duration_seconds: 1800,
          global_feed_enabled: true
        },
        global_ips: ['203.0.113.99', '45.155.205.50', '45.155.205.51'],
        global_feed_paused: syncStatePaused,
        sync_interval_seconds: 60
      });
    }
    if (url.endsWith('/v1/ingest/strikes')) {
      const payload = JSON.parse(String(init?.body));
      return jsonResponse({ accepted: payload.events.length, deduplicated: 0, quota_remaining: 500 }, 202);
    }
    return new Response(null, { status: 404 });
  }) as typeof fetch;

  const engine = new PhinehasDefenseEngine({
    options: {
      allowList: [],
      logging: { enabled: false },
      console: {
        apiKey: 'phn_live_engine',
        endpoint: 'https://ingest.test.local',
        fetchImpl: mockFetch,
        syncIntervalMs: 60_000,
        flushIntervalMs: 60_000
      }
    }
  });

  await engine.sync();

  // 1. Whitelist CIDR overrides global_ips AND trap paths!
  const whitelisted = await engine.evaluateRequest({
    ip: '203.0.113.99',
    path: '/internal/backup.sql'
  });
  assert.strictEqual(whitelisted.isBlocked, false);

  // 2. Non-whitelisted IP in global_ips is blocked with global_feed verdict source
  const feedHit = await engine.evaluateRequest({
    ip: '45.155.205.50',
    path: '/normal-route'
  });
  assert.strictEqual(feedHit.isBlocked, true);
  assert.strictEqual(feedHit.ruleMatched, 'global_feed');
  assert.strictEqual(feedHit.source, 'global_feed');
  assert.strictEqual(feedHit.action, 'reject');

  // 3. Remote custom trap blocks clean non-listed IP
  const customHit = await engine.evaluateRequest({
    ip: '198.51.100.77',
    path: '/internal/backup.sql'
  });
  assert.strictEqual(customHit.isBlocked, true);
  assert.strictEqual(customHit.ruleMatched, 'custom_trap');
  assert.strictEqual(customHit.source, 'local_rule');

  // 4. global_feed_paused=true disables global_ips hits for fresh IPs
  syncStatePaused = true;
  await engine.sync();
  const cleanAfterPause = await engine.evaluateRequest({
    ip: '45.155.205.51',
    path: '/api/items'
  });
  assert.strictEqual(cleanAfterPause.isBlocked, false);

  await engine.close();
  assert.ok(networkCalls >= 2);
});

test('PhinehasDefenseEngine: aggregates repeat blocks by (ip, normalizedPath, action) and flushes to Console', async () => {
  const batches: any[] = [];
  const mockFetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    if (url.endsWith('/v1/sdk/sync')) {
      return jsonResponse({
        etag: '"v1"',
        config_version: 1,
        settings: {
          whitelist: [],
          custom_traps: [],
          exclude_default_traps: false,
          default_action: 'terminate',
          ban_duration_seconds: 3600,
          global_feed_enabled: false
        },
        global_ips: [],
        global_feed_paused: false,
        sync_interval_seconds: 60
      });
    }
    if (url.endsWith('/v1/ingest/strikes')) {
      const payload = JSON.parse(String(init?.body));
      batches.push(payload);
      return jsonResponse({ accepted: payload.events.length, deduplicated: 0, quota_remaining: 19990 }, 202);
    }
    return new Response(null, { status: 404 });
  }) as typeof fetch;

  const engine = new PhinehasDefenseEngine({
    options: {
      action: 'terminate',
      allowList: [],
      logging: { enabled: false },
      console: {
        apiKey: 'phn_live_rep',
        endpoint: 'https://ingest.test.local',
        fetchImpl: mockFetch,
        syncIntervalMs: 60_000,
        flushIntervalMs: 60_000
      }
    }
  });

  // Initial strike on /.env
  await engine.evaluateRequest({ ip: '198.51.100.20', path: '/.env' });
  // 3 repeat blocks on /.env (including traversal/trailing slash normalization) + 2 on /wp-login.php
  await engine.evaluateRequest({ ip: '198.51.100.20', path: '/.env' });
  await engine.evaluateRequest({ ip: '198.51.100.20', path: '/%2eenv/' });
  await engine.evaluateRequest({ ip: '198.51.100.20', path: '/.env' });
  await engine.evaluateRequest({ ip: '198.51.100.20', path: '/wp-login.php' });
  await engine.evaluateRequest({ ip: '198.51.100.20', path: '/wp-login.php' });

  await engine.flush();
  await engine.close();

  assert.strictEqual(batches.length, 1);
  const events = batches[0].events;
  assert.strictEqual(events.length, 3);
  assert.strictEqual(events[0].event, 'PHINEHAS_SPEAR_STRIKE');
  assert.strictEqual(events[0].target.path, '/.env');

  const repeats = events.slice(1);
  const envRepeat = repeats.find((e: any) => (e.target.normalized_path || e.target.path) === '/.env');
  const wpRepeat = repeats.find((e: any) => (e.target.normalized_path || e.target.path) === '/wp-login.php');
  assert.strictEqual(envRepeat.event, 'PHINEHAS_REPEAT_BLOCK');
  assert.strictEqual(envRepeat.verdict.repeat_count, 3);
  assert.strictEqual(wpRepeat.event, 'PHINEHAS_REPEAT_BLOCK');
  assert.strictEqual(wpRepeat.verdict.repeat_count, 2);
});
