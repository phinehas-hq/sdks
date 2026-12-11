<?php

declare(strict_types=1);

namespace Phinehas\Tests;

use Phinehas\ConsoleClient;
use Phinehas\ConsoleConfig;
use Phinehas\DefenseEngine;
use Phinehas\IpMatcher;
use Phinehas\Laravel\PhinehasMiddleware;
use Phinehas\Store\MemoryStore;
use Phinehas\StrikeEvent;
use Phinehas\Symfony\PhinehasListener;
use RuntimeException;

final class ConsoleTest
{
    public function testCIDRAndExactIPMatching(): void
    {
        assert(IpMatcher::isIpAllowed('203.0.113.42', ['203.0.113.0/24']) === true);
        assert(IpMatcher::isIpAllowed('203.0.114.1', ['203.0.113.0/24']) === false);
        assert(IpMatcher::isIpAllowed('::ffff:10.24.8.15', ['10.24.0.0/16']) === true);
        assert(IpMatcher::isIpAllowed('2001:db8:abcd::12', ['2001:db8::/32']) === true);
        assert(IpMatcher::isIpAllowed('2001:db9::1', ['2001:db8::/32']) === false);
    }

    public function testConsoleClientVerifySyncBatchAndFailOpen(): void
    {
        $calls = [];
        $syncCount = 0;

        $transport = function (string $method, string $url, array $headers, ?string $body) use (&$calls, &$syncCount): array {
            $calls[] = [$method, $url, $headers, $body ? json_decode($body, true) : null];

            if (str_ends_with($url, '/v1/ingest/verify')) {
                return [
                    200,
                    ['content-type' => 'application/json'],
                    json_encode([
                        'valid' => true,
                        'project_id' => 'prj_php',
                        'workspace_id' => 'ws_1',
                        'environment' => 'production',
                        'plan' => 'pro',
                        'retention_days' => 30,
                        'monthly_limit' => 1000000,
                        'monthly_used' => 5,
                        'config_version' => 2,
                        'server_time' => '2026-12-08T19:00:00Z',
                    ]),
                ];
            }

            if (str_ends_with($url, '/v1/sdk/sync')) {
                $syncCount++;
                if ($syncCount === 1) {
                    return [
                        200,
                        ['content-type' => 'application/json', 'etag' => '"php-v1"'],
                        json_encode([
                            'etag' => '"php-v1"',
                            'config_version' => 2,
                            'settings' => [
                                'whitelist' => ['10.10.0.0/16'],
                                'custom_traps' => ['/php-secret'],
                                'exclude_default_traps' => false,
                                'default_action' => 'reject',
                                'ban_duration_seconds' => 1200,
                                'global_feed_enabled' => true,
                            ],
                            'global_ips' => ['45.155.205.91'],
                            'global_feed_paused' => false,
                            'sync_interval_seconds' => 60,
                        ]),
                    ];
                }
                assert(($headers['If-None-Match'] ?? '') === '"php-v1"');
                return [304, [], ''];
            }

            if (str_ends_with($url, '/v1/ingest/strikes')) {
                $decoded = json_decode((string) $body, true);
                return [
                    202,
                    ['content-type' => 'application/json'],
                    json_encode([
                        'accepted' => count($decoded['events']),
                        'deduplicated' => 0,
                        'quota_remaining' => 999,
                    ]),
                ];
            }

            return [404, [], ''];
        };

        $client = new ConsoleClient(new ConsoleConfig(
            apiKey: 'phn_live_php',
            projectId: 'prj_php',
            service: 'php-api',
            environment: 'staging',
            endpoint: 'https://ingest.test.local/',
            batchSize: 2,
            maxQueueSize: 3,
            transport: $transport,
        ));

        $verified = $client->verify();
        assert($verified['valid'] === true);
        assert($calls[0][2]['Authorization'] === 'Bearer phn_live_php');
        assert($calls[0][2]['X-Phinehas-Project-Id'] === 'prj_php');

        assert($client->syncOnce() !== null);
        assert(isset($client->globalIps['45.155.205.91']));
        assert($client->syncOnce() === null); // 304 preserves state
        assert(isset($client->globalIps['45.155.205.91']));

        for ($i = 1; $i <= 4; $i++) {
            $client->enqueueStrike(
                new StrikeEvent(
                    ip: "198.51.100.{$i}",
                    path: "/p{$i}",
                    method: 'GET',
                    headers: ['user-agent' => 'scanner'],
                    ruleMatched: 'rfc8615_wildcard',
                    timestamp: '2026-12-08T19:00:00Z',
                    normalizedPath: "/p{$i}",
                    source: 'local_rule',
                ),
                'reject',
                'memory',
                1200,
            );
        }
        $client->close();

        $ingestCalls = array_values(array_filter($calls, fn($c) => str_ends_with($c[1], '/v1/ingest/strikes')));
        assert(count($ingestCalls) >= 1);
        assert($ingestCalls[0][3]['service'] === 'php-api');
        assert($ingestCalls[0][3]['events'][0]['verdict']['source'] === 'local_rule');

        // Fail-open check
        $errors = [];
        $failing = new ConsoleClient(new ConsoleConfig(
            apiKey: 'phn_live_broken',
            endpoint: 'https://ingest.test.local',
            onSyncError: function (\Throwable $e) use (&$errors): void {
                $errors[] = $e->getMessage();
            },
            transport: function (string $m, string $u): array {
                if (str_ends_with($u, '/v1/sdk/sync')) {
                    return [503, [], 'paused'];
                }
                throw new RuntimeException('network timeout');
            },
        ));
        assert($failing->syncOnce() === null);
        $failing->enqueueStrike(
            new StrikeEvent('198.51.100.88', '/.env', 'GET', [], 'rfc8615_wildcard', '2026-12-08T19:00:00Z'),
            'terminate',
            'memory',
            3600,
        );
        assert($failing->flush() === null);
        assert(count($errors) === 2);
    }

    public function testDefenseEngineAndWrappersConsolePrecedence(): void
    {
        $paused = false;
        $flushed = 0;

        $transport = function (string $method, string $url, array $hdrs, ?string $body) use (&$paused, &$flushed): array {
            if (str_ends_with($url, '/v1/ingest/verify')) {
                return [
                    200,
                    ['content-type' => 'application/json'],
                    json_encode([
                        'valid' => true,
                        'project_id' => 'prj_laravel',
                        'workspace_id' => 'ws_1',
                        'environment' => 'production',
                        'plan' => 'pro',
                        'retention_days' => 30,
                        'monthly_limit' => 1000000,
                        'monthly_used' => 0,
                        'config_version' => 1,
                        'server_time' => '2026-12-08T19:00:00Z',
                    ]),
                ];
            }
            if (str_ends_with($url, '/v1/sdk/sync')) {
                return [
                    200,
                    ['content-type' => 'application/json'],
                    json_encode([
                        'etag' => $paused ? '"v2"' : '"v1"',
                        'config_version' => 3,
                        'settings' => [
                            'whitelist' => ['203.0.113.0/24'],
                            'custom_traps' => ['/internal/backup.sql'],
                            'exclude_default_traps' => false,
                            'default_action' => 'reject',
                            'ban_duration_seconds' => 1800,
                            'global_feed_enabled' => true,
                        ],
                        'global_ips' => ['203.0.113.99', '45.155.205.50', '45.155.205.51'],
                        'global_feed_paused' => $paused,
                        'sync_interval_seconds' => 60,
                    ]),
                ];
            }
            if (str_ends_with($url, '/v1/ingest/strikes')) {
                $data = json_decode((string) $body, true);
                $flushed += count($data['events'] ?? []);
                return [
                    202,
                    ['content-type' => 'application/json'],
                    json_encode(['accepted' => count($data['events']), 'deduplicated' => 0, 'quota_remaining' => 100]),
                ];
            }
            return [404, [], ''];
        };

        $engine = new DefenseEngine(
            allowList: [],
            loggingEnabled: false,
            console: [
                'api_key' => 'phn_live_eng',
                'endpoint' => 'https://ingest.test.local',
                'transport' => $transport,
            ],
        );

        // Whitelist CIDR overrides global_ips AND traps
        $wl = $engine->evaluateRequest('203.0.113.99', '/internal/backup.sql');
        assert($wl['is_blocked'] === false);

        // Global feed IP hit
        $gf = $engine->evaluateRequest('45.155.205.50', '/api/users');
        assert($gf['is_blocked'] === true);
        assert($gf['rule_matched'] === 'global_feed');
        assert($gf['source'] === 'global_feed');

        // Remote custom trap hit
        $ct = $engine->evaluateRequest('198.51.100.77', '/internal/backup.sql');
        assert($ct['is_blocked'] === true);
        assert($ct['rule_matched'] === 'custom_trap');

        // global_feed_paused disables global_ips hits
        $paused = true;
        $engine->sync();
        $ok = $engine->evaluateRequest('45.155.205.51', '/api/users');
        assert($ok['is_blocked'] === false);
        $engine->close();
        assert($flushed === 2);

        // Laravel middleware terminate() flushes cleanly & verify() works
        $laravel = new PhinehasMiddleware(new MemoryStore(), [
            'allow_list' => [],
            'logging' => ['enabled' => false],
            'console' => [
                'api_key' => 'phn_live_laravel',
                'endpoint' => 'https://ingest.test.local',
                'transport' => $transport,
            ],
        ]);
        assert($laravel->verify()['project_id'] === 'prj_laravel');
        $laravel->terminate();

        // Symfony listener verify/sync/flush/close
        $symfony = new PhinehasListener(
            new MemoryStore(),
            [],
            3600,
            [],
            ['api_key' => 'phn_live_sf', 'endpoint' => 'https://ingest.test.local', 'transport' => $transport],
            false,
        );
        assert($symfony->verify()['valid'] === true);
        $symfony->close();

        // Verify repeat-block aggregation by (ip, normalized_path, action)
        $repBatches = [];
        $repTransport = static function (string $method, string $url, array $headers, ?string $body) use (&$repBatches): array {
            if (str_ends_with($url, '/v1/sdk/sync')) {
                return [
                    200,
                    ['content-type' => 'application/json'],
                    json_encode([
                        'etag' => '"v1"',
                        'config_version' => 1,
                        'settings' => [
                            'whitelist' => [],
                            'custom_traps' => [],
                            'exclude_default_traps' => false,
                            'default_action' => 'reject',
                            'ban_duration_seconds' => 3600,
                            'global_feed_enabled' => false,
                        ],
                        'global_ips' => [],
                        'global_feed_paused' => false,
                        'sync_interval_seconds' => 60,
                    ]),
                ];
            }
            if (str_ends_with($url, '/v1/ingest/strikes')) {
                $data = json_decode((string) $body, true);
                $repBatches[] = $data['events'] ?? [];
                return [202, ['content-type' => 'application/json'], json_encode(['accepted' => count($data['events']), 'deduplicated' => 0, 'quota_remaining' => 100])];
            }
            return [404, [], ''];
        };

        $repEngine = new DefenseEngine(
            action: 'reject',
            allowList: [],
            loggingEnabled: false,
            console: [
                'api_key' => 'phn_live_php_rep',
                'endpoint' => 'https://ingest.test.local',
                'transport' => $repTransport,
            ],
        );
        $repEngine->evaluateRequest('198.51.100.55', '/.env');
        $repEngine->evaluateRequest('198.51.100.55', '/.env');
        $repEngine->evaluateRequest('198.51.100.55', '/.env/');
        $repEngine->evaluateRequest('198.51.100.55', '/wp-login.php');
        $repEngine->flush();

        assert(count($repBatches) === 1);
        assert(count($repBatches[0]) === 3);
        assert($repBatches[0][0]['event'] === 'PHINEHAS_SPEAR_STRIKE');
        $repByPath = [];
        foreach (array_slice($repBatches[0], 1) as $ev) {
            $p = $ev['target']['normalized_path'] ?? $ev['target']['path'];
            $repByPath[$p] = $ev;
        }
        assert($repByPath['/.env']['event'] === 'PHINEHAS_REPEAT_BLOCK');
        assert($repByPath['/.env']['verdict']['repeat_count'] === 2);
        assert($repByPath['/wp-login.php']['verdict']['repeat_count'] === 1);
    }
}
