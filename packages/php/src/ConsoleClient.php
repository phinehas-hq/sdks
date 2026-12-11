<?php

declare(strict_types=1);

namespace Phinehas;

use InvalidArgumentException;
use RuntimeException;
use Throwable;

final class ConsoleClient
{
    private const DEFAULT_ENDPOINT = 'https://ingest.phinehas.dev';
    private const MAX_SERVER_BATCH_SIZE = 100;

    private string $apiKey;
    private ?string $projectId;
    private string $service;
    private string $environment;
    private string $endpoint;
    private string $sdkIdentifier;
    private bool $syncGlobalFeed;
    private bool $syncSettings;
    private int $batchSize;
    private int $maxQueueSize;
    private ?string $cacheFile;
    /** @var callable|null */
    private mixed $onSyncError;
    /** @var callable */
    private mixed $transport;

    private array $queue = [];
    /** @var array<string, array<string, mixed>> */
    private array $repeatBuffer = [];

    public bool $hasSynced = false;
    public ?string $etag = null;
    public int $configVersion = 0;
    public array $whitelist = [];
    public array $customTraps = [];
    public bool $excludeDefaultTraps = false;
    public string $defaultAction = 'terminate';
    public int $banDurationSeconds = 3600;
    public bool $globalFeedEnabled = true;
    /** @var array<string, bool> */
    public array $globalIps = [];
    public bool $globalFeedPaused = false;

    public function __construct(
        ConsoleConfig $config,
        string $sdkIdentifier = 'phinehas-php@1.0.0',
    ) {
        if ($config->apiKey === null || trim($config->apiKey) === '') {
            throw new InvalidArgumentException('ConsoleConfig::$apiKey is required for ConsoleClient.');
        }

        $this->apiKey = trim($config->apiKey);
        $this->projectId = $config->projectId !== null && trim($config->projectId) !== ''
            ? trim($config->projectId)
            : null;
        $this->service = trim($config->service) !== '' ? trim($config->service) : 'default';
        $this->environment = $config->environment !== null && trim($config->environment) !== ''
            ? trim($config->environment)
            : (getenv('APP_ENV') ?: 'production');
        $rawEndpoint = trim($config->endpoint) !== '' ? trim($config->endpoint) : self::DEFAULT_ENDPOINT;
        $this->endpoint = rtrim($rawEndpoint, '/');
        $this->sdkIdentifier = $sdkIdentifier;
        $this->syncGlobalFeed = $config->syncGlobalFeed;
        $this->syncSettings = $config->syncSettings;
        $this->batchSize = min(self::MAX_SERVER_BATCH_SIZE, max(1, $config->batchSize));
        $this->maxQueueSize = max(1, $config->maxQueueSize);
        $this->cacheFile = $config->cacheFile;
        $this->onSyncError = $config->onSyncError;
        $this->transport = $config->transport ?? [$this, 'defaultTransport'];

        $this->loadCacheFile();
    }

    private function loadCacheFile(): void
    {
        if ($this->cacheFile === null || !is_file($this->cacheFile)) {
            return;
        }
        try {
            $raw = @file_get_contents($this->cacheFile);
            if (!is_string($raw) || $raw === '') {
                return;
            }
            $decoded = json_decode($raw, true);
            if (!is_array($decoded)) {
                return;
            }
            $this->applySyncPayload($decoded, $decoded['etag'] ?? null);
        } catch (Throwable) {
            // Fail-open
        }
    }

    private function saveCacheFile(array $payload): void
    {
        if ($this->cacheFile === null) {
            return;
        }
        try {
            @file_put_contents($this->cacheFile, json_encode($payload, JSON_UNESCAPED_SLASHES), LOCK_EX);
        } catch (Throwable) {
            // Fail-open
        }
    }

    private function reportError(Throwable $err): void
    {
        if ($this->onSyncError === null) {
            return;
        }
        try {
            ($this->onSyncError)($err);
        } catch (Throwable) {
            // Suppress callback errors
        }
    }

    private function authHeaders(array $extra = []): array
    {
        $headers = ['Authorization' => 'Bearer ' . $this->apiKey];
        if ($this->projectId !== null) {
            $headers['X-Phinehas-Project-Id'] = $this->projectId;
        }
        return array_merge($headers, $extra);
    }

    /**
     * @return array{0: int, 1: array<string, string>, 2: string}
     */
    private function defaultTransport(string $method, string $url, array $headers, ?string $body): array
    {
        $headerLines = [];
        foreach ($headers as $k => $v) {
            $headerLines[] = "{$k}: {$v}";
        }
        $opts = [
            'http' => [
                'method' => $method,
                'header' => implode("\r\n", $headerLines),
                'timeout' => 3.0,
                'ignore_errors' => true,
            ],
        ];
        if ($body !== null) {
            $opts['http']['content'] = $body;
        }

        $ctx = stream_context_create($opts);
        $raw = @file_get_contents($url, false, $ctx);
        if ($raw === false) {
            throw new RuntimeException("HTTP request failed for {$url}");
        }

        $status = 200;
        $respHeaders = [];
        $httpResponseHeader = $http_response_header ?? [];
        foreach ($httpResponseHeader as $idx => $line) {
            if ($idx === 0 && preg_match('#HTTP/\S+\s+(\d+)#', $line, $m)) {
                $status = (int) $m[1];
                continue;
            }
            $pos = strpos($line, ':');
            if ($pos !== false) {
                $name = strtolower(trim(substr($line, 0, $pos)));
                $respHeaders[$name] = trim(substr($line, $pos + 1));
            }
        }

        return [$status, $respHeaders, $raw];
    }

    public function verify(?string $projectIdOverride = null): array
    {
        $targetProject = $projectIdOverride !== null && trim($projectIdOverride) !== ''
            ? trim($projectIdOverride)
            : $this->projectId;
        $payload = $targetProject !== null ? ['project_id' => $targetProject] : [];
        $body = json_encode($payload, JSON_UNESCAPED_SLASHES) ?: '{}';

        [$status, , $raw] = ($this->transport)(
            'POST',
            $this->endpoint . '/v1/ingest/verify',
            $this->authHeaders(['Content-Type' => 'application/json']),
            $body,
        );

        if ($status < 200 || $status >= 300) {
            throw new RuntimeException("Phinehas verify failed ({$status}): {$raw}");
        }

        $decoded = json_decode($raw, true);
        if (!is_array($decoded)) {
            throw new RuntimeException('Invalid JSON from /v1/ingest/verify');
        }
        return $decoded;
    }

    public function syncOnce(): ?array
    {
        try {
            $headers = $this->authHeaders();
            if ($this->etag !== null) {
                $headers['If-None-Match'] = $this->etag;
            }

            [$status, $respHeaders, $raw] = ($this->transport)(
                'GET',
                $this->endpoint . '/v1/sdk/sync',
                $headers,
                null,
            );

            if ($status === 304) {
                $this->hasSynced = true;
                return null;
            }
            if ($status < 200 || $status >= 300) {
                $this->reportError(new RuntimeException("Phinehas sdk/sync failed ({$status}): {$raw}"));
                return null;
            }

            $payload = json_decode($raw, true);
            if (!is_array($payload)) {
                return null;
            }

            $nextEtag = $respHeaders['etag'] ?? ($payload['etag'] ?? null);
            $this->applySyncPayload($payload, is_string($nextEtag) ? $nextEtag : null);
            $this->saveCacheFile($payload);
            return $payload;
        } catch (Throwable $err) {
            $this->reportError($err);
            return null;
        }
    }

    private function applySyncPayload(array $payload, ?string $nextEtag): void
    {
        $this->hasSynced = true;
        if ($nextEtag !== null && $nextEtag !== '') {
            $this->etag = $nextEtag;
        }
        $this->configVersion = (int) ($payload['config_version'] ?? $this->configVersion);

        if ($this->syncSettings && is_array($payload['settings'] ?? null)) {
            $settings = $payload['settings'];
            $this->whitelist = array_values(array_map('strval', $settings['whitelist'] ?? []));
            $this->customTraps = array_values(array_map('strval', $settings['custom_traps'] ?? []));
            $this->excludeDefaultTraps = (bool) ($settings['exclude_default_traps'] ?? false);
            $this->defaultAction = (string) ($settings['default_action'] ?? 'terminate');
            $this->banDurationSeconds = (int) ($settings['ban_duration_seconds'] ?? 3600);
            $this->globalFeedEnabled = (bool) ($settings['global_feed_enabled'] ?? true);
        }

        if ($this->syncGlobalFeed) {
            $ipMap = [];
            foreach ($payload['global_ips'] ?? [] as $ip) {
                $ipMap[IpMatcher::normalizeIp((string) $ip)] = true;
            }
            $this->globalIps = $ipMap;
        } else {
            $this->globalIps = [];
        }

        $this->globalFeedPaused = (bool) ($payload['global_feed_paused'] ?? false);
    }

    private function buildEvent(
        StrikeEvent $strike,
        string $actionTaken,
        string $banStoreName,
        ?int $banTtlSeconds,
        string $eventName,
        ?int $repeatCount = null,
    ): array {
        $bytes = random_bytes(16);
        $bytes[6] = chr((ord($bytes[6]) & 0x0f) | 0x40);
        $bytes[8] = chr((ord($bytes[8]) & 0x3f) | 0x80);
        $eventId = vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($bytes), 4));

        $actor = ['ip' => $strike->ip];
        if (!empty($strike->headers['user-agent'])) {
            $actor['user_agent'] = (string) $strike->headers['user-agent'];
        }

        $target = [
            'path' => $strike->path,
            'method' => $strike->method,
        ];
        if ($strike->normalizedPath !== null) {
            $target['normalized_path'] = $strike->normalizedPath;
        }
        if (!empty($strike->headers['host'])) {
            $target['host'] = (string) $strike->headers['host'];
        }

        $verdict = [
            'rule_matched' => $strike->ruleMatched,
            'action_taken' => $actionTaken,
            'ban_store' => $banStoreName,
            'source' => $strike->source,
        ];
        if ($banTtlSeconds !== null && $banTtlSeconds > 0) {
            $verdict['ban_ttl_seconds'] = $banTtlSeconds;
        }
        if ($repeatCount !== null) {
            $verdict['repeat_count'] = $repeatCount;
        }

        return [
            'event_id' => $eventId,
            'timestamp' => $strike->timestamp,
            'event' => $eventName,
            'actor' => $actor,
            'target' => $target,
            'verdict' => $verdict,
        ];
    }

    public function enqueueStrike(
        StrikeEvent $strike,
        string $actionTaken,
        string $banStoreName,
        ?int $banTtlSeconds,
    ): void {
        $event = $this->buildEvent($strike, $actionTaken, $banStoreName, $banTtlSeconds, 'PHINEHAS_SPEAR_STRIKE');

        if (count($this->queue) >= $this->maxQueueSize) {
            array_shift($this->queue);
        }
        $this->queue[] = $event;

        if ((count($this->queue) + count($this->repeatBuffer)) >= $this->batchSize) {
            $this->flush();
        }
    }

    public function enqueueRepeatBlock(
        StrikeEvent $strike,
        string $actionTaken,
        string $banStoreName,
        ?int $banTtlSeconds,
    ): void {
        $normPath = $strike->normalizedPath ?? $strike->path;
        $key = $strike->ip . '|' . $normPath . '|' . $actionTaken;

        if (isset($this->repeatBuffer[$key])) {
            $currentCount = (int) ($this->repeatBuffer[$key]['verdict']['repeat_count'] ?? 1);
            $this->repeatBuffer[$key]['verdict']['repeat_count'] = $currentCount + 1;
            $this->repeatBuffer[$key]['timestamp'] = $strike->timestamp;
            return;
        }

        if (count($this->repeatBuffer) >= $this->maxQueueSize) {
            $oldestKey = array_key_first($this->repeatBuffer);
            if ($oldestKey !== null) {
                unset($this->repeatBuffer[$oldestKey]);
            }
        }

        $this->repeatBuffer[$key] = $this->buildEvent(
            $strike,
            $actionTaken,
            $banStoreName,
            $banTtlSeconds,
            'PHINEHAS_REPEAT_BLOCK',
            1,
        );
    }

    public function queuedCount(): int
    {
        return count($this->queue) + count($this->repeatBuffer);
    }

    public function flush(): ?array
    {
        if ($this->queue === [] && $this->repeatBuffer === []) {
            return null;
        }

        $batch = array_splice($this->queue, 0, $this->batchSize);
        if (count($batch) < $this->batchSize && $this->repeatBuffer !== []) {
            foreach ($this->repeatBuffer as $key => $repEvent) {
                $batch[] = $repEvent;
                unset($this->repeatBuffer[$key]);
                if (count($batch) >= $this->batchSize) {
                    break;
                }
            }
        }
        try {
            $body = json_encode([
                'service' => $this->service,
                'environment' => $this->environment,
                'sdk' => $this->sdkIdentifier,
                'events' => $batch,
            ], JSON_UNESCAPED_SLASHES) ?: '{}';

            [$status, , $raw] = ($this->transport)(
                'POST',
                $this->endpoint . '/v1/ingest/strikes',
                $this->authHeaders(['Content-Type' => 'application/json']),
                $body,
            );

            if ($status < 200 || $status >= 300) {
                $this->reportError(new RuntimeException("Phinehas ingest/strikes failed ({$status}): {$raw}"));
                return null;
            }

            $decoded = json_decode($raw, true);
            return is_array($decoded) ? $decoded : null;
        } catch (Throwable $err) {
            $this->reportError($err);
            return null;
        }
    }

    public function close(): void
    {
        while ($this->queue !== []) {
            $this->flush();
        }
    }
}
