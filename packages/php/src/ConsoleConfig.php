<?php

declare(strict_types=1);

namespace Phinehas;

final class ConsoleConfig
{
    /** @var callable|null */
    public mixed $onSyncError;

    /** @var callable|null */
    public mixed $transport;

    public function __construct(
        public readonly ?string $apiKey = null,
        public readonly ?string $projectId = null,
        public readonly string $service = 'default',
        public readonly ?string $environment = null,
        public readonly string $endpoint = 'https://ingest.phinehas.dev',
        public readonly bool $syncGlobalFeed = true,
        public readonly bool $syncSettings = true,
        public readonly int $syncIntervalMs = 60_000,
        public readonly int $batchSize = 50,
        public readonly int $flushIntervalMs = 2_000,
        public readonly int $maxQueueSize = 1_000,
        public readonly bool $verifyOnStart = false,
        ?callable $onSyncError = null,
        ?callable $transport = null,
        public readonly ?string $cacheFile = null,
    ) {
        $this->onSyncError = $onSyncError;
        $this->transport = $transport;
    }

    public static function fromArray(array $data): self
    {
        return new self(
            apiKey: isset($data['api_key']) ? (string) $data['api_key'] : (isset($data['apiKey']) ? (string) $data['apiKey'] : null),
            projectId: isset($data['project_id']) ? (string) $data['project_id'] : (isset($data['projectId']) ? (string) $data['projectId'] : null),
            service: isset($data['service']) ? (string) $data['service'] : 'default',
            environment: isset($data['environment']) ? (string) $data['environment'] : null,
            endpoint: isset($data['endpoint']) ? (string) $data['endpoint'] : 'https://ingest.phinehas.dev',
            syncGlobalFeed: (bool) ($data['sync_global_feed'] ?? $data['syncGlobalFeed'] ?? true),
            syncSettings: (bool) ($data['sync_settings'] ?? $data['syncSettings'] ?? true),
            syncIntervalMs: (int) ($data['sync_interval_ms'] ?? $data['syncIntervalMs'] ?? 60_000),
            batchSize: (int) ($data['batch_size'] ?? $data['batchSize'] ?? 50),
            flushIntervalMs: (int) ($data['flush_interval_ms'] ?? $data['flushIntervalMs'] ?? 2_000),
            maxQueueSize: (int) ($data['max_queue_size'] ?? $data['maxQueueSize'] ?? 1_000),
            verifyOnStart: (bool) ($data['verify_on_start'] ?? $data['verifyOnStart'] ?? false),
            onSyncError: is_callable($data['on_sync_error'] ?? $data['onSyncError'] ?? null)
                ? ($data['on_sync_error'] ?? $data['onSyncError'])
                : null,
            transport: is_callable($data['transport'] ?? null) ? $data['transport'] : null,
            cacheFile: isset($data['cache_file']) ? (string) $data['cache_file'] : null,
        );
    }
}
