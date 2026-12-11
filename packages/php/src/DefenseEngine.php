<?php

declare(strict_types=1);

namespace Phinehas;

use DateTimeImmutable;
use DateTimeZone;
use Phinehas\Store\BanStoreInterface;
use Phinehas\Store\MemoryStore;
use RuntimeException;

final class DefenseEngine
{
    public readonly BanStoreInterface $store;
    public readonly ThreatEvaluator $evaluator;
    public readonly Logger $logger;
    private string $storeName;
    private string $action;
    private bool $explicitAction;
    private ?int $ttl;
    private bool $explicitTtl;
    private array $allowList;
    private bool $explicitExcludeDefaults;
    public ?ConsoleClient $consoleClient = null;

    public function __construct(
        ?BanStoreInterface $store = null,
        ?string $action = null,
        ?int $ttl = null,
        array $customTraps = [],
        ?bool $excludeDefaults = null,
        ?array $allowList = null,
        bool $loggingEnabled = true,
        string $loggingFormat = 'structured',
        ConsoleConfig|array|null $console = null,
        string $sdkIdentifier = 'phinehas-php@1.0.0',
    ) {
        $this->explicitAction = $action !== null;
        $this->action = $action ?? 'reject';
        $this->explicitTtl = $ttl !== null;
        $this->ttl = $ttl ?? 86400;
        $this->allowList = $allowList ?? [];
        $this->explicitExcludeDefaults = $excludeDefaults !== null;

        $this->store = $store ?? new MemoryStore(defaultTtlSeconds: $this->ttl);
        $this->storeName = $store !== null ? 'custom' : 'memory';
        $this->evaluator = new ThreatEvaluator($customTraps, $excludeDefaults ?? false);
        $this->logger = new Logger(enabled: $loggingEnabled, format: $loggingFormat);

        $consoleCfg = $console instanceof ConsoleConfig
            ? $console
            : (is_array($console) ? ConsoleConfig::fromArray($console) : null);

        if ($consoleCfg !== null && $consoleCfg->apiKey !== null && trim($consoleCfg->apiKey) !== '') {
            $this->consoleClient = new ConsoleClient($consoleCfg, $sdkIdentifier);
            if ($consoleCfg->verifyOnStart) {
                try {
                    $this->consoleClient->verify();
                } catch (\Throwable) {
                    // Fail-open on startup verify error
                }
            }
            if (($consoleCfg->syncGlobalFeed || $consoleCfg->syncSettings) && !$this->consoleClient->hasSynced) {
                $this->consoleClient->syncOnce();
            }
        }
    }

    private function effectiveAction(): string
    {
        if ($this->explicitAction || $this->consoleClient === null || !$this->consoleClient->hasSynced) {
            return $this->action;
        }
        return $this->consoleClient->defaultAction !== '' ? $this->consoleClient->defaultAction : $this->action;
    }

    private function effectiveTtl(): ?int
    {
        if ($this->explicitTtl || $this->consoleClient === null || !$this->consoleClient->hasSynced) {
            return $this->ttl;
        }
        return $this->consoleClient->banDurationSeconds > 0 ? $this->consoleClient->banDurationSeconds : $this->ttl;
    }

    private function emitStrike(
        string $ip,
        string $path,
        string $normalizedPath,
        string $method,
        array $headers,
        string $ruleMatched,
        string $source,
        string $action,
        ?int $ttl,
        bool $sendToConsole,
        bool $isRepeatBlock = false,
    ): void {
        $strike = new StrikeEvent(
            ip: $ip,
            path: $path,
            method: $method,
            headers: $headers,
            ruleMatched: $ruleMatched,
            timestamp: (new DateTimeImmutable('now', new DateTimeZone('UTC')))->format(DateTimeImmutable::ATOM),
            normalizedPath: $normalizedPath,
            source: $source,
        );
        $this->logger->logStrike($strike, $action, $this->storeName, $ttl);
        if ($sendToConsole && $this->consoleClient !== null) {
            if ($isRepeatBlock) {
                $this->consoleClient->enqueueRepeatBlock($strike, $action, $this->storeName, $ttl);
            } else {
                $this->consoleClient->enqueueStrike($strike, $action, $this->storeName, $ttl);
            }
        }
    }

    /**
     * @return array{is_blocked: bool, action: string, rule_matched: ?string, source: ?string, normalized_path: string}
     */
    public function evaluateRequest(
        string $ip,
        string $rawPath,
        string $method = 'GET',
        array $headers = [],
    ): array {
        $normIp = IpMatcher::normalizeIp($ip);
        $action = $this->effectiveAction();
        $ttl = $this->effectiveTtl();

        // 1. Local allowList U Synced project whitelist ALWAYS wins
        if (IpMatcher::isIpAllowed($normIp, $this->allowList)) {
            return [
                'is_blocked' => false,
                'action' => $action,
                'rule_matched' => null,
                'source' => null,
                'normalized_path' => $rawPath,
            ];
        }
        if ($this->consoleClient !== null &&
            $this->consoleClient->hasSynced &&
            IpMatcher::isIpAllowed($normIp, $this->consoleClient->whitelist)) {
            return [
                'is_blocked' => false,
                'action' => $action,
                'rule_matched' => null,
                'source' => null,
                'normalized_path' => $rawPath,
            ];
        }

        // 2. Local BanStore
        if ($this->store->isBanned($normIp)) {
            $normPath = Normalizer::normalize($rawPath);
            $this->emitStrike(
                $normIp,
                $rawPath,
                $normPath,
                $method,
                $headers,
                'explicit_trap',
                'local_rule',
                $action,
                $ttl,
                true,
                true,
            );
            return [
                'is_blocked' => true,
                'action' => $action,
                'rule_matched' => 'explicit_trap',
                'source' => 'local_rule',
                'normalized_path' => $normPath,
            ];
        }

        // 3. Synced Global Threat IP Feed
        if ($this->consoleClient !== null &&
            $this->consoleClient->hasSynced &&
            $this->consoleClient->globalFeedEnabled &&
            !$this->consoleClient->globalFeedPaused &&
            isset($this->consoleClient->globalIps[$normIp])) {
            $this->store->ban($normIp, $ttl);
            $this->emitStrike(
                $normIp,
                $rawPath,
                $rawPath,
                $method,
                $headers,
                'global_feed',
                'global_feed',
                $action,
                $ttl,
                true,
            );
            return [
                'is_blocked' => true,
                'action' => $action,
                'rule_matched' => 'global_feed',
                'source' => 'global_feed',
                'normalized_path' => $rawPath,
            ];
        }

        // 4. ThreatEvaluator (local + synced traps)
        $extraTraps = [];
        $excludeOverride = null;
        if ($this->consoleClient !== null && $this->consoleClient->hasSynced) {
            $extraTraps = $this->consoleClient->customTraps;
            if (!$this->explicitExcludeDefaults) {
                $excludeOverride = $this->consoleClient->excludeDefaultTraps;
            }
        }

        $eval = $this->evaluator->evaluate($rawPath, $extraTraps, $excludeOverride);
        if ($eval['is_blocked']) {
            $this->store->ban($normIp, $ttl);
            $this->emitStrike(
                $normIp,
                $rawPath,
                $eval['normalized_path'],
                $method,
                $headers,
                $eval['rule_matched'],
                'local_rule',
                $action,
                $ttl,
                true,
            );
            return [
                'is_blocked' => true,
                'action' => $action,
                'rule_matched' => $eval['rule_matched'],
                'source' => 'local_rule',
                'normalized_path' => $eval['normalized_path'],
            ];
        }

        return [
            'is_blocked' => false,
            'action' => $action,
            'rule_matched' => null,
            'source' => null,
            'normalized_path' => $eval['normalized_path'],
        ];
    }

    public function verify(?string $projectIdOverride = null): array
    {
        if ($this->consoleClient === null) {
            throw new RuntimeException('Phinehas verify() requires console api_key to be configured.');
        }
        return $this->consoleClient->verify($projectIdOverride);
    }

    public function sync(): ?array
    {
        return $this->consoleClient?->syncOnce();
    }

    public function flush(): ?array
    {
        return $this->consoleClient?->flush();
    }

    public function close(): void
    {
        $this->consoleClient?->close();
    }
}
