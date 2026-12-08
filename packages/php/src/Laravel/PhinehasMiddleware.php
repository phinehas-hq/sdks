<?php

declare(strict_types=1);

namespace Phinehas\Laravel;

use Closure;
use Phinehas\ConsoleConfig;
use Phinehas\DefenseEngine;
use Phinehas\IpMatcher;
use Phinehas\Store\BanStoreInterface;
use Phinehas\Store\MemoryStore;
use Throwable;

final class PhinehasMiddleware
{
    private static ?BanStoreInterface $store = null;
    private DefenseEngine $engine;
    private bool $proxyTrust;
    private ?string $proxyHeader;
    private int $proxyDepth;

    public function __construct(?BanStoreInterface $customStore = null, ?array $configOverride = null)
    {
        $config = $configOverride ?? (function_exists('config') ? (array) config('phinehas', []) : []);

        $action = isset($config['action']) ? (string) $config['action'] : null;
        $ttl = isset($config['ttl']) ? (int) $config['ttl'] : null;
        $allowList = $config['allow_list'] ?? null;

        $proxy = $config['proxy'] ?? [];
        $this->proxyTrust = (bool) ($proxy['trust'] ?? false);
        $this->proxyHeader = $proxy['header'] ?? null;
        $this->proxyDepth = (int) ($proxy['depth'] ?? 0);

        $customTraps = $config['custom_traps'] ?? [];
        $excludeDefaults = array_key_exists('exclude_defaults', $config)
            ? (bool) $config['exclude_defaults']
            : null;
        $logging = $config['logging'] ?? [];

        if ($customStore !== null) {
            self::$store = $customStore;
        } elseif (self::$store === null) {
            self::$store = new MemoryStore(defaultTtlSeconds: $ttl ?? 86400);
        }

        $rawConsole = $config['console'] ?? null;
        $console = $rawConsole instanceof ConsoleConfig
            ? $rawConsole
            : (is_array($rawConsole) ? ConsoleConfig::fromArray($rawConsole) : null);

        $this->engine = new DefenseEngine(
            store: self::$store,
            action: $action,
            ttl: $ttl,
            customTraps: $customTraps,
            excludeDefaults: $excludeDefaults,
            allowList: $allowList,
            loggingEnabled: (bool) ($logging['enabled'] ?? true),
            loggingFormat: (string) ($logging['format'] ?? 'structured'),
            console: $console,
            sdkIdentifier: 'phinehas-laravel@1.0.0',
        );
    }

    public static function getStore(): BanStoreInterface
    {
        if (self::$store === null) {
            self::$store = new MemoryStore();
        }
        return self::$store;
    }

    private function extractClientIp(mixed $request): string
    {
        $socketIp = '127.0.0.1';
        if (is_object($request) && method_exists($request, 'ip')) {
            $socketIp = (string) $request->ip();
        } elseif (isset($_SERVER['REMOTE_ADDR'])) {
            $socketIp = (string) $_SERVER['REMOTE_ADDR'];
        }

        if (!$this->proxyTrust) {
            return IpMatcher::normalizeIp($socketIp);
        }

        if ($this->proxyHeader !== null && is_object($request) && method_exists($request, 'header')) {
            $customVal = $request->header($this->proxyHeader);
            if (is_string($customVal) && trim($customVal) !== '') {
                return IpMatcher::normalizeIp(explode(',', $customVal)[0]);
            }
        }

        if (is_object($request) && method_exists($request, 'header')) {
            $cf = $request->header('cf-connecting-ip');
            if (is_string($cf) && trim($cf) !== '') {
                return IpMatcher::normalizeIp(explode(',', $cf)[0]);
            }
        }

        return IpMatcher::normalizeIp($socketIp);
    }

    public function handle(mixed $request, Closure $next): mixed
    {
        try {
            $clientIp = $this->extractClientIp($request);
            $rawPath = '/';
            if (is_object($request)) {
                if (method_exists($request, 'path')) {
                    $rawPath = '/' . ltrim((string) $request->path(), '/');
                } elseif (method_exists($request, 'getRequestUri')) {
                    $rawPath = (string) parse_url((string) $request->getRequestUri(), PHP_URL_PATH);
                }
            }
            $method = is_object($request) && method_exists($request, 'method')
                ? (string) $request->method()
                : 'GET';

            $decision = $this->engine->evaluateRequest($clientIp, $rawPath, $method);
            if ($decision['is_blocked']) {
                return $this->enforceAction();
            }

            return $next($request);
        } catch (Throwable) {
            // Fail-open: security inspection must never take down host application
            return $next($request);
        }
    }

    public function terminate(mixed $request = null, mixed $response = null): void
    {
        $this->engine->flush();
    }

    public function verify(?string $projectIdOverride = null): array
    {
        return $this->engine->verify($projectIdOverride);
    }

    public function sync(): ?array
    {
        return $this->engine->sync();
    }

    public function flush(): ?array
    {
        return $this->engine->flush();
    }

    public function close(): void
    {
        $this->engine->close();
    }

    private function enforceAction(): mixed
    {
        if (function_exists('abort')) {
            abort(403, '', [
                'Content-Type' => 'text/plain',
                'Content-Length' => '0',
                'Connection' => 'close',
                'X-Phinehas-Verdict' => 'blocked',
            ]);
        }

        // Fallback for standalone/mock testing without Laravel runtime
        if (!headers_sent()) {
            http_response_code(403);
            header('Content-Type: text/plain');
            header('Content-Length: 0');
            header('Connection: close');
            header('X-Phinehas-Verdict: blocked');
        }
        return null;
    }
}
