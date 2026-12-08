<?php

declare(strict_types=1);

namespace Phinehas\Symfony;

use Phinehas\ConsoleConfig;
use Phinehas\DefenseEngine;
use Phinehas\Store\BanStoreInterface;
use Throwable;

final class PhinehasListener
{
    private DefenseEngine $engine;

    public function __construct(
        ?BanStoreInterface $store = null,
        array $allowList = ['127.0.0.1', '::1'],
        int $ttl = 86400,
        array $customTraps = [],
        ConsoleConfig|array|null $console = null,
        bool $loggingEnabled = true,
    ) {
        $this->engine = new DefenseEngine(
            store: $store,
            action: 'reject',
            ttl: $ttl,
            customTraps: $customTraps,
            allowList: $allowList,
            loggingEnabled: $loggingEnabled,
            console: $console,
            sdkIdentifier: 'phinehas-symfony@1.0.0',
        );
    }

    public function onKernelRequest(mixed $event): void
    {
        try {
            if (!is_object($event) || !method_exists($event, 'getRequest')) {
                return;
            }

            $request = $event->getRequest();
            $clientIp = method_exists($request, 'getClientIp') ? (string) $request->getClientIp() : '127.0.0.1';
            $rawPath = method_exists($request, 'getPathInfo') ? (string) $request->getPathInfo() : '/';
            $method = method_exists($request, 'getMethod') ? (string) $request->getMethod() : 'GET';

            $decision = $this->engine->evaluateRequest($clientIp, $rawPath, $method);
            if ($decision['is_blocked']) {
                $this->blockEvent($event);
            }
        } catch (Throwable) {
            // Fail-open
        }
    }

    public function onKernelTerminate(mixed $event = null): void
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

    private function blockEvent(mixed $event): void
    {
        if (class_exists('\\Symfony\\Component\\HttpFoundation\\Response') && method_exists($event, 'setResponse')) {
            $response = new \Symfony\Component\HttpFoundation\Response('', 403, [
                'Content-Type' => 'text/plain',
                'Content-Length' => '0',
                'Connection' => 'close',
                'X-Phinehas-Verdict' => 'blocked',
            ]);
            $event->setResponse($response);
        }
    }
}
