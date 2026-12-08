<?php

declare(strict_types=1);

namespace Phinehas;

final class IpMatcher
{
    public static function normalizeIp(string $ip): string
    {
        $cleaned = trim($ip);
        if ($cleaned === '') {
            return '127.0.0.1';
        }
        if (str_starts_with($cleaned, '::ffff:')) {
            $cleaned = substr($cleaned, 7);
        }
        $pct = strpos($cleaned, '%');
        if ($pct !== false) {
            $cleaned = substr($cleaned, 0, $pct);
        }
        return $cleaned !== '' ? $cleaned : '127.0.0.1';
    }

    public static function isIpAllowed(string $ip, array $allowList): bool
    {
        $norm = self::normalizeIp($ip);

        foreach ($allowList as $entry) {
            if (!is_string($entry)) {
                continue;
            }
            $trimmed = trim($entry);
            if ($trimmed === '') {
                continue;
            }
            if (str_contains($trimmed, '/')) {
                if (self::matchesCidr($norm, $trimmed)) {
                    return true;
                }
                continue;
            }

            $normAllowed = self::normalizeIp($trimmed);
            if ($norm === $normAllowed) {
                return true;
            }
            if (($norm === '127.0.0.1' || $norm === '::1') &&
                ($normAllowed === '127.0.0.1' || $normAllowed === '::1' || $normAllowed === 'localhost')) {
                return true;
            }
        }

        return false;
    }

    private static function matchesCidr(string $ip, string $cidr): bool
    {
        [$subnetRaw, $prefixRaw] = explode('/', $cidr, 2);
        if (!ctype_digit(trim($prefixRaw))) {
            return false;
        }
        $prefix = (int) trim($prefixRaw);
        $ipBin = @inet_pton($ip);
        $netBin = @inet_pton(self::normalizeIp($subnetRaw));
        if ($ipBin === false || $netBin === false || strlen($ipBin) !== strlen($netBin)) {
            return false;
        }

        $maxBits = strlen($ipBin) * 8;
        if ($prefix < 0 || $prefix > $maxBits) {
            return false;
        }

        $fullBytes = intdiv($prefix, 8);
        $remBits = $prefix % 8;

        for ($i = 0; $i < $fullBytes; $i++) {
            if ($ipBin[$i] !== $netBin[$i]) {
                return false;
            }
        }
        if ($remBits > 0) {
            $mask = (0xFF << (8 - $remBits)) & 0xFF;
            if ((ord($ipBin[$fullBytes]) & $mask) !== (ord($netBin[$fullBytes]) & $mask)) {
                return false;
            }
        }

        return true;
    }
}
