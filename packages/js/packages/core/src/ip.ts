/**
 * Cross-Runtime IP Normalization and Exact/CIDR AllowList Matching
 */

export function normalizeIp(ip: string): string {
  if (!ip) return '127.0.0.1';
  let cleaned = ip.trim();
  if (cleaned.startsWith('::ffff:')) {
    cleaned = cleaned.substring(7);
  }
  const zoneIdx = cleaned.indexOf('%');
  if (zoneIdx !== -1) {
    cleaned = cleaned.slice(0, zoneIdx);
  }
  return cleaned;
}

function parseIpv4(ip: string): bigint | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let value = 0n;
  for (const part of parts) {
    if (!/^\d+$/.test(part)) return null;
    const num = Number(part);
    if (num < 0 || num > 255) return null;
    value = (value << 8n) | BigInt(num);
  }
  return value;
}

function parseIpv6(ip: string): bigint | null {
  let target = ip.toLowerCase();
  const lastColon = target.lastIndexOf(':');
  if (lastColon !== -1 && target.slice(lastColon + 1).includes('.')) {
    const ipv4 = parseIpv4(target.slice(lastColon + 1));
    if (ipv4 === null) return null;
    const hi = ((ipv4 >> 16n) & 0xffffn).toString(16);
    const lo = (ipv4 & 0xffffn).toString(16);
    target = `${target.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const doubleColonParts = target.split('::');
  if (doubleColonParts.length > 2) return null;

  const parseGroups = (seg: string): bigint[] | null => {
    if (!seg) return [];
    const groups = seg.split(':');
    const out: bigint[] = [];
    for (const g of groups) {
      if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
      out.push(BigInt(parseInt(g, 16)));
    }
    return out;
  };

  let groups: bigint[];
  if (doubleColonParts.length === 2) {
    const left = parseGroups(doubleColonParts[0]);
    const right = parseGroups(doubleColonParts[1]);
    if (!left || !right) return null;
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    groups = [...left, ...Array<bigint>(missing).fill(0n), ...right];
  } else {
    const parsed = parseGroups(target);
    if (!parsed || parsed.length !== 8) return null;
    groups = parsed;
  }

  let value = 0n;
  for (const g of groups) {
    value = (value << 16n) | g;
  }
  return value;
}

function matchesCidr(ip: string, cidr: string): boolean {
  const slashIdx = cidr.indexOf('/');
  if (slashIdx === -1) return false;
  const networkStr = normalizeIp(cidr.slice(0, slashIdx));
  const prefixRaw = cidr.slice(slashIdx + 1).trim();
  if (!/^\d+$/.test(prefixRaw)) return false;
  const prefix = Number(prefixRaw);

  const ip4 = parseIpv4(ip);
  const net4 = parseIpv4(networkStr);
  if (ip4 !== null && net4 !== null) {
    if (prefix < 0 || prefix > 32) return false;
    const shift = BigInt(32 - prefix);
    return (ip4 >> shift) === (net4 >> shift);
  }

  const ip6 = parseIpv6(ip);
  const net6 = parseIpv6(networkStr);
  if (ip6 !== null && net6 !== null) {
    if (prefix < 0 || prefix > 128) return false;
    const shift = BigInt(128 - prefix);
    return (ip6 >> shift) === (net6 >> shift);
  }

  return false;
}

/**
 * Checks whether an IP address matches any exact entry, localhost alias, or IPv4/IPv6 CIDR.
 */
export function isIpAllowed(ip: string, allowList: readonly string[]): boolean {
  const normalized = normalizeIp(ip);

  for (const entry of allowList) {
    if (!entry) continue;
    const trimmed = entry.trim();
    if (trimmed.includes('/')) {
      if (matchesCidr(normalized, trimmed)) {
        return true;
      }
      continue;
    }

    const normalizedAllowed = normalizeIp(trimmed);
    if (normalized === normalizedAllowed) {
      return true;
    }

    if (
      (normalized === '127.0.0.1' || normalized === '::1') &&
      (normalizedAllowed === '127.0.0.1' ||
        normalizedAllowed === '::1' ||
        normalizedAllowed === 'localhost')
    ) {
      return true;
    }
  }

  return false;
}
