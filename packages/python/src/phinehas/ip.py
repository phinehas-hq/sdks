"""
Shared IP Normalization and Exact/CIDR AllowList Matching
"""

import ipaddress
from functools import lru_cache
from typing import Optional, Sequence


def normalize_ip(ip: str) -> str:
    if not ip:
        return "127.0.0.1"
    cleaned = ip.strip()
    if cleaned.startswith("::ffff:"):
        cleaned = cleaned[7:]
    if "%" in cleaned:
        cleaned = cleaned.split("%", 1)[0]
    return cleaned or "127.0.0.1"


@lru_cache(maxsize=256)
def _parse_network(cidr: str) -> Optional[ipaddress._BaseNetwork]:
    try:
        return ipaddress.ip_network(cidr.strip(), strict=False)
    except ValueError:
        return None


def is_ip_allowed(ip: str, allow_list: Sequence[str]) -> bool:
    """Check whether an IP matches any exact IP, localhost alias, or IPv4/IPv6 CIDR."""
    normalized = normalize_ip(ip)
    parsed_ip: Optional[ipaddress._BaseAddress] = None
    try:
        parsed_ip = ipaddress.ip_address(normalized)
    except ValueError:
        parsed_ip = None

    for entry in allow_list:
        if not entry:
            continue
        cleaned = entry.strip()
        if "/" in cleaned:
            if parsed_ip is not None:
                network = _parse_network(cleaned)
                if network is not None and parsed_ip in network:
                    return True
            continue

        norm_allowed = normalize_ip(cleaned)
        if normalized == norm_allowed:
            return True
        if normalized in ("127.0.0.1", "::1") and norm_allowed in (
            "127.0.0.1",
            "::1",
            "localhost",
        ):
            return True

    return False
