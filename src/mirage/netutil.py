"""IP address helpers shared by the decoys, sensor, profiler and IPS."""
from __future__ import annotations

import ipaddress


def parse_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Parse an address, dropping any IPv6 zone and unwrapping IPv4-mapped IPv6.

    ``::ffff:192.0.2.1`` (how a dual-stack socket reports an IPv4 peer) becomes
    ``192.0.2.1`` so that one host is always tracked and blocked under one key.
    Raises ValueError for anything that is not a single IP address.
    """
    if not isinstance(value, str):
        raise ValueError(f"not an IP address: {value!r}")
    addr = ipaddress.ip_address(value.split("%", 1)[0])
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def normalize_ip(value: str) -> str:
    """Canonical text form of an address (see :func:`parse_ip`)."""
    return str(parse_ip(value))


def family(value: str) -> int:
    """4 or 6."""
    return parse_ip(value).version
