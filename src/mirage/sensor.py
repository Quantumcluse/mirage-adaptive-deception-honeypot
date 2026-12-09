"""Passive SYN sensor: inbound SYN-only packets (IPv4 and IPv6) via tcpdump."""
from __future__ import annotations

import asyncio
import re

from .netutil import normalize_ip

# IPv4: TCP flags via the tcp[] accessor. IPv6: libpcap's tcp[] accessor does not
# support IPv6, so read the flags byte directly: fixed 40-byte header, next
# header 6 (TCP), flags at TCP offset 13 -> ip6[53]; SYN set, ACK clear.
# Packets with IPv6 extension headers before TCP are not matched.
BPF_FILTER = ("(tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn) or "
              "(ip6 and ip6[6] == 6 and (ip6[53] & 0x12) == 0x02)")

# "IP 192.0.2.30.54321 > 192.0.2.1.22: Flags [S], ..." or
# "IP6 2001:db8::30.54321 > 2001:db8::1.22: Flags [S], ..."
# [S] plain SYN; [SE]/[SEW] ECN-setup SYN (as sent by nmap and modern stacks)
PAT = re.compile(r"\bIP6? (\S+)\.(\d+) > (\S+)\.(\d+): Flags \[S[EW]*\]")


def parse_line(line: str):
    """Return (source address, destination port) for a SYN line, else None."""
    m = PAT.search(line)
    if not m:
        return None
    try:
        src = normalize_ip(m[1])
        port = int(m[4])
    except ValueError:
        return None
    if not 0 < port < 65536:
        return None
    return src, port


def tcpdump_command(interface: str = "any") -> list:
    return ["tcpdump", "-l", "-nn", "-i", interface, "-Q", "in", BPF_FILTER]


async def syn_sensor(emit, ignore_ports):
    proc = await asyncio.create_subprocess_exec(
        *tcpdump_command(),
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
    )
    async for raw in proc.stdout:
        parsed = parse_line(raw.decode(errors="replace"))
        if parsed and parsed[1] not in ignore_ports:
            emit({"type": "syn", "src": parsed[0], "port": parsed[1]})
