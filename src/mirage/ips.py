"""Timed IP blocking with escalation, safeguards and full rollback.

Safety properties:

* dry-run unless ``live=True``: commands are printed, never executed;
* every address is parsed with :mod:`ipaddress` and commands are argument
  lists (no shell), so attacker input cannot inject options or commands;
* protected addresses are never blocked: configured safe networks (CIDR),
  loopback, link-local, multicast, unspecified and reserved addresses, and
  optionally the host's gateways and DNS resolvers;
* a cap on simultaneous blocks limits the damage of a spoofing flood;
* a failed firewall command is reported and the address is *not* recorded
  as blocked;
* rules left over from a crashed run are flushed at start-up, and shutdown
  removes every rule, the INPUT jump and the MIRAGE chain.
"""
from __future__ import annotations

import ipaddress
import logging
import subprocess
import time
from collections import OrderedDict

from .netutil import parse_ip

log = logging.getLogger("mirage.ips")

IPTABLES = {4: "iptables", 6: "ip6tables"}
CHAIN = "MIRAGE"
BASE_TTL, MAX_TTL = 300, 86400
STRIKE_MEMORY = 7 * 86400   # repeat-offender history is forgotten after a quiet week
MAX_STRIKE_RECORDS = 10000


def parse_networks(values) -> list:
    """Parse addresses/CIDRs ("10.0.0.0/8", "2001:db8::/32", "192.0.2.1")."""
    nets = []
    for v in values:
        net = ipaddress.ip_network(v.split("%", 1)[0], strict=False)
        if isinstance(net, ipaddress.IPv6Network) and net.prefixlen == 128 \
                and net.network_address.ipv4_mapped is not None:
            net = ipaddress.ip_network(net.network_address.ipv4_mapped)
        nets.append(net)
    return nets


def _hex_ipv4_le(h: str):
    return ipaddress.IPv4Address(bytes.fromhex(h)[::-1])


def discover_infrastructure(route="/proc/net/route", route6="/proc/net/ipv6_route",
                            resolv="/etc/resolv.conf") -> list:
    """Default gateways and DNS resolvers of this host (Linux), as address strings.

    Blocking these would cut the host off; they are also the addresses an
    attacker is most likely to spoof. Missing files are ignored.
    """
    found = set()
    try:
        with open(route) as f:
            next(f, None)
            for line in f:
                parts = line.split()
                if len(parts) > 3 and parts[1] == "00000000" and int(parts[3], 16) & 0x2:
                    found.add(str(_hex_ipv4_le(parts[2])))
    except (OSError, ValueError):
        pass
    try:
        with open(route6) as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 5 and parts[0] == "0" * 32 and parts[1] == "00" \
                        and parts[4] != "0" * 32:
                    found.add(str(ipaddress.IPv6Address(bytes.fromhex(parts[4]))))
    except (OSError, ValueError):
        pass
    try:
        with open(resolv) as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    try:
                        found.add(str(parse_ip(parts[1])))
                    except ValueError:
                        pass
    except OSError:
        pass
    return sorted(found)


class IPS:
    """Firewall enforcement. Dry-run by default; real rules only with live=True."""

    def __init__(self, backend="iptables", live=False, safe=(), max_blocks=1000,
                 runner=subprocess.run):
        if backend not in ("iptables", "firewalld"):
            raise ValueError(f"unknown backend {backend!r}")
        self.backend, self.live, self.max_blocks = backend, live, max_blocks
        self.safe = parse_networks(safe)
        self.runner = runner
        self.until = {}
        self.strikes: OrderedDict = OrderedDict()  # ip -> (count, last block time)
        self.failures = 0
        self._cap_warned = False
        if live and backend == "iptables":
            for tool in IPTABLES.values():
                self._run([tool, "-N", CHAIN], quiet=True)  # fails harmlessly if it exists
                stale = self._run([tool, "-F", CHAIN])       # rules left by a crashed run
                if stale != 0:
                    raise RuntimeError(f"cannot initialise {tool} chain {CHAIN}")
                if self._run([tool, "-C", "INPUT", "-j", CHAIN], quiet=True) != 0:
                    if self._run([tool, "-I", "INPUT", "1", "-j", CHAIN]) != 0:
                        raise RuntimeError(f"cannot hook {CHAIN} into {tool} INPUT")

    # -- helpers ---------------------------------------------------------
    def _run(self, cmd, quiet=False) -> int:
        if not self.live:
            print("   [dry-run]", " ".join(cmd))
            return 0
        try:
            r = self.runner(cmd, capture_output=True, text=True, timeout=15)
        except (OSError, subprocess.TimeoutExpired) as e:
            log.error("firewall command failed to run: %s: %s", " ".join(cmd), e)
            return 127
        if r.returncode and not quiet:
            log.error("firewall command failed (%d): %s: %s", r.returncode, " ".join(cmd),
                      (r.stderr or "").strip()[:200])
        return r.returncode

    def add_safe(self, values):
        self.safe.extend(parse_networks(values))

    def protected_reason(self, ip: str):
        """Why *ip* must never be blocked, or None."""
        addr = parse_ip(ip)
        for net in self.safe:
            if addr.version == net.version and addr in net:
                return "safe-listed"
        for attr in ("is_loopback", "is_link_local", "is_multicast", "is_unspecified",
                     "is_reserved"):
            if getattr(addr, attr):
                return attr[3:].replace("_", "-")
        if addr.version == 4 and addr == ipaddress.IPv4Address("255.255.255.255"):
            return "broadcast"
        return None

    def is_blocked(self, ip):
        return ip in self.until

    @property
    def active(self) -> int:
        return len(self.until)

    # -- enforcement -----------------------------------------------------
    def block(self, ip, max_ttl=None) -> int:
        """Block *ip*; returns the TTL in seconds, or 0 if nothing was blocked."""
        addr = parse_ip(ip)  # validate; list-style subprocess => no shell injection
        ip, fam = str(addr), addr.version
        reason = self.protected_reason(ip)
        if reason:
            log.info("not blocking %s: %s", ip, reason)
            return 0
        if ip in self.until:
            return 0
        if len(self.until) >= self.max_blocks:
            if not self._cap_warned:
                log.warning("block limit (%d) reached; further blocks suppressed", self.max_blocks)
                self._cap_warned = True
            return 0
        now = time.time()
        n, last = self.strikes.get(ip, (0, 0.0))
        if now - last > STRIKE_MEMORY:
            n = 0
        ttl = min(BASE_TTL * 4 ** n, MAX_TTL)
        if max_ttl is not None:
            ttl = min(ttl, max_ttl)
        if self.backend == "iptables":
            rc = self._run([IPTABLES[fam], "-A", CHAIN, "-s", ip, "-j", "DROP"])
        else:  # firewalld: rich rules do not apply to loopback traffic
            rc = self._run(["firewall-cmd", f"--add-rich-rule={self._rich(ip, fam)}",
                            f"--timeout={ttl}"])
        if rc != 0:
            self.failures += 1
            return 0
        self.strikes[ip] = (n + 1, now)
        self.strikes.move_to_end(ip)
        while len(self.strikes) > MAX_STRIKE_RECORDS:
            self.strikes.popitem(last=False)
        self.until[ip] = now + ttl
        return ttl

    @staticmethod
    def _rich(ip, fam):
        return f'rule family="ipv{fam}" source address="{ip}" drop'

    def _unblock(self, ip):
        fam = parse_ip(ip).version
        if self.backend == "iptables":
            return self._run([IPTABLES[fam], "-D", CHAIN, "-s", ip, "-j", "DROP"])
        return self._run(["firewall-cmd", f"--remove-rich-rule={self._rich(ip, fam)}"],
                         quiet=True)

    def reap(self):
        now = time.time()
        if len(self.until) < self.max_blocks:
            self._cap_warned = False
        for ip, t in list(self.until.items()):
            if now >= t:
                del self.until[ip]
                if self.backend == "iptables":  # firewalld rules expire via --timeout
                    self._unblock(ip)

    def flush(self):
        """Remove every rule Mirage added (called on shutdown)."""
        if self.backend == "firewalld":
            for ip in list(self.until):
                self._unblock(ip)
        elif self.live:
            for tool in IPTABLES.values():
                self._run([tool, "-F", CHAIN])
                self._run([tool, "-D", "INPUT", "-j", CHAIN], quiet=True)
                self._run([tool, "-X", CHAIN], quiet=True)
        self.until.clear()
