import subprocess, time

from .netutil import parse_ip

IPTABLES = {4: "iptables", 6: "ip6tables"}


class IPS:
    """Timed IP blocking with escalation. Dry-run by default; real rules only with --live."""

    def __init__(self, backend="iptables", live=False, safe=()):
        self.backend, self.live, self.safe = backend, live, set(safe)
        self.until, self.strikes = {}, {}
        if live and backend == "iptables":
            for tool in IPTABLES.values():
                self._run([tool, "-N", "MIRAGE"])
                if self._run([tool, "-C", "INPUT", "-j", "MIRAGE"]) != 0:
                    self._run([tool, "-I", "INPUT", "1", "-j", "MIRAGE"])

    def _run(self, cmd):
        if not self.live:
            print("   [dry-run]", " ".join(cmd))
            return 0
        return subprocess.run(cmd, capture_output=True).returncode

    def is_blocked(self, ip):
        return ip in self.until

    def block(self, ip):
        addr = parse_ip(ip)  # validate; list-style subprocess => no shell injection
        ip, fam = str(addr), addr.version
        if ip in self.safe or ip in self.until:
            return 0
        n = self.strikes.get(ip, 0)
        self.strikes[ip] = n + 1
        ttl = min(300 * 4 ** n, 86400)  # 5 min, 20 min, 80 min ...
        self.until[ip] = time.time() + ttl
        if self.backend == "iptables":
            self._run([IPTABLES[fam], "-A", "MIRAGE", "-s", ip, "-j", "DROP"])
        else:  # firewalld: rich rules do not apply to loopback traffic
            rule = f'rule family="ipv{fam}" source address="{ip}" drop'
            self._run(["firewall-cmd", f"--add-rich-rule={rule}", f"--timeout={ttl}"])
        return ttl

    def reap(self):
        for ip, t in list(self.until.items()):
            if time.time() >= t:
                del self.until[ip]
                if self.backend == "iptables":
                    self._run([IPTABLES[parse_ip(ip).version], "-D", "MIRAGE", "-s", ip, "-j", "DROP"])

    def flush(self):
        if self.live and self.backend == "iptables":
            for tool in IPTABLES.values():
                self._run([tool, "-F", "MIRAGE"])
