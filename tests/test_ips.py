"""Unit tests for the IPS enforcer in dry-run mode.

subprocess.run is patched so that no firewall command can ever execute,
even if a test were misconfigured.
"""
import contextlib
import io
import logging
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from mirage import ips  # noqa: E402


class IPSDryRunTests(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.object(ips.subprocess, "run",
                                    side_effect=AssertionError("subprocess must not run in dry-run"))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.out = io.StringIO()
        redirect = contextlib.redirect_stdout(self.out)
        redirect.__enter__()
        self.addCleanup(redirect.__exit__, None, None, None)

    def test_block_returns_ttl_and_prints_iptables_rule(self):
        e = ips.IPS("iptables", live=False)
        self.assertEqual(e.block("192.0.2.10"), 300)
        self.assertTrue(e.is_blocked("192.0.2.10"))
        self.assertIn("[dry-run] iptables -A MIRAGE -s 192.0.2.10 -j DROP", self.out.getvalue())

    def test_safe_list_is_never_blocked(self):
        e = ips.IPS("iptables", live=False, safe=["192.0.2.1"])
        self.assertEqual(e.block("192.0.2.1"), 0)
        self.assertFalse(e.is_blocked("192.0.2.1"))

    def test_already_blocked_ip_is_not_blocked_twice(self):
        e = ips.IPS("iptables", live=False)
        e.block("192.0.2.11")
        self.assertEqual(e.block("192.0.2.11"), 0)

    def test_invalid_ip_is_rejected(self):
        e = ips.IPS("iptables", live=False)
        for bad in ("not-an-ip", "1.2.3.4; rm -rf /", "999.1.1.1"):
            with self.assertRaises(ValueError):
                e.block(bad)

    def test_repeat_offender_escalation_and_cap(self):
        e = ips.IPS("iptables", live=False)
        clock = [1000.0]
        with mock.patch.object(ips.time, "time", side_effect=lambda: clock[0]):
            ttls = []
            for _ in range(6):
                ttls.append(e.block("192.0.2.12"))
                clock[0] += ttls[-1] + 1
                e.reap()
                self.assertFalse(e.is_blocked("192.0.2.12"))
        self.assertEqual(ttls, [300, 1200, 4800, 19200, 76800, 86400])
        self.assertIn("[dry-run] iptables -D MIRAGE -s 192.0.2.12 -j DROP", self.out.getvalue())

    def test_reap_keeps_unexpired_blocks(self):
        e = ips.IPS("iptables", live=False)
        e.block("192.0.2.13")
        e.reap()
        self.assertTrue(e.is_blocked("192.0.2.13"))

    def test_firewalld_backend_uses_timed_rich_rule(self):
        e = ips.IPS("firewalld", live=False)
        e.block("192.0.2.14")
        self.assertIn('firewall-cmd --add-rich-rule=rule family="ipv4" source address="192.0.2.14" drop '
                      "--timeout=300", self.out.getvalue())

    def test_ipv6_iptables_uses_ip6tables(self):
        e = ips.IPS("iptables", live=False)
        self.assertEqual(e.block("2001:DB8::10"), 300)
        self.assertTrue(e.is_blocked("2001:db8::10"))
        self.assertIn("[dry-run] ip6tables -A MIRAGE -s 2001:db8::10 -j DROP", self.out.getvalue())

    def test_ipv6_firewalld_rule_family(self):
        e = ips.IPS("firewalld", live=False)
        e.block("2001:db8::11")
        self.assertIn('rule family="ipv6" source address="2001:db8::11" drop', self.out.getvalue())

    def test_ipv4_mapped_address_blocked_as_ipv4(self):
        e = ips.IPS("iptables", live=False)
        e.block("::ffff:192.0.2.15")
        self.assertTrue(e.is_blocked("192.0.2.15"))
        self.assertIn("[dry-run] iptables -A MIRAGE -s 192.0.2.15 -j DROP", self.out.getvalue())

    def test_ipv6_expiry_removes_ip6tables_rule(self):
        e = ips.IPS("iptables", live=False)
        clock = [1000.0]
        with mock.patch.object(ips.time, "time", side_effect=lambda: clock[0]):
            e.block("2001:db8::12")
            clock[0] += 301
            e.reap()
        self.assertIn("[dry-run] ip6tables -D MIRAGE -s 2001:db8::12 -j DROP", self.out.getvalue())

    def test_protected_address_classes_are_never_blocked(self):
        e = ips.IPS("iptables", live=False, safe=["10.20.0.0/16", "2001:db8:aa::/48"])
        cases = {"127.0.0.5": "loopback", "::1": "loopback", "169.254.1.1": "link-local",
                 "fe80::1": "link-local", "224.0.0.1": "multicast", "ff02::1": "multicast",
                 "0.0.0.0": "unspecified", "::": "unspecified", "240.0.0.1": "reserved",
                 "10.20.3.4": "safe-listed", "2001:db8:aa::7": "safe-listed",
                 "::ffff:10.20.3.4": "safe-listed"}
        for ip, why in cases.items():
            with self.subTest(ip=ip):
                self.assertEqual(e.protected_reason(ip), why)
                self.assertEqual(e.block(ip), 0)
        self.assertEqual(e.active, 0)
        self.assertIsNone(e.protected_reason("10.21.0.1"))

    def test_block_cap_limits_mass_blocking(self):
        e = ips.IPS("iptables", live=False, max_blocks=3)
        ttls = [e.block(f"198.51.100.{i}") for i in range(1, 6)]
        self.assertEqual(ttls, [300, 300, 300, 0, 0])
        self.assertEqual(e.active, 3)

    def test_max_ttl_caps_block_duration(self):
        e = ips.IPS("iptables", live=False)
        self.assertEqual(e.block("198.51.100.20", max_ttl=60), 60)


class FakeRunner:
    """Records commands; returns configured exit codes. Never touches the host."""

    def __init__(self, fail=()):
        self.calls, self.fail = [], list(fail)

    def __call__(self, cmd, **kw):
        self.calls.append(" ".join(cmd))
        rc = 1 if any(f in " ".join(cmd) for f in self.fail) else 0
        return ips.subprocess.CompletedProcess(cmd, rc, "", "simulated failure" if rc else "")


class IPSLiveModeWithFakeRunnerTests(unittest.TestCase):
    def setUp(self):
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)

    def test_init_flushes_stale_rules_and_hooks_chain(self):
        run = FakeRunner(fail=["-C INPUT"])  # jump missing -> inserted
        ips.IPS("iptables", live=True, runner=run)
        for tool in ("iptables", "ip6tables"):
            self.assertIn(f"{tool} -N MIRAGE", run.calls)
            self.assertIn(f"{tool} -F MIRAGE", run.calls)
            self.assertIn(f"{tool} -I INPUT 1 -j MIRAGE", run.calls)

    def test_failed_rule_is_not_recorded_as_blocked(self):
        run = FakeRunner(fail=["-A MIRAGE"])
        e = ips.IPS("iptables", live=True, runner=run)
        self.assertEqual(e.block("198.51.100.30"), 0)
        self.assertFalse(e.is_blocked("198.51.100.30"))
        self.assertEqual(e.failures, 1)
        self.assertEqual(e.strikes, {})

    def test_missing_binary_is_handled(self):
        def boom(cmd, **kw):
            raise FileNotFoundError(cmd[0])
        e = ips.IPS("firewalld", live=True, runner=boom)
        self.assertEqual(e.block("198.51.100.31"), 0)

    def test_shutdown_rolls_back_everything(self):
        run = FakeRunner()
        e = ips.IPS("iptables", live=True, runner=run)
        e.block("198.51.100.32")
        e.block("2001:db8::32")
        run.calls.clear()
        e.flush()
        for tool in ("iptables", "ip6tables"):
            self.assertIn(f"{tool} -F MIRAGE", run.calls)
            self.assertIn(f"{tool} -D INPUT -j MIRAGE", run.calls)
            self.assertIn(f"{tool} -X MIRAGE", run.calls)
        self.assertEqual(e.active, 0)

    def test_firewalld_shutdown_removes_rich_rules(self):
        run = FakeRunner()
        e = ips.IPS("firewalld", live=True, runner=run)
        e.block("198.51.100.33")
        e.flush()
        self.assertIn('firewall-cmd --remove-rich-rule=rule family="ipv4" '
                      'source address="198.51.100.33" drop', run.calls)


class InfrastructureDiscoveryTests(unittest.TestCase):
    def test_reads_gateways_and_resolvers(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        route = os.path.join(d, "route")
        route6 = os.path.join(d, "ipv6_route")
        resolv = os.path.join(d, "resolv.conf")
        with open(route, "w") as f:  # default via 192.168.1.1 (little-endian hex 0101A8C0)
            f.write("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\n"
                    "eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\n"
                    "eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\n")
        with open(route6, "w") as f:  # default via fe80::1 and via 2001:db8::1
            f.write("00000000000000000000000000000000 00 00000000000000000000000000000000 00 "
                    "fe800000000000000000000000000001 00000400 00000001 00000000 00450003 eth0\n"
                    "00000000000000000000000000000000 00 00000000000000000000000000000000 00 "
                    "20010db8000000000000000000000001 00000400 00000001 00000000 00450003 eth0\n")
        with open(resolv, "w") as f:
            f.write("# comment\nnameserver 9.9.9.9\nnameserver 2620:fe::fe\nsearch lan\n")
        found = ips.discover_infrastructure(route, route6, resolv)
        self.assertEqual(set(found), {"192.168.1.1", "fe80::1", "2001:db8::1", "9.9.9.9",
                                      "2620:fe::fe"})

    def test_missing_files_are_ignored(self):
        self.assertEqual(ips.discover_infrastructure("/nonexistent/a", "/nonexistent/b",
                                                     "/nonexistent/c"), [])



class StrikeHistoryTests(unittest.TestCase):
    def setUp(self):
        self.out = io.StringIO()
        r = contextlib.redirect_stdout(self.out)
        r.__enter__()
        self.addCleanup(r.__exit__, None, None, None)

    def test_strikes_decay_after_quiet_period(self):
        e = ips.IPS("iptables", live=False)
        clock = [1000.0]
        with mock.patch.object(ips.time, "time", side_effect=lambda: clock[0]):
            self.assertEqual(e.block("198.51.100.40"), 300)
            clock[0] += 301
            e.reap()
            self.assertEqual(e.block("198.51.100.40"), 1200)  # repeat offender
            clock[0] += ips.STRIKE_MEMORY + 1201
            e.reap()
            self.assertEqual(e.block("198.51.100.40"), 300)  # history forgotten

    def test_strike_records_are_bounded(self):
        e = ips.IPS("iptables", live=False, max_blocks=10**6)
        with mock.patch.object(ips, "MAX_STRIKE_RECORDS", 5):
            for i in range(20):
                e.block(f"198.51.100.{i + 1}")
        self.assertEqual(len(e.strikes), 5)
        self.assertIn("198.51.100.20", e.strikes)

if __name__ == "__main__":
    unittest.main()
