"""Unit tests for the IPS enforcer in dry-run mode.

subprocess.run is patched so that no firewall command can ever execute,
even if a test were misconfigured.
"""
import contextlib
import io
import os
import sys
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


if __name__ == "__main__":
    unittest.main()
