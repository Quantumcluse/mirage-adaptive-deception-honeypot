"""Tests for the tcpdump output parser. tcpdump itself is never started."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from mirage.sensor import BPF_FILTER, parse_line, tcpdump_command  # noqa: E402


class SensorParserTests(unittest.TestCase):
    def test_parses_inbound_ipv4_syn(self):
        line = ("12:00:00.000000 lo In  IP 192.0.2.30.54321 > 192.0.2.1.22: "
                "Flags [S], seq 1, win 1024, length 0")
        self.assertEqual(parse_line(line), ("192.0.2.30", 22))

    def test_parses_inbound_ipv6_syn(self):
        line = ("12:00:00.000000 eth0 In  IP6 2001:db8::30.54321 > 2001:db8::1.443: "
                "Flags [S], seq 1, win 64800, options [mss 1440], length 0")
        self.assertEqual(parse_line(line), ("2001:db8::30", 443))

    def test_parses_full_ipv6_and_normalises(self):
        line = "IP6 2001:0db8:0000:0000:0000:0000:0000:0030.1025 > 2001:db8::1.80: Flags [S], seq 9"
        self.assertEqual(parse_line(line), ("2001:db8::30", 80))

    def test_ecn_setup_syn_is_a_syn(self):
        line = "IP 198.51.100.7.40000 > 192.0.2.1.25: Flags [SEW], seq 1, length 0"
        self.assertEqual(parse_line(line), ("198.51.100.7", 25))

    def test_ignores_non_syn_packets(self):
        for flags in ("S.", ".", "R", "F.", "P."):
            line = f"IP 192.0.2.30.54321 > 192.0.2.1.22: Flags [{flags}], seq 1"
            self.assertIsNone(parse_line(line), flags)

    def test_ignores_garbage_and_invalid_addresses(self):
        for line in ("", "tcpdump: listening on any", "IP 999.1.1.1.5 > 192.0.2.1.22: Flags [S]",
                     "IP 192.0.2.1.5 > 192.0.2.1.99999: Flags [S]"):
            self.assertIsNone(parse_line(line), line)

    def test_tcpdump_command_covers_both_families(self):
        cmd = tcpdump_command()
        self.assertEqual(cmd[0], "tcpdump")
        self.assertIn("-Q", cmd)
        self.assertEqual(cmd[-1], BPF_FILTER)
        self.assertIn("tcp-syn", BPF_FILTER)
        self.assertIn("ip6[53]", BPF_FILTER)


if __name__ == "__main__":
    unittest.main()
