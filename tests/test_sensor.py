"""Tests for the tcpdump output parser. tcpdump itself is never started."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from mirage.sensor import PAT  # noqa: E402


class SensorParserTests(unittest.TestCase):
    def test_parses_inbound_syn(self):
        line = ("12:00:00.000000 lo In  IP 192.0.2.30.54321 > 192.0.2.1.22: "
                "Flags [S], seq 1, win 1024, length 0")
        m = PAT.search(line)
        self.assertIsNotNone(m)
        self.assertEqual((m[1], int(m[2])), ("192.0.2.30", 22))

    def test_ignores_non_syn_packets(self):
        line = "12:00:00.000000 lo In  IP 192.0.2.30.54321 > 192.0.2.1.22: Flags [S.], seq 1"
        self.assertIsNone(PAT.search(line))


if __name__ == "__main__":
    unittest.main()
