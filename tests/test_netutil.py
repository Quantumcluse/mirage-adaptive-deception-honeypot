"""Tests for IP address normalisation (IPv4 and IPv6)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from mirage.netutil import family, normalize_ip, parse_ip  # noqa: E402


class NetUtilTests(unittest.TestCase):
    def test_ipv4(self):
        self.assertEqual(normalize_ip("192.0.2.1"), "192.0.2.1")
        self.assertEqual(family("192.0.2.1"), 4)

    def test_ipv6_is_compressed(self):
        self.assertEqual(normalize_ip("2001:0DB8:0:0:0:0:0:1"), "2001:db8::1")
        self.assertEqual(family("2001:db8::1"), 6)

    def test_ipv4_mapped_is_unwrapped(self):
        self.assertEqual(normalize_ip("::ffff:192.0.2.9"), "192.0.2.9")
        self.assertEqual(family("::ffff:192.0.2.9"), 4)

    def test_zone_id_is_dropped(self):
        self.assertEqual(normalize_ip("fe80::1%eth0"), "fe80::1")

    def test_invalid(self):
        for bad in ("", "1.2.3", "1.2.3.4/24", "example.org", "1.2.3.4; id", None, "::g"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                parse_ip(bad)


if __name__ == "__main__":
    unittest.main()
