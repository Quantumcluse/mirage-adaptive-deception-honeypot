"""Tests for configuration loading and validation."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from mirage.config import Config, ConfigError, load  # noqa: E402


class ConfigTests(unittest.TestCase):
    def _ini(self, text):
        fd, path = tempfile.mkstemp(suffix=".conf")
        with os.fdopen(fd, "w") as f:
            f.write(text)
        self.addCleanup(os.unlink, path)
        return path

    def test_defaults_are_valid(self):
        cfg = Config().validate()
        self.assertFalse(cfg.live)
        self.assertEqual(cfg.decoy_ports, {2222: "ssh", 2121: "ftp", 2323: "telnet", 8080: "http"})
        self.assertEqual(cfg.bind, ["0.0.0.0", "::"])  # dual-stack by default
        self.assertIn("::1", cfg.safe)

    def test_ini_file_and_overrides(self):
        path = self._ini("[decoys]\nbind = 127.0.0.1 ::1\nftp_port = 2100\n"
                         "[ips]\nlive = yes\nsafe = 10.0.0.1 10.0.0.2\n")
        cfg = load(path, {"backend": "firewalld", "live": None})
        self.assertEqual(cfg.bind, ["127.0.0.1", "::1"])
        self.assertEqual(cfg.ftp_port, 2100)
        self.assertTrue(cfg.live)
        self.assertEqual(cfg.safe, ["10.0.0.1", "10.0.0.2"])
        self.assertEqual(cfg.backend, "firewalld")

    def test_unknown_key_rejected(self):
        with self.assertRaises(ConfigError):
            load(self._ini("[ips]\nlve = yes\n"))

    def test_key_in_wrong_section_rejected(self):
        with self.assertRaises(ConfigError):
            load(self._ini("[vault]\nlive = yes\n"))

    def test_invalid_values_rejected(self):
        for text in ("[ips]\nlive = maybe\n", "[decoys]\nssh_port = 0\n",
                     "[decoys]\nssh_port = 2121\n", "[profiler]\nblock_threshold = 0.2\n",
                     "[ips]\nbackend = pf\n", "[vault]\ncheckpoint_every = 0\n"):
            with self.subTest(text=text), self.assertRaises(ConfigError):
                load(self._ini(text))

    def test_missing_file_rejected(self):
        with self.assertRaises(ConfigError):
            load(os.path.join(tempfile.gettempdir(), "does-not-exist-mirage.conf"))


if __name__ == "__main__":
    unittest.main()
