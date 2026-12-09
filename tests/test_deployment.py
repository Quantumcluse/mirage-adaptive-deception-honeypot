"""Static checks of the deployment artefacts and the demo client's safety rails."""
import configparser
import os
import shutil
import subprocess
import sys
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "src"))

from mirage.config import load  # noqa: E402
from mirage.demo import check_target  # noqa: E402


class DeploymentArtefactTests(unittest.TestCase):
    def test_example_config_loads_and_is_safe_by_default(self):
        cfg = load(os.path.join(ROOT, "config", "mirage.conf.example"))
        self.assertFalse(cfg.live)
        self.assertEqual(cfg.syn_block_ttl, 0)
        self.assertEqual(cfg.credential_mode, "hmac")
        self.assertTrue(cfg.protect_infrastructure)
        self.assertNotEqual(os.path.dirname(cfg.log_file), cfg.pki_dir)

    def test_systemd_unit(self):
        unit = configparser.ConfigParser(strict=False, interpolation=None)
        unit.optionxform = str
        unit.read(os.path.join(ROOT, "deploy", "mirage.service"))
        svc = unit["Service"]
        self.assertIn("mirage run --config /etc/mirage/mirage.conf", svc["ExecStart"])
        self.assertIn("pki check", svc["ExecStartPre"])
        self.assertEqual(svc["KillSignal"], "SIGTERM")
        self.assertEqual(svc["ProtectSystem"], "strict")
        self.assertEqual(svc["NoNewPrivileges"], "yes")
        caps = svc["CapabilityBoundingSet"].split()
        self.assertNotIn("CAP_LINUX_IMMUTABLE", caps)  # daemon cannot lift chattr +a
        self.assertNotIn("CAP_SYS_ADMIN", caps)

    @unittest.skipUnless(shutil.which("bash"), "bash not available")
    def test_shell_scripts_parse(self):
        scripts = os.path.join(ROOT, "scripts")
        for name in sorted(os.listdir(scripts)):
            if name.endswith(".sh"):
                with self.subTest(script=name):
                    r = subprocess.run(["bash", "-n", os.path.join(scripts, name)],
                                       capture_output=True, text=True)
                    self.assertEqual(r.returncode, 0, r.stderr)

    def test_privileged_scripts_require_confirmation_and_root(self):
        for name in ("install.sh", "firewall_rollback.sh", "setup_pki.sh", "demo_attack.sh"):
            with open(os.path.join(ROOT, "scripts", name)) as f:
                text = f.read()
            with self.subTest(script=name):
                self.assertIn("read -r -p", text)
        for name in ("install.sh", "firewall_rollback.sh", "setup_pki.sh", "seal.sh",
                     "harden.sh"):
            with open(os.path.join(ROOT, "scripts", name)) as f:
                self.assertIn("EUID", f.read(), name)


class DemoTargetSafetyTests(unittest.TestCase):
    def test_loopback_always_allowed(self):
        check_target("127.0.0.1")
        check_target("::1")

    def test_private_requires_explicit_opt_in(self):
        with self.assertRaises(ValueError):
            check_target("192.168.56.10")
        check_target("192.168.56.10", allow_private=True)
        check_target("fd00::10", allow_private=True)

    def test_public_and_odd_targets_refused(self):
        for t in ("8.8.8.8", "2606:4700::1111", "169.254.1.1", "example.org", "0.0.0.0"):
            with self.subTest(t=t), self.assertRaises(ValueError):
                check_target(t, allow_private=True)


if __name__ == "__main__":
    unittest.main()
