"""Integration tests: real components wired together.

Everything runs unprivileged. Firewall commands go to a recording fake
runner (never to the host), decoys listen on 127.0.0.1 only, the PKI is
throwaway, and "remote" sources are RFC 5737 / RFC 3849 documentation
addresses injected as events (no packets are sent to them).
"""
import asyncio
import contextlib
import io
import json
import logging
import os
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from mirage import pki, profiler  # noqa: E402
from mirage.cli import main as cli  # noqa: E402
from mirage.config import Config  # noqa: E402
from mirage.daemon import Mirage  # noqa: E402
from mirage.demo import run_demo  # noqa: E402
from mirage.ips import IPS  # noqa: E402
from mirage.verify import verify  # noqa: E402


class RecordingRunner:
    def __init__(self):
        self.calls = []

    def __call__(self, cmd, **kw):
        self.calls.append(" ".join(cmd))
        return __import__("subprocess").CompletedProcess(cmd, 0, "", "")


def _rmtree(path):
    def onerror(func, p, _):
        os.chmod(p, 0o700)
        func(p)
    shutil.rmtree(path, onerror=onerror)


@unittest.skipUnless(shutil.which("openssl"), "openssl CLI not available")
class IntegrationBase(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        logging.disable(logging.CRITICAL)
        cls.root = tempfile.mkdtemp(prefix="mirage-it-")
        cls.ca = os.path.join(cls.root, "ca")
        pki.init_ca(cls.ca, passphrase=None)
        cls.pki_dir = os.path.join(cls.root, "pki")
        pki.issue(cls.ca, cls.pki_dir, "it-sensor")

    @classmethod
    def tearDownClass(cls):
        logging.disable(logging.NOTSET)
        _rmtree(cls.root)

    def setUp(self):
        self.dir = tempfile.mkdtemp(dir=self.root)
        self.anchor = os.path.join(self.dir, "anchor.mirror")

    def cfg(self, **kw):
        base = dict(bind=["127.0.0.1"], ssh_port=0, ftp_port=0, telnet_port=0, http_port=0,
                    sensor_mode="off", health_file=os.path.join(self.dir, "health.json"),
                    log_file=os.path.join(self.dir, "ev", "events.jsonl"), pki_dir=self.pki_dir,
                    checkpoint_mirror=self.anchor, protect_infrastructure=False, color=False,
                    safe=["192.0.2.1"])
        base.update(kw)
        os.makedirs(os.path.dirname(base["log_file"]), exist_ok=True)
        return Config(**base)

    def verify(self, cfg, **kw):
        return verify(cfg.log_file, ca=os.path.join(self.pki_dir, "ca.crt"),
                      certs_dir=os.path.join(self.pki_dir, "certs"),
                      crl=os.path.join(self.pki_dir, "crl.pem"), anchors=[self.anchor], **kw)


class EnforcementPipelineTests(IntegrationBase):
    async def test_attributed_attacker_is_blocked_logged_and_rolled_back(self):
        cfg = self.cfg(live=True)
        runner = RecordingRunner()
        with contextlib.redirect_stdout(io.StringIO()):
            ips = IPS("iptables", live=True, safe=cfg.safe, runner=runner)
        app = Mirage(cfg, ips=ips)
        await app.start()
        clock = [time.time()]
        with mock.patch.object(profiler.time, "time", side_effect=lambda: clock[0]):
            for i in range(10):  # regular-interval password guessing from a documentation IP
                await app.handle({"type": "auth", "src": "198.51.100.200", "port": 2121,
                                  "svc": "ftp", "user": "admin", "pw_fp": f"{i:016x}", "pw_len": 8})
                clock[0] += 0.5
            for port in range(1, 30):  # spoofable SYN sweep "from" another address
                await app.handle({"type": "syn", "src": "203.0.113.77", "port": port})
            for i in range(10):  # safe-listed admin host behaving badly
                await app.handle({"type": "auth", "src": "192.0.2.1", "port": 2121, "svc": "ftp",
                                  "user": "admin", "pw_fp": f"{i:016x}", "pw_len": 8})
                clock[0] += 0.5
        self.assertIn("iptables -A MIRAGE -s 198.51.100.200 -j DROP", runner.calls)
        self.assertFalse(any("203.0.113.77" in c for c in runner.calls))
        self.assertFalse(any("192.0.2.1 " in c + " " for c in runner.calls if "-A" in c))
        app.request_stop()
        await app.stop()
        for tool in ("iptables", "ip6tables"):
            self.assertIn(f"{tool} -X MIRAGE", runner.calls)

        res = self.verify(cfg, strict=True)
        self.assertTrue(res.ok, res.message)
        with open(cfg.log_file) as f:
            events = [json.loads(line)["event"] for line in f]
        decisions = {(e["type"], e["src"]): e for e in events
                     if e["type"] in ("ips_block", "ips_skip")}
        self.assertEqual(decisions[("ips_block", "198.51.100.200")]["attribution"], "handshake")
        self.assertIn("unverified", decisions[("ips_skip", "203.0.113.77")]["reason"])
        self.assertEqual(decisions[("ips_skip", "192.0.2.1")]["reason"], "safe-listed")
        self.assertFalse(any(e["type"] == "syn" for e in events))

    async def test_restart_continues_verifiable_evidence(self):
        cfg = self.cfg()
        for run in range(2):
            app = Mirage(cfg)
            await app.start()
            for i in range(3):
                await app.handle({"type": "connect", "src": "198.51.100.9", "port": 2121,
                                  "svc": "ftp", "run": run, "i": i})
            app.request_stop()
            await app.stop()
        res = self.verify(cfg, strict=True)
        self.assertTrue(res.ok, res.message)
        self.assertEqual(res.records, 6)

    async def test_ipv6_attacker_end_to_end(self):
        cfg = self.cfg(live=True)
        runner = RecordingRunner()
        with contextlib.redirect_stdout(io.StringIO()):
            ips = IPS("firewalld", live=True, runner=runner)
        app = Mirage(cfg, ips=ips)
        await app.start()
        app.profiler.update = lambda ev: (0.99, "BRUTE_FORCE", {})
        app.profiler.profile("2001:db8::bad").verified = True
        await app.handle({"type": "connect", "src": "2001:db8::bad", "port": 2222, "svc": "ssh"})
        app.request_stop()
        await app.stop()
        self.assertTrue(any('family="ipv6" source address="2001:db8::bad" drop' in c
                            and "--add-rich-rule" in c for c in runner.calls))
        self.assertTrue(any("--remove-rich-rule" in c for c in runner.calls))
        self.assertTrue(self.verify(cfg, strict=True).ok)


class CliIntegrationTests(IntegrationBase):
    async def test_verify_and_health_commands(self):
        cfg = self.cfg()
        app = Mirage(cfg)
        await app.start()
        await app.handle({"type": "connect", "src": "198.51.100.10", "port": 2121, "svc": "ftp"})
        await asyncio.sleep(0.2)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli(["health", "--file", cfg.health_file])
        self.assertEqual(code, 0, out.getvalue())
        app.request_stop()
        await app.stop()
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli(["health", "--file", cfg.health_file]), 2)  # stopped
            self.assertEqual(cli(["verify", cfg.log_file, "--pki-dir", self.pki_dir, "--strict",
                                  "--anchor", self.anchor]), 0)
        with open(cfg.log_file, "rb+") as f:  # flip one byte of evidence
            data = bytearray(f.read())
            data[data.index(b"198.51.100.10")] = ord("9")
            f.seek(0)
            f.write(data)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(cli(["verify", cfg.log_file, "--pki-dir", self.pki_dir]), 1)
        self.assertIn("TAMPERED", out.getvalue())


@unittest.skipUnless(shutil.which("openssl"), "openssl CLI not available")
class LocalhostDemoTests(unittest.TestCase):
    def test_demo_runs_end_to_end(self):
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)
        work = tempfile.mkdtemp(prefix="mirage-demo-test-")
        self.addCleanup(_rmtree, work)
        with mock.patch("mirage.demo.SYNTHETIC_PASSWORDS", [f"synthetic-{i}" for i in range(6)]):
            summary = asyncio.run(run_demo(work, out=lambda *a: None))
        self.assertTrue(summary["verified"])
        self.assertEqual(summary["plaintext_passwords_in_log"], 0)
        self.assertEqual(summary["auth_events"], 6)
        self.assertEqual(summary["health"], "ok")
        self.assertTrue(os.path.exists(summary["archive"]))
        for d in summary["decisions"]:  # loopback is never blocked
            self.assertEqual((d["type"], d["reason"]), ("ips_skip", "loopback"))


if __name__ == "__main__":
    unittest.main()
