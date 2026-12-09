"""Tests for the daemon orchestration using in-memory fakes (no network, no firewall)."""
import asyncio
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from mirage.config import Config  # noqa: E402
from mirage.daemon import Mirage  # noqa: E402
from mirage.profiler import Profiler  # noqa: E402


class FakeVault:
    def __init__(self):
        self.records, self.checkpoints = [], 0

    def append(self, ev):
        self.records.append(ev)

    def checkpoint(self):
        self.checkpoints += 1


class FakeIPS:
    def __init__(self):
        self.blocked, self.flushed = {}, False

    def is_blocked(self, ip):
        return ip in self.blocked

    def block(self, ip):
        self.blocked[ip] = 300
        return 300

    def reap(self):
        pass

    def flush(self):
        self.flushed = True


def make(**kw):
    cfg = Config(bind=["127.0.0.1"], ssh_port=0, ftp_port=0, telnet_port=0, http_port=0,
                 color=False)
    # port 0 is only valid for tests: avoid validate()
    vault, ips = FakeVault(), FakeIPS()
    app = Mirage(cfg, vault=vault, ips=ips, profiler=Profiler(), sensor=None, **kw)
    return app, vault, ips


class DaemonTests(unittest.IsolatedAsyncioTestCase):
    async def test_events_are_logged_before_blocking(self):
        app, vault, ips = make()
        scores = iter([0.2, 0.9])  # deterministic: below, then above the block threshold
        real_update = app.profiler.update

        def update(ev):
            _, label, f = real_update(ev)
            return next(scores), "BRUTE_FORCE", f

        app.profiler.update = update
        await app.handle({"type": "auth", "src": "192.0.2.40", "port": 2121, "svc": "ftp",
                          "user": "u", "pw_fp": "p0"})
        self.assertEqual(ips.blocked, {})
        await app.handle({"type": "connect", "src": "192.0.2.40", "port": 2121, "svc": "ftp"})
        self.assertIn("192.0.2.40", ips.blocked)
        types = [r["type"] for r in vault.records]
        self.assertEqual(types[-1], "ips_block")
        self.assertEqual(types[-2], "connect")

    async def test_syn_events_are_scored_but_not_logged(self):
        app, vault, _ = make()
        await app.handle({"type": "syn", "src": "192.0.2.41", "port": 22})
        self.assertEqual(vault.records, [])
        self.assertIn("192.0.2.41", app.profiler.p)

    async def test_stop_drains_queue_flushes_firewall_and_checkpoints(self):
        app, vault, ips = make()
        await app.start()
        app.queue.put_nowait({"type": "connect", "src": "192.0.2.42", "port": 2121, "svc": "ftp"})
        app.request_stop()
        await app.wait()
        await app.stop()
        self.assertTrue(ips.flushed)
        self.assertEqual(vault.checkpoints, 1)
        self.assertEqual([r["src"] for r in vault.records], ["192.0.2.42"])
        self.assertTrue(all(t.done() for t in app.tasks))


if __name__ == "__main__":
    unittest.main()
