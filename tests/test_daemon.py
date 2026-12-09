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
    def __init__(self, protected=()):
        self.blocked, self.flushed, self.protected = {}, False, set(protected)

    def protected_reason(self, ip):
        return "safe-listed" if ip in self.protected else None

    def is_blocked(self, ip):
        return ip in self.blocked

    def block(self, ip, max_ttl=None):
        self.blocked[ip] = ttl = min(300, max_ttl or 300)
        return ttl

    def reap(self):
        pass

    def flush(self):
        self.flushed = True


def make(protected=(), **cfg_kw):
    cfg = Config(bind=["127.0.0.1"], ssh_port=0, ftp_port=0, telnet_port=0, http_port=0,
                 color=False, sensor_mode="off", health_file="", **cfg_kw)
    # port 0 is only valid for tests: avoid validate()
    vault, ips = FakeVault(), FakeIPS(protected)
    app = Mirage(cfg, vault=vault, ips=ips, profiler=Profiler())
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

    def _force_score(self, app, score):
        real = app.profiler.update

        def update(ev):
            _, label, f = real(ev)
            return score, label, f
        app.profiler.update = update

    async def test_syn_only_source_is_never_blocked_by_default(self):
        app, vault, ips = make()
        self._force_score(app, 0.95)
        for port in range(20, 30):  # e.g. a spoofed SYN sweep "from" a victim address
            await app.handle({"type": "syn", "src": "198.51.100.50", "port": port})
        self.assertEqual(ips.blocked, {})
        skips = [r for r in vault.records if r["type"] == "ips_skip"]
        self.assertEqual(len(skips), 1)  # recorded once, not per packet
        self.assertIn("unverified", skips[0]["reason"])

    async def test_handshake_attributes_source_and_allows_block(self):
        app, vault, ips = make()
        self._force_score(app, 0.95)
        await app.handle({"type": "syn", "src": "198.51.100.51", "port": 22})
        self.assertEqual(ips.blocked, {})
        await app.handle({"type": "connect", "src": "198.51.100.51", "port": 2121, "svc": "ftp"})
        self.assertEqual(ips.blocked, {"198.51.100.51": 300})
        self.assertEqual(vault.records[-1]["attribution"], "handshake")

    async def test_optional_short_block_on_syn_only_evidence(self):
        app, vault, ips = make(syn_block_ttl=60)
        self._force_score(app, 0.95)
        await app.handle({"type": "syn", "src": "198.51.100.52", "port": 22})
        self.assertEqual(ips.blocked, {"198.51.100.52": 60})
        self.assertEqual(vault.records[-1]["attribution"], "syn-only")

    async def test_safe_listed_source_is_logged_and_scored_but_not_blocked(self):
        app, vault, ips = make(protected={"192.0.2.60"})
        self._force_score(app, 0.95)
        await app.handle({"type": "connect", "src": "192.0.2.60", "port": 2121, "svc": "ftp"})
        await app.handle({"type": "connect", "src": "192.0.2.60", "port": 2222, "svc": "ssh"})
        self.assertEqual(ips.blocked, {})
        self.assertEqual([r["type"] for r in vault.records], ["connect", "ips_skip", "connect"])

    async def test_ignored_networks_are_dropped_entirely(self):
        app, vault, ips = make(ignore=["192.0.2.0/28"])
        await app.handle({"type": "connect", "src": "192.0.2.5", "port": 2121, "svc": "ftp"})
        self.assertEqual(vault.records, [])
        self.assertNotIn("192.0.2.5", app.profiler.p)


    async def test_queue_overflow_drops_and_counts_instead_of_growing(self):
        app, vault, ips = make(queue_size=3)
        app.queue = asyncio.Queue(maxsize=app.cfg.queue_size)
        for i in range(10):
            app.emit({"type": "syn", "src": "198.51.100.70", "port": i})
        self.assertEqual(app.queue.qsize(), 3)
        self.assertEqual(app.dropped, 7)

if __name__ == "__main__":
    unittest.main()
