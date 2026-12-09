"""Sensor failure handling and daemon health reporting, using a fake tcpdump."""
import asyncio
import json
import logging
import os
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from mirage import health  # noqa: E402
from mirage.config import Config  # noqa: E402
from mirage.daemon import Mirage  # noqa: E402
from mirage.sensor import SynSensor  # noqa: E402

FAKE = [sys.executable, os.path.join(os.path.dirname(__file__), "fixtures", "fake_tcpdump.py")]
SYN = "IP 198.51.100.80.40000 > 192.0.2.1.{port}: Flags [S], seq 1, length 0"


async def wait_for(pred, timeout=10.0):
    deadline = time.monotonic() + timeout
    while not pred():
        if time.monotonic() > deadline:
            raise AssertionError("condition not met in time")
        await asyncio.sleep(0.02)


class SensorSupervisionTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)

    async def _start(self, sensor):
        task = asyncio.create_task(sensor.run())

        async def cleanup():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        self.addAsyncCleanup(cleanup)
        return task

    async def test_emits_syn_events_and_skips_decoy_ports(self):
        events = []
        s = SynSensor(events.append, {2121},
                      command=FAKE + ["--line", SYN.format(port=22), "--line", SYN.format(port=2121),
                                      "--line", "garbage", "--hang"])
        await self._start(s)
        await wait_for(lambda: s.events >= 1)
        await asyncio.sleep(0.1)
        self.assertEqual(events, [{"type": "syn", "src": "198.51.100.80", "port": 22}])
        self.assertEqual(s.state, "running")

    async def test_crash_is_reported_and_restarted_with_backoff(self):
        s = SynSensor(lambda e: None, set(), min_backoff=0.05, max_backoff=0.2,
                      command=FAKE + ["--stderr", "tcpdump: any: You don't have permission",
                                      "--exit", "1"])
        await self._start(s)
        await wait_for(lambda: s.restarts >= 2)
        self.assertIn("exited with status 1", s.last_error)
        self.assertIn("permission", s.last_error)
        self.assertIn(s.state, ("restarting", "running"))
        self.assertEqual(s.health()["restarts"], s.restarts)

    async def test_missing_binary_is_unavailable_not_silent(self):
        s = SynSensor(lambda e: None, set(), max_backoff=0.05,
                      command=["mirage-test-no-such-tcpdump-binary"])
        await self._start(s)
        await wait_for(lambda: s.state == "unavailable")
        self.assertIn("not found", s.last_error)

    async def test_cancel_terminates_capture_process(self):
        s = SynSensor(lambda e: None, set(), command=FAKE + ["--hang"])
        task = asyncio.create_task(s.run())
        await wait_for(lambda: s.state == "running")
        proc = s.proc
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        self.assertIsNotNone(proc.returncode)
        self.assertEqual(s.state, "stopped")


class FakeVault:
    n = signed_n = 0
    last_checkpoint = None

    def append(self, ev):
        pass

    def checkpoint(self):
        pass


class DaemonHealthTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.hf = os.path.join(self.dir, "health.json")

    def _app(self, command, mode="auto"):
        cfg = Config(bind=["127.0.0.1"], ssh_port=0, ftp_port=0, telnet_port=0, http_port=0,
                     color=False, sensor_mode=mode, health_file=self.hf, health_interval=1)
        from mirage.ips import IPS
        return Mirage(cfg, vault=FakeVault(), ips=IPS("iptables", live=False),
                      sensor_command=command)

    def _read(self):
        with open(self.hf) as f:
            return json.load(f)

    async def test_healthy_daemon_reports_ok(self):
        app = self._app(FAKE + ["--hang"])
        await app.start()
        try:
            await wait_for(lambda: os.path.exists(self.hf) and self._read()["status"] == "ok")
            report = self._read()
            self.assertEqual(report["components"]["sensor"]["state"], "running")
            self.assertEqual(report["components"]["ips"]["mode"], "dry-run")
            self.assertEqual(health.check(self.hf)[0], 0)
        finally:
            app.request_stop()
            await app.stop()

    async def test_sensor_failure_degrades_health(self):
        app = self._app(["mirage-test-no-such-tcpdump-binary"])
        await app.start()
        try:
            await wait_for(lambda: os.path.exists(self.hf) and self._read()["status"] == "degraded")
            code, msg = health.check(self.hf)
            self.assertEqual(code, 1)
            self.assertIn("sensor unavailable", msg)
        finally:
            app.request_stop()
            await app.stop()

    async def test_required_sensor_failure_stops_daemon(self):
        app = self._app(["mirage-test-no-such-tcpdump-binary"], mode="required")
        await app.start()
        await asyncio.wait_for(app.wait(), 10)
        await app.stop()
        self.assertEqual(app.exit_code, 1)
        self.assertEqual(app.health()["status"], "failed")


class HealthCheckTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.hf = os.path.join(self.dir, "health.json")

    def test_missing_file(self):
        self.assertEqual(health.check(self.hf)[0], 2)

    def test_stale_file(self):
        health.write_atomic(self.hf, {"status": "ok", "time": time.time() - 120})
        code, msg = health.check(self.hf, max_age=30)
        self.assertEqual(code, 2)
        self.assertIn("stale", msg)

    def test_status_codes(self):
        for status, code in (("ok", 0), ("degraded", 1), ("failed", 2), ("bogus", 2)):
            health.write_atomic(self.hf, {"status": status, "time": time.time(), "problems": []})
            self.assertEqual(health.check(self.hf)[0], code, status)

    def test_corrupt_file(self):
        with open(self.hf, "w") as f:
            f.write("{not json")
        self.assertEqual(health.check(self.hf)[0], 2)


if __name__ == "__main__":
    unittest.main()
