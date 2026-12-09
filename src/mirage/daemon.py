"""Mirage daemon: wires decoys, sensor, profiler, IPS and vault together."""
from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import logging
import os
import signal
import sys
import time

from .decoys import SessionLimiter, start_decoys
from .ips import IPS, discover_infrastructure, parse_networks
from .profiler import Profiler
from .redact import CredentialRedactor, clean
from . import pki
from .checkpoint import Signer
from .health import write_atomic
from .sensor import SynSensor
from .vault import Vault, VaultError

log = logging.getLogger("mirage")
event_log = logging.getLogger("mirage.events")

COLORS = {"LOW": "\033[32m", "MID": "\033[33m", "HI": "\033[31m", "END": "\033[0m"}


class Mirage:
    """One running instance. Components can be injected for testing."""

    def __init__(self, cfg, *, vault=None, ips=None, profiler=None, sensor_command=None,
                 redactor=None):
        self.cfg = cfg
        self.redactor = redactor or CredentialRedactor.from_file(
            cfg.credential_key_file, mode=cfg.credential_mode, hash_users=cfg.hash_usernames)
        self.cert_not_after = None
        self.cert_warning: str | None = None
        self.vault = vault or self._build_vault(cfg)
        self.ips = ips or self._build_ips(cfg)
        self.ignore = parse_networks(cfg.ignore)
        self.profiler = profiler or Profiler(cfg.max_sources, cfg.profile_idle_ttl)
        self.limiter = SessionLimiter(cfg.max_sessions, cfg.max_sessions_per_source)
        self.dropped = 0
        self._drop_logged = 0.0
        self.sensor_command = sensor_command
        self.sensor: SynSensor | None = None
        self.started = time.time()
        self.exit_code = 0
        self.failure: str | None = None
        self.vault_error: str | None = None
        self.color = cfg.color and sys.stderr.isatty()
        self.queue: asyncio.Queue | None = None
        self.servers: list = []
        self.tasks: list = []
        self._stop: asyncio.Event | None = None

    def _build_vault(self, cfg):
        """Refuse to start unless the signing identity is sound (see pki.check)."""
        log_dir = os.path.dirname(os.path.abspath(cfg.log_file))
        res = pki.check(cfg.pki_dir, cfg.cert_warn_days, log_dir=log_dir)
        if not res.ok:
            raise VaultError("signing identity rejected: " + "; ".join(res.errors))
        for w in res.warnings:
            log.warning("PKI: %s", w)
            self.cert_warning = w
        if cfg.checkpoint_mirror and os.path.realpath(os.path.dirname(
                os.path.abspath(cfg.checkpoint_mirror))) == os.path.realpath(log_dir):
            log.warning("checkpoint_mirror is in the evidence directory; it then provides no "
                        "independent anchor")
        self.cert_not_after = res.info["not_after"].timestamp()
        log.info("signing checkpoints with certificate %s (expires %s)",
                 res.info["fingerprint"][:16], res.info["not_after"].date())
        signer = Signer(os.path.join(cfg.pki_dir, pki.SIGNING_KEY), res.info["fingerprint"])
        return Vault(cfg.log_file, signer, every=cfg.checkpoint_every, fsync=cfg.fsync,
                     interval=cfg.checkpoint_interval, mirror=cfg.checkpoint_mirror or None,
                     use_syslog=cfg.checkpoint_syslog)

    @staticmethod
    def _build_ips(cfg):
        safe = list(cfg.safe)
        if cfg.protect_infrastructure:
            infra = discover_infrastructure()
            if infra:
                log.info("never blocking gateways/resolvers: %s", " ".join(infra))
            safe += infra
        return IPS(cfg.backend, cfg.live, safe, max_blocks=cfg.max_blocks)

    def _ignored(self, src: str) -> bool:
        if not self.ignore:
            return False
        addr = ipaddress.ip_address(src)
        return any(addr.version == n.version and addr in n for n in self.ignore)

    # -- lifecycle -------------------------------------------------------
    async def start(self):
        self.queue = asyncio.Queue(maxsize=self.cfg.queue_size)
        self._stop = asyncio.Event()
        ports = self.cfg.decoy_ports
        self.servers = await start_decoys(self.emit, self.profiler.tarpit_delay,
                                          ports=ports, bind=self.cfg.bind,
                                          redactor=self.redactor, limiter=self.limiter)
        if self.cfg.sensor_mode != "off":
            self.sensor = SynSensor(self.emit, set(ports), command=self.sensor_command,
                                    interface=self.cfg.interface)
            self.tasks.append(asyncio.create_task(self.sensor.run(), name="sensor"))
        self.tasks.append(asyncio.create_task(self._health_loop(), name="health"))
        self.tasks.append(asyncio.create_task(self._reaper(), name="reaper"))
        self.tasks.append(asyncio.create_task(self._consume(), name="consumer"))
        log.info("Mirage up | decoys %s on %s | mode=%s", sorted(ports), " ".join(self.cfg.bind),
                 "LIVE" if self.cfg.live else "DRY-RUN")

    def emit(self, ev: dict):
        """Enqueue an event; under overload drop it and count the loss (never block)."""
        try:
            self.queue.put_nowait(ev)
        except asyncio.QueueFull:
            self.dropped += 1
            now = time.monotonic()
            if now - self._drop_logged > 10:
                self._drop_logged = now
                log.warning("event queue full: %d event(s) dropped so far", self.dropped)

    def fail(self, reason: str):
        log.critical("%s; shutting down", reason)
        self.exit_code = 1
        self.failure = reason
        self.request_stop()

    def request_stop(self):
        if self._stop is not None:
            self._stop.set()

    async def wait(self):
        await self._stop.wait()

    async def stop(self):
        """Stop accepting traffic, drain queued events, remove rules, sign the chain head."""
        for s in self.servers:
            s.close()
        for s in self.servers:
            with contextlib.suppress(Exception):
                await s.wait_closed()
        for t in self.tasks:
            if t.get_name() != "consumer":
                t.cancel()
        while self.queue is not None and not self.queue.empty():
            await self.handle(self.queue.get_nowait())
        for t in self.tasks:
            t.cancel()
        await asyncio.gather(*self.tasks, return_exceptions=True)
        await asyncio.to_thread(self.ips.flush)
        try:
            await asyncio.to_thread(self.vault.checkpoint)
        finally:
            if hasattr(self.vault, "close"):
                self.vault.close()
            if self.cfg.health_file:  # monitoring must see that the daemon is down
                report = self.health()
                report["status"] = "failed"
                report["problems"] = [self.failure or "daemon stopped"]
                try:
                    write_atomic(self.cfg.health_file, report)
                except OSError as e:
                    log.warning("cannot write health file: %s", e)
        log.info("Mirage stopped")

    # -- health --------------------------------------------------------------
    def health(self) -> dict:
        problems = []
        components = {
            "decoys": {"listeners": len(self.servers), "active_sessions": self.limiter.count,
                       "rejected_sessions": self.limiter.rejected},
            "queue": {"size": self.queue.qsize() if self.queue else 0,
                      "max": self.cfg.queue_size, "dropped": self.dropped},
            "profiler": {"sources": len(self.profiler.p),
                         "evicted": getattr(self.profiler, "evicted", 0)},
            "ips": {"mode": "live" if self.cfg.live else "dry-run",
                    "backend": self.cfg.backend,
                    "active_blocks": getattr(self.ips, "active", 0),
                    "failures": getattr(self.ips, "failures", 0)},
            "vault": {"records": getattr(self.vault, "n", None),
                      "signed": getattr(self.vault, "signed_n", None),
                      "last_checkpoint": getattr(self.vault, "last_checkpoint", None),
                      "certificate_expires": self.cert_not_after,
                      "error": self.vault_error},
        }
        if self.sensor is not None:
            components["sensor"] = self.sensor.health()
            if self.sensor.state != "running":
                problems.append(f"sensor {self.sensor.state}: {self.sensor.last_error}")
        else:
            components["sensor"] = {"state": "disabled"}
        if self.cert_warning:
            problems.append(self.cert_warning)
        if self.dropped:
            problems.append(f"{self.dropped} event(s) dropped under load")
        if components["ips"]["failures"]:
            problems.append(f"{components['ips']['failures']} firewall command(s) failed")
        if self.vault_error:
            problems.append(f"vault: {self.vault_error}")
        if self.failure:
            problems.insert(0, self.failure)
        failed = self.failure is not None or self.vault_error is not None or (
            self.cfg.sensor_mode == "required" and self.sensor is not None
            and self.sensor.state == "unavailable")
        status = "failed" if failed else "degraded" if problems else "ok"
        return {"status": status, "problems": problems, "time": time.time(),
                "pid": os.getpid(), "uptime": round(time.time() - self.started, 1),
                "components": components}

    async def _health_loop(self):
        while True:
            if self.sensor is not None:
                self.sensor.state_changed.clear()
            report = self.health()
            if (self.cfg.sensor_mode == "required" and self.sensor is not None
                    and self.sensor.state == "unavailable"):
                self.fail(f"required SYN sensor unavailable: {self.sensor.last_error}")
            if self.cfg.health_file:
                try:
                    await asyncio.to_thread(write_atomic, self.cfg.health_file, report)
                except OSError as e:
                    log.warning("cannot write health file %s: %s", self.cfg.health_file, e)
            waiters = [asyncio.create_task(asyncio.sleep(self.cfg.health_interval))]
            if self.sensor is not None:
                waiters.append(asyncio.create_task(self.sensor.state_changed.wait()))
            try:
                await asyncio.wait(waiters, return_when=asyncio.FIRST_COMPLETED)
            finally:
                for w in waiters:
                    w.cancel()

    # -- event processing ------------------------------------------------
    async def _reaper(self):
        while True:
            await asyncio.sleep(5)
            await asyncio.to_thread(self.ips.reap)
            self.profiler.expire()
            if hasattr(self.vault, "maybe_checkpoint"):
                try:
                    await asyncio.to_thread(self.vault.maybe_checkpoint)
                except Exception as e:
                    self.vault_error = f"checkpoint failed: {e}"
                    log.error("%s", self.vault_error)
            if self.cert_not_after is not None:
                left = self.cert_not_after - time.time()
                if left <= 0:
                    self.fail("signing certificate has expired; rotate it "
                              "(`mirage pki rotate`) and restart")
                elif left < self.cfg.cert_warn_days * 86400:
                    self.cert_warning = f"signing certificate expires in {int(left // 86400)} day(s)"

    async def _consume(self):
        while True:
            ev = await self.queue.get()
            try:
                await self.handle(ev)
            except OSError as e:  # evidence can no longer be recorded safely
                self.vault_error = f"cannot write evidence: {e}"
                self.fail(self.vault_error)
            except Exception as e:
                log.exception("failed to process event %r", ev.get("type"))
                self.vault_error = f"{type(e).__name__}: {e}"

    async def handle(self, ev: dict):
        src = ev["src"]
        if self._ignored(src):
            return
        if ev["type"] != "syn":  # keep SYN floods from filling the vault
            await asyncio.to_thread(self.vault.append, ev)
        score, label, _ = self.profiler.update(ev)
        self._print(ev, score, label)
        if score >= self.cfg.block_threshold and not self.ips.is_blocked(src):
            await self._enforce(src, score, label)

    async def _enforce(self, src, score, label):
        """Block only attributable sources; record why a block was withheld (once)."""
        prof = self.profiler.profile(src)
        reason = self.ips.protected_reason(src)
        max_ttl, attribution = None, "handshake"
        if reason is None and not prof.verified:
            if self.cfg.syn_block_ttl > 0:
                max_ttl, attribution = self.cfg.syn_block_ttl, "syn-only"
            else:
                reason = "unverified (SYN-only evidence can be spoofed)"
        if reason is not None:
            if not prof.skip_noted:
                prof.skip_noted = True
                log.info("not blocking %s (score %.2f): %s", src, score, reason)
                await asyncio.to_thread(self.vault.append, {
                    "type": "ips_skip", "src": src, "reason": reason, "label": label,
                    "score": round(score, 3)})
            return
        ttl = await asyncio.to_thread(self.ips.block, src, max_ttl)
        if ttl:
            await asyncio.to_thread(self.vault.append, {
                "type": "ips_block", "src": src, "ttl": ttl, "label": label,
                "score": round(score, 3), "ports_seen": len(prof.ports),
                "attribution": attribution})
            log.warning("BLOCKED %s for %ss (%s, %s)", src, ttl, label, attribution)

    def _print(self, ev, score, label):
        lvl = ("HI" if score >= self.cfg.block_threshold
               else "MID" if score >= self.cfg.tarpit_threshold else "LOW")
        if ev["type"] == "auth":
            user = ev.get("user", "#" + ev.get("user_fp", "?"))
            detail = f'{user} pw#{ev.get("pw_fp", "-")}'
        else:
            detail = ev.get("fp", ev.get("port"))
        line = (f'[{time.strftime("%H:%M:%S")}] {ev["src"]:<15} {ev["type"]:<11} '
                f'{clean(detail, 32):<32} score={score:.2f} {label}')
        if self.color:
            line = f"{COLORS[lvl]}{line}{COLORS['END']}"
        event_log.info(line)


async def run(cfg) -> int:
    app = Mirage(cfg)
    await app.start()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(NotImplementedError, AttributeError):  # not on Windows
            loop.add_signal_handler(sig, app.request_stop)
    try:
        await app.wait()
    finally:
        await app.stop()
    return app.exit_code
