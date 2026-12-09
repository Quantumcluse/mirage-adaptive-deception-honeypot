"""Mirage daemon: wires decoys, sensor, profiler, IPS and vault together."""
from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import logging
import signal
import sys
import time

from .decoys import SessionLimiter, start_decoys
from .ips import IPS, discover_infrastructure, parse_networks
from .profiler import Profiler
from .redact import CredentialRedactor, clean
from .sensor import syn_sensor
from .vault import Vault

log = logging.getLogger("mirage")
event_log = logging.getLogger("mirage.events")

COLORS = {"LOW": "\033[32m", "MID": "\033[33m", "HI": "\033[31m", "END": "\033[0m"}


class Mirage:
    """One running instance. Components can be injected for testing."""

    def __init__(self, cfg, *, vault=None, ips=None, profiler=None, sensor=syn_sensor,
                 redactor=None):
        self.cfg = cfg
        self.redactor = redactor or CredentialRedactor.from_file(
            cfg.credential_key_file, mode=cfg.credential_mode, hash_users=cfg.hash_usernames)
        self.vault = vault or Vault(cfg.log_file, cfg.signing_key, every=cfg.checkpoint_every,
                                    fsync=cfg.fsync)
        self.ips = ips or self._build_ips(cfg)
        self.ignore = parse_networks(cfg.ignore)
        self.profiler = profiler or Profiler(cfg.max_sources, cfg.profile_idle_ttl)
        self.limiter = SessionLimiter(cfg.max_sessions, cfg.max_sessions_per_source)
        self.dropped = 0
        self._drop_logged = 0.0
        self.sensor = sensor
        self.color = cfg.color and sys.stderr.isatty()
        self.queue: asyncio.Queue | None = None
        self.servers: list = []
        self.tasks: list = []
        self._stop: asyncio.Event | None = None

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
        if self.sensor is not None:
            self.tasks.append(asyncio.create_task(self.sensor(self.emit, set(ports)),
                                                  name="sensor"))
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
        log.info("Mirage stopped")

    # -- event processing ------------------------------------------------
    async def _reaper(self):
        while True:
            await asyncio.sleep(5)
            await asyncio.to_thread(self.ips.reap)
            self.profiler.expire()

    async def _consume(self):
        while True:
            ev = await self.queue.get()
            try:
                await self.handle(ev)
            except Exception:
                log.exception("failed to process event %r", ev.get("type"))
                if isinstance(sys.exc_info()[1], OSError):
                    self.request_stop()  # evidence can no longer be recorded safely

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
    return 0
