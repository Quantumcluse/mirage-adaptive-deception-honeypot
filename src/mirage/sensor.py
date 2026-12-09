"""Passive SYN sensor: inbound SYN-only packets (IPv4 and IPv6) via tcpdump.

The sensor is supervised: if tcpdump is missing, lacks privileges or exits,
the failure is logged with tcpdump's own error output, reflected in the
health report, and the process is restarted with exponential backoff.
"""
from __future__ import annotations

import asyncio
import contextlib
import logging
import re
import time
from collections import deque

from .netutil import normalize_ip

log = logging.getLogger("mirage.sensor")

# IPv4: TCP flags via the tcp[] accessor. IPv6: libpcap's tcp[] accessor does not
# support IPv6, so read the flags byte directly: fixed 40-byte header, next
# header 6 (TCP), flags at TCP offset 13 -> ip6[53]; SYN set, ACK clear.
# Packets with IPv6 extension headers before TCP are not matched.
BPF_FILTER = ("(tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn) or "
              "(ip6 and ip6[6] == 6 and (ip6[53] & 0x12) == 0x02)")

# "IP 192.0.2.30.54321 > 192.0.2.1.22: Flags [S], ..." or
# "IP6 2001:db8::30.54321 > 2001:db8::1.22: Flags [S], ..."
# [S] plain SYN; [SE]/[SEW] ECN-setup SYN (as sent by nmap and modern stacks)
PAT = re.compile(r"\bIP6? (\S+)\.(\d+) > (\S+)\.(\d+): Flags \[S[EW]*\]")


def parse_line(line: str):
    """Return (source address, destination port) for a SYN line, else None."""
    m = PAT.search(line)
    if not m:
        return None
    try:
        src = normalize_ip(m[1])
        port = int(m[4])
    except ValueError:
        return None
    if not 0 < port < 65536:
        return None
    return src, port


def tcpdump_command(interface: str = "any") -> list:
    return ["tcpdump", "-l", "-nn", "-i", interface, "-Q", "in", BPF_FILTER]


class SynSensor:
    """Runs and supervises the capture process.

    States: starting, running, restarting (crashed; will retry), unavailable
    (cannot be started at all, e.g. missing binary; retried slowly), stopped.
    """

    STABLE_AFTER = 60  # seconds of uptime after which backoff resets

    def __init__(self, emit, ignore_ports, command=None, interface="any",
                 min_backoff=1.0, max_backoff=60.0):
        self.emit, self.ignore_ports = emit, set(ignore_ports)
        self.command = command or tcpdump_command(interface)
        self.min_backoff, self.max_backoff = min_backoff, max_backoff
        self.state = "starting"
        self.restarts = 0
        self.events = 0
        self.last_error: str | None = None
        self.last_event: float | None = None
        self.started: float | None = None
        self.proc = None
        self.stderr_tail: deque = deque(maxlen=20)
        self.state_changed = asyncio.Event()

    def _set_state(self, state, error=None):
        if error is not None:
            self.last_error = error
        if state != self.state:
            self.state = state
            self.state_changed.set()

    def health(self) -> dict:
        now = time.time()
        return {"state": self.state, "restarts": self.restarts, "events": self.events,
                "last_error": self.last_error,
                "last_event_age": None if self.last_event is None
                else round(now - self.last_event, 1)}

    async def _read_stderr(self, stream):
        async for raw in stream:
            line = raw.decode(errors="replace").rstrip()
            if line:
                self.stderr_tail.append(line)
                log.debug("tcpdump: %s", line)

    async def _run_once(self) -> float:
        """Start the capture and read it until it exits. Returns its uptime."""
        self.stderr_tail.clear()
        try:
            self.proc = await asyncio.create_subprocess_exec(
                *self.command, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        except FileNotFoundError:
            self._set_state("unavailable", f"{self.command[0]} not found")
            log.error("SYN sensor unavailable: %s not found (install tcpdump)", self.command[0])
            return 0.0
        except PermissionError as e:
            self._set_state("unavailable", f"permission denied: {e}")
            log.error("SYN sensor unavailable: cannot execute %s: %s", self.command[0], e)
            return 0.0
        self.started = time.monotonic()
        self._set_state("running")
        log.info("SYN sensor running (pid %s)", self.proc.pid)
        err_task = asyncio.create_task(self._read_stderr(self.proc.stderr))
        try:
            async for raw in self.proc.stdout:
                parsed = parse_line(raw.decode(errors="replace"))
                if parsed and parsed[1] not in self.ignore_ports:
                    self.events += 1
                    self.last_event = time.time()
                    self.emit({"type": "syn", "src": parsed[0], "port": parsed[1]})
            rc = await self.proc.wait()
        finally:
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(err_task, 2)
            err_task.cancel()
        uptime = time.monotonic() - self.started
        detail = self.stderr_tail[-1] if self.stderr_tail else "no error output"
        self._set_state("restarting", f"exited with status {rc}: {detail}")
        log.error("SYN sensor exited with status %s after %.1fs: %s", rc, uptime,
                  " | ".join(list(self.stderr_tail)[-3:]) or "no error output")
        return uptime

    async def run(self):
        backoff = self.min_backoff
        try:
            while True:
                uptime = await self._run_once()
                if self.state == "unavailable":
                    delay = self.max_backoff
                else:
                    self.restarts += 1
                    backoff = self.min_backoff if uptime >= self.STABLE_AFTER \
                        else min(backoff * 2, self.max_backoff)
                    delay = backoff
                log.info("restarting SYN sensor in %.0fs", delay)
                await asyncio.sleep(delay)
        finally:
            await self.terminate()
            self._set_state("stopped")

    async def terminate(self):
        proc, self.proc = self.proc, None
        if proc is None or proc.returncode is not None:
            return
        with contextlib.suppress(ProcessLookupError):
            proc.terminate()
        try:
            await asyncio.wait_for(proc.wait(), 3)
        except asyncio.TimeoutError:
            with contextlib.suppress(ProcessLookupError):
                proc.kill()
            await proc.wait()
