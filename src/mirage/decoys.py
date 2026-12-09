"""Low-interaction decoy services.

Every handler only ever sends static text: client input is never executed,
interpreted as a path, or echoed back. Submitted credentials are redacted
before they leave the handler, and every attacker-controlled string is
sanitised and length-limited.
"""
from __future__ import annotations

import asyncio
import logging
import socket

from .netutil import normalize_ip
from .redact import CredentialRedactor, clean

log = logging.getLogger("mirage.decoys")

PORTS = {2222: "ssh", 2121: "ftp", 2323: "telnet", 8080: "http"}
BANNERS = {
    "ssh": b"SSH-2.0-OpenSSH_5.3\r\n",
    "ftp": b"220 ProFTPD 1.3.3c Server ready.\r\n",
    "telnet": b"\r\nUbuntu 10.04 LTS\r\nlogin: ",
}

LINE_LIMIT = 4096        # bytes per line; longer lines end the session
READ_TIMEOUT = 15        # seconds of silence before a session is closed
SESSION_TIMEOUT = 300    # hard cap on one session, tarpit delays included
MAX_COMMANDS = 50        # FTP commands / Telnet login attempts per session
MAX_HEADERS = 50         # HTTP request header lines


class SessionLimiter:
    """Caps concurrent decoy sessions, overall and per source address."""

    def __init__(self, total: int = 256, per_source: int = 16):
        self.total, self.per_source = total, per_source
        self.active: dict = {}
        self.count = 0
        self.rejected = 0

    def acquire(self, src) -> bool:
        if self.count >= self.total or self.active.get(src, 0) >= self.per_source:
            self.rejected += 1
            return False
        self.count += 1
        self.active[src] = self.active.get(src, 0) + 1
        return True

    def release(self, src):
        self.count -= 1
        n = self.active[src] - 1
        if n:
            self.active[src] = n
        else:
            del self.active[src]


class SessionEnd(Exception):
    """Raised internally to end a session early."""


async def readline(r, timeout=READ_TIMEOUT):
    try:
        raw = await asyncio.wait_for(r.readline(), timeout)
    except ValueError:  # line longer than LINE_LIMIT (asyncio.LimitOverrunError)
        raise SessionEnd("line too long") from None
    return raw.decode(errors="replace").strip() if raw else None


def make_handler(port, svc, emit, delay, redactor: CredentialRedactor | None = None,
                 limiter: SessionLimiter | None = None):
    redactor = redactor or CredentialRedactor()
    limiter = limiter or SessionLimiter()

    def ev(src, typ, **kw):
        emit({"type": typ, "src": src, "port": port, "svc": svc, **kw})

    async def ftp(src, r, w):
        user = ""
        for _ in range(MAX_COMMANDS):
            line = await readline(r)
            if line is None:
                return
            cmd, _, arg = line.partition(" ")
            cmd = cmd.upper()
            if cmd == "USER":
                user, reply = arg, b"331 Password required\r\n"
            elif cmd == "PASS":
                ev(src, "auth", **redactor.redact(user, arg))
                await asyncio.sleep(delay(src))
                reply = b"530 Login incorrect.\r\n"
            elif cmd == "QUIT":
                w.write(b"221 Goodbye.\r\n")
                return
            else:
                reply = b"500 Unknown command\r\n"
            w.write(reply)
            await w.drain()
        w.write(b"421 Too many commands, closing control connection.\r\n")

    async def telnet(src, r, w):
        for _ in range(MAX_COMMANDS):
            user = await readline(r)
            if user is None:
                return
            w.write(b"Password: ")
            await w.drain()
            pw = await readline(r)
            if pw is None:
                return
            ev(src, "auth", **redactor.redact(user, pw))
            await asyncio.sleep(delay(src))
            w.write(b"\r\nLogin incorrect\r\nlogin: ")
            await w.drain()

    async def http(src, r, w):
        head = []
        while (line := await readline(r)):
            head.append(line)
            if len(head) >= MAX_HEADERS:
                break
        ua = next((h for h in head if h.lower().startswith("user-agent")), "")
        ev(src, "fingerprint", fp=clean(f"{ua} {head[0] if head else ''}", 256))
        body = b"<html><title>Router Admin</title></html>"
        w.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(body)
                + body)

    async def session(src, r, w):
        await asyncio.sleep(delay(src))  # tarpit
        if svc in BANNERS:
            w.write(BANNERS[svc])
            await w.drain()
        if svc == "ssh":
            ev(src, "fingerprint", fp=clean(await readline(r) or "", 256))
        elif svc == "ftp":
            await ftp(src, r, w)
        elif svc == "telnet":
            await telnet(src, r, w)
        else:
            await http(src, r, w)
        await w.drain()

    async def handle(r, w):
        peer = w.get_extra_info("peername")
        if not peer:
            w.close()
            return
        src = normalize_ip(peer[0])  # ::ffff:a.b.c.d -> a.b.c.d, zone ids dropped
        ev(src, "connect")
        if not limiter.acquire(src):  # over the session limit: record, then hang up
            w.close()
            return
        try:
            await asyncio.wait_for(session(src, r, w), SESSION_TIMEOUT)
        except (asyncio.TimeoutError, ConnectionError, SessionEnd):
            pass
        except Exception:  # never let one session take the service down
            log.exception("%s decoy: unexpected error in session from %s", svc, src)
        finally:  # no shell or command execution: static text replies only
            limiter.release(src)
            w.close()
            try:
                await w.wait_closed()
            except Exception:
                pass

    return handle


def address_usable(host: str) -> bool:
    """True if a socket can be bound to *host* (on an ephemeral port)."""
    try:
        infos = socket.getaddrinfo(host, 0, type=socket.SOCK_STREAM, flags=socket.AI_PASSIVE)
    except socket.gaierror:
        return False
    for fam, typ, proto, _, addr in infos:
        try:
            with socket.socket(fam, typ, proto) as sock:
                sock.bind(addr)
            return True
        except OSError:
            continue
    return False


async def start_decoys(emit, delay, ports=None, bind=("0.0.0.0",), redactor=None,
                       limiter=None):
    """Start one listener per (bind address, port). Returns the asyncio servers."""
    servers = []
    limiter = limiter or SessionLimiter()
    try:
        for host in bind:
            if not address_usable(host):
                # e.g. IPv6 disabled, or the address is not assigned to this host:
                # skip it, but never silently skip a port that is merely in use
                log.warning("bind address %s is not available on this host; skipping", host)
                continue
            for port, svc in (ports or PORTS).items():
                servers.append(await asyncio.start_server(
                    make_handler(port, svc, emit, delay, redactor, limiter), host, port,
                    limit=LINE_LIMIT))
    except BaseException:
        for s in servers:
            s.close()
        raise
    if not servers:
        raise OSError("no decoy listener could be started")
    return servers
