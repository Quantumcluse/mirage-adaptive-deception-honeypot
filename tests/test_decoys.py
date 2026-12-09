"""Protocol tests for the decoy handlers.

Each handler is bound to an ephemeral port on 127.0.0.1 only and driven
with synthetic test credentials. No tarpit delay is applied.
"""
import asyncio
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from mirage import decoys  # noqa: E402
from mirage.decoys import BANNERS, LINE_LIMIT, make_handler  # noqa: E402
from mirage.redact import CredentialRedactor  # noqa: E402

SYNTHETIC_PW = "synthetic-password-7f3a"


class DecoyTests(unittest.IsolatedAsyncioTestCase):
    async def _serve(self, svc, host="127.0.0.1"):
        self.events = []
        self.redactor = CredentialRedactor(b"k" * 32)
        server = await asyncio.start_server(
            make_handler(9999, svc, self.events.append, lambda src: 0, self.redactor),
            host, 0, limit=LINE_LIMIT)
        self.addAsyncCleanup(self._close, server)
        port = server.sockets[0].getsockname()[1]
        return await asyncio.open_connection(host, port)

    @staticmethod
    async def _close(server):
        server.close()
        await server.wait_closed()

    async def _drain_events(self):
        for _ in range(50):
            await asyncio.sleep(0.01)

    def assertNoPlaintext(self, secret):
        blob = json.dumps(self.events)
        self.assertNotIn(secret, blob)

    async def test_ssh_banner_and_client_fingerprint(self):
        r, w = await self._serve("ssh")
        self.assertEqual(await r.readline(), BANNERS["ssh"])
        w.write(b"SSH-2.0-libssh_0.9.6\r\n")
        await w.drain()
        self.assertEqual(await r.read(), b"")  # server closes after fingerprinting
        w.close()
        await self._drain_events()
        self.assertEqual([e["type"] for e in self.events], ["connect", "fingerprint"])
        self.assertEqual(self.events[1]["fp"], "SSH-2.0-libssh_0.9.6")
        self.assertEqual(self.events[0]["src"], "127.0.0.1")

    async def test_ipv6_loopback_client(self):
        try:
            r, w = await self._serve("ssh", host="::1")
        except OSError:
            self.skipTest("IPv6 loopback unavailable")
        await r.readline()
        w.write(b"SSH-2.0-test\r\n")
        await w.drain()
        await r.read()
        w.close()
        await self._drain_events()
        self.assertEqual(self.events[0]["src"], "::1")

    async def test_unavailable_bind_address_is_skipped(self):
        events = []
        # 192.0.2.1 (TEST-NET-1) is not assigned to this host -> EADDRNOTAVAIL
        servers = await decoys.start_decoys(events.append, lambda s: 0, ports={0: "ssh"},
                                            bind=["192.0.2.1", "127.0.0.1"])
        try:
            self.assertEqual(len(servers), 1)
            self.assertEqual(servers[0].sockets[0].getsockname()[0], "127.0.0.1")
        finally:
            for s in servers:
                s.close()
                await s.wait_closed()

    async def test_no_usable_bind_address_fails(self):
        with self.assertRaises(OSError):
            await decoys.start_decoys(lambda e: None, lambda s: 0, ports={0: "ssh"},
                                      bind=["192.0.2.1"])

    async def test_ftp_redacts_credentials_and_always_rejects(self):
        r, w = await self._serve("ftp")
        self.assertTrue((await r.readline()).startswith(b"220 "))
        w.write(b"USER test-user\r\n")
        self.assertEqual(await r.readline(), b"331 Password required\r\n")
        w.write(f"PASS {SYNTHETIC_PW}\r\n".encode())
        self.assertEqual(await r.readline(), b"530 Login incorrect.\r\n")
        w.write(b"LIST\r\n")
        self.assertEqual(await r.readline(), b"500 Unknown command\r\n")
        w.write(b"QUIT\r\n")
        self.assertEqual(await r.readline(), b"221 Goodbye.\r\n")
        self.assertEqual(await r.read(), b"")
        w.close()
        await self._drain_events()
        auth = [e for e in self.events if e["type"] == "auth"]
        self.assertEqual(len(auth), 1)
        self.assertEqual(auth[0]["user"], "test-user")
        self.assertNotIn("pw", auth[0])
        self.assertEqual(auth[0]["pw_fp"], self.redactor.fingerprint(SYNTHETIC_PW))
        self.assertEqual(auth[0]["pw_len"], len(SYNTHETIC_PW))
        self.assertNoPlaintext(SYNTHETIC_PW)

    async def test_ftp_command_limit_closes_session(self):
        r, w = await self._serve("ftp")
        await r.readline()
        w.write(b"NOOP\r\n" * (decoys.MAX_COMMANDS + 5))
        await w.drain()
        lines = (await r.read()).splitlines()
        self.assertEqual(len(lines), decoys.MAX_COMMANDS + 1)
        self.assertTrue(lines[-1].startswith(b"421 "))
        w.close()

    async def test_telnet_login_loop_redacts(self):
        r, w = await self._serve("telnet")
        self.assertEqual(await r.readexactly(len(BANNERS["telnet"])), BANNERS["telnet"])
        w.write(b"test-user\r\n")
        self.assertEqual(await r.readexactly(len(b"Password: ")), b"Password: ")
        w.write(f"{SYNTHETIC_PW}\r\n".encode())
        tail = b"\r\nLogin incorrect\r\nlogin: "
        self.assertEqual(await r.readexactly(len(tail)), tail)
        w.close()
        await self._drain_events()
        auth = [e for e in self.events if e["type"] == "auth"]
        self.assertEqual([(a["user"], a["pw_fp"]) for a in auth],
                         [("test-user", self.redactor.fingerprint(SYNTHETIC_PW))])
        self.assertNoPlaintext(SYNTHETIC_PW)

    async def test_http_fingerprint_and_static_page(self):
        r, w = await self._serve("http")
        w.write(b"GET /admin HTTP/1.1\r\nHost: test\r\nUser-Agent: sqlmap/1.7\r\n\r\n")
        await w.drain()
        resp = await r.read()
        w.close()
        self.assertTrue(resp.startswith(b"HTTP/1.1 200 OK\r\n"))
        self.assertIn(b"<title>Router Admin</title>", resp)
        await self._drain_events()
        fp = [e["fp"] for e in self.events if e["type"] == "fingerprint"]
        self.assertEqual(fp, ["User-Agent: sqlmap/1.7 GET /admin HTTP/1.1"])

    async def test_terminal_escape_sequences_are_neutralised(self):
        r, w = await self._serve("http")
        w.write(b"GET / HTTP/1.1\r\nUser-Agent: \x1b[2J\x1b]0;pwned\x07evil\r\n\r\n")
        await w.drain()
        await r.read()
        w.close()
        await self._drain_events()
        fp = next(e["fp"] for e in self.events if e["type"] == "fingerprint")
        self.assertNotIn("\x1b", fp)
        self.assertNotIn("\x07", fp)
        self.assertIn("\\x1b[2J", fp)

    async def test_http_header_flood_is_capped(self):
        r, w = await self._serve("http")
        w.write(b"GET / HTTP/1.1\r\n" + b"X-Pad: a\r\n" * 500)
        await w.drain()
        resp = await r.read()  # answered after MAX_HEADERS without waiting for a blank line
        w.close()
        self.assertTrue(resp.startswith(b"HTTP/1.1 200 OK"))

    async def test_overlong_line_ends_session_without_error(self):
        r, w = await self._serve("ftp")
        await r.readline()
        w.write(b"USER " + b"A" * (LINE_LIMIT * 2) + b"\r\n")
        await w.drain()
        self.assertEqual(await r.read(), b"")
        w.close()
        await self._drain_events()
        self.assertEqual([e["type"] for e in self.events], ["connect"])


    async def test_per_source_session_limit(self):
        self.events = []
        limiter = decoys.SessionLimiter(total=10, per_source=1)
        server = await asyncio.start_server(
            make_handler(9999, "ftp", self.events.append, lambda s: 0, None, limiter),
            "127.0.0.1", 0, limit=LINE_LIMIT)
        self.addAsyncCleanup(self._close, server)
        port = server.sockets[0].getsockname()[1]
        r1, w1 = await asyncio.open_connection("127.0.0.1", port)
        self.assertTrue((await r1.readline()).startswith(b"220 "))
        r2, w2 = await asyncio.open_connection("127.0.0.1", port)
        self.assertEqual(await r2.read(), b"")  # second concurrent session refused
        w2.close()
        self.assertEqual(limiter.rejected, 1)
        w1.write(b"QUIT\r\n")
        await w1.drain()
        await r1.read()
        w1.close()
        await self._drain_events()
        self.assertEqual([e["type"] for e in self.events], ["connect", "connect"])
        self.assertEqual(limiter.count, 0)
        self.assertEqual(limiter.active, {})

    def test_limiter_total_cap(self):
        lim = decoys.SessionLimiter(total=2, per_source=5)
        self.assertTrue(lim.acquire("a"))
        self.assertTrue(lim.acquire("b"))
        self.assertFalse(lim.acquire("c"))
        lim.release("a")
        self.assertTrue(lim.acquire("c"))

if __name__ == "__main__":
    unittest.main()
