"""Protocol tests for the decoy handlers.

Each handler is bound to an ephemeral port on 127.0.0.1 only and driven
with synthetic test credentials. No tarpit delay is applied.
"""
import asyncio
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from mirage.decoys import BANNERS, make_handler  # noqa: E402


class DecoyTests(unittest.IsolatedAsyncioTestCase):
    async def _serve(self, svc):
        self.events = []
        server = await asyncio.start_server(
            make_handler(9999, svc, self.events.append, lambda src: 0), "127.0.0.1", 0)
        self.addAsyncCleanup(self._close, server)
        port = server.sockets[0].getsockname()[1]
        return await asyncio.open_connection("127.0.0.1", port)

    @staticmethod
    async def _close(server):
        server.close()
        await server.wait_closed()

    async def _drain_events(self):
        for _ in range(50):
            await asyncio.sleep(0.01)

    async def test_ssh_banner_and_client_fingerprint(self):
        r, w = await self._serve("ssh")
        self.assertEqual(await r.readline(), BANNERS["ssh"])
        w.write(b"SSH-2.0-libssh_0.9.6\r\n")
        await w.drain()
        self.assertEqual(await r.read(), b"")  # server closes after fingerprinting
        w.close()
        await self._drain_events()
        types = [e["type"] for e in self.events]
        self.assertEqual(types, ["connect", "fingerprint"])
        self.assertEqual(self.events[1]["fp"], "SSH-2.0-libssh_0.9.6")
        self.assertEqual(self.events[0]["src"], "127.0.0.1")

    async def test_ftp_records_credentials_and_always_rejects(self):
        r, w = await self._serve("ftp")
        self.assertTrue((await r.readline()).startswith(b"220 "))
        w.write(b"USER test-user\r\n")
        self.assertEqual(await r.readline(), b"331 Password required\r\n")
        w.write(b"PASS synthetic-password\r\n")
        self.assertEqual(await r.readline(), b"530 Login incorrect.\r\n")
        w.write(b"LIST\r\n")
        self.assertEqual(await r.readline(), b"500 Unknown command\r\n")
        w.write(b"QUIT\r\n")
        await w.drain()
        self.assertEqual(await r.read(), b"")
        w.close()
        await self._drain_events()
        auth = [e for e in self.events if e["type"] == "auth"]
        self.assertEqual(len(auth), 1)
        self.assertEqual((auth[0]["user"], auth[0]["pw"], auth[0]["svc"]),
                         ("test-user", "synthetic-password", "ftp"))

    async def test_telnet_login_loop(self):
        r, w = await self._serve("telnet")
        self.assertEqual(await r.readexactly(len(BANNERS["telnet"])), BANNERS["telnet"])
        w.write(b"test-user\r\n")
        self.assertEqual(await r.readexactly(len(b"Password: ")), b"Password: ")
        w.write(b"synthetic-password\r\n")
        tail = b"\r\nLogin incorrect\r\nlogin: "
        self.assertEqual(await r.readexactly(len(tail)), tail)
        w.close()
        await self._drain_events()
        auth = [e for e in self.events if e["type"] == "auth"]
        self.assertEqual([(a["user"], a["pw"]) for a in auth], [("test-user", "synthetic-password")])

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


if __name__ == "__main__":
    unittest.main()
