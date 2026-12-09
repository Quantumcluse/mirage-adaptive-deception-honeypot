import asyncio

PORTS = {2222: "ssh", 2121: "ftp", 2323: "telnet", 8080: "http"}
BANNERS = {
    "ssh": b"SSH-2.0-OpenSSH_5.3\r\n",
    "ftp": b"220 ProFTPD 1.3.3c Server ready.\r\n",
    "telnet": b"\r\nUbuntu 10.04 LTS\r\nlogin: ",
}


async def readline(r, timeout=15):
    raw = await asyncio.wait_for(r.readline(), timeout)
    return raw.decode(errors="replace").strip() if raw else None


def make_handler(port, svc, emit, delay):
    def ev(src, typ, **kw):
        emit({"type": typ, "src": src, "port": port, "svc": svc, **kw})

    async def handle(r, w):
        src = w.get_extra_info("peername")[0]
        ev(src, "connect")
        try:
            await asyncio.sleep(delay(src))  # tarpit
            if svc in BANNERS:
                w.write(BANNERS[svc])
                await w.drain()
            if svc == "ssh":
                ev(src, "fingerprint", fp=await readline(r) or "")
            elif svc == "ftp":
                user = ""
                while (line := await readline(r)) is not None:
                    cmd, _, arg = line.partition(" ")
                    cmd = cmd.upper()
                    if cmd == "USER":
                        user, reply = arg, b"331 Password required\r\n"
                    elif cmd == "PASS":
                        ev(src, "auth", user=user, pw=arg)
                        await asyncio.sleep(delay(src))
                        reply = b"530 Login incorrect.\r\n"
                    elif cmd == "QUIT":
                        break
                    else:
                        reply = b"500 Unknown command\r\n"
                    w.write(reply)
                    await w.drain()
            elif svc == "telnet":
                while (user := await readline(r)) is not None:
                    w.write(b"Password: ")
                    await w.drain()
                    pw = await readline(r)
                    if pw is None:
                        break
                    ev(src, "auth", user=user, pw=pw)
                    await asyncio.sleep(delay(src))
                    w.write(b"\r\nLogin incorrect\r\nlogin: ")
                    await w.drain()
            else:  # http
                head = []
                while line := await readline(r):
                    head.append(line)
                ua = next((h for h in head if h.lower().startswith("user-agent")), "")
                ev(src, "fingerprint", fp=f"{ua} {head[0] if head else ''}")
                body = b"<html><title>Router Admin</title></html>"
                w.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
                await w.drain()
        except (asyncio.TimeoutError, ConnectionError):
            pass
        finally:  # no shell or command execution: static text replies only
            w.close()

    return handle


async def start_decoys(emit, delay, ports=None, bind=("0.0.0.0",)):
    """Start one listener per (bind address, port). Returns the asyncio servers."""
    servers = []
    try:
        for host in bind:
            for port, svc in (ports or PORTS).items():
                servers.append(await asyncio.start_server(
                    make_handler(port, svc, emit, delay), host, port))
    except OSError:
        for s in servers:
            s.close()
        raise
    return servers
