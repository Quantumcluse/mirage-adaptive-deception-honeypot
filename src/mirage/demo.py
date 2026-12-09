"""Self-contained localhost demonstration and a safe synthetic attack client.

``mirage demo`` runs the whole system in one process, unprivileged and in
dry-run mode: a throwaway CA and signing certificate, decoys on 127.0.0.1
(ephemeral high ports), no packet capture, no firewall changes. It drives
synthetic traffic (a benign visit, a tool probe and a password-guessing run
with made-up credentials), stops the daemon gracefully, verifies the evidence
strictly against an external anchor and seals it into an authenticated archive.

The traffic client refuses targets outside loopback/private address space.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import os
import socket
import tempfile
import time

log = logging.getLogger("mirage.demo")

SYNTHETIC_USER = "demo-admin"
SYNTHETIC_PASSWORDS = [f"synthetic-guess-{i:02d}" for i in range(12)]


def check_target(host: str, allow_private: bool = False):
    """Refuse anything but loopback (or private lab ranges when explicitly allowed)."""
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        raise ValueError(f"target must be an IP address, not {host!r}") from None
    if addr.is_loopback:
        return
    if addr.is_unspecified or addr.is_multicast or addr.is_reserved:
        raise ValueError(f"refusing to send demo traffic to {host}")
    if allow_private and addr.is_private and not addr.is_link_local:
        return
    raise ValueError(f"refusing to send demo traffic to {host}: only loopback"
                     + (" or private lab" if allow_private else "") + " addresses are allowed")


async def _session(host, port, script, timeout=60):
    r, w = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
    try:
        return await asyncio.wait_for(script(r, w), timeout)
    finally:
        w.close()


async def benign_http(host, port):
    async def s(r, w):
        w.write(b"GET / HTTP/1.1\r\nHost: demo\r\nUser-Agent: Mozilla/5.0 (X11; Linux)\r\n\r\n")
        await w.drain()
        return await r.read()
    return await _session(host, port, s)


async def tool_probe(host, http_port, ssh_port):
    async def http(r, w):
        w.write(b"GET /admin HTTP/1.1\r\nHost: demo\r\nUser-Agent: sqlmap/1.7 (demo)\r\n\r\n")
        await w.drain()
        return await r.read()

    async def ssh(r, w):
        await r.readline()
        w.write(b"SSH-2.0-libssh_0.9.6\r\n")
        await w.drain()
        return await r.read()
    await _session(host, http_port, http)
    await _session(host, ssh_port, ssh)


async def ftp_guessing(host, port, passwords=None, pause=0.3):
    """Regular-interval login attempts with synthetic credentials (Hydra-like timing)."""
    passwords = SYNTHETIC_PASSWORDS if passwords is None else passwords

    async def s(r, w):
        await r.readline()
        for pw in passwords:
            w.write(f"USER {SYNTHETIC_USER}\r\n".encode())
            await w.drain()
            await r.readline()
            w.write(f"PASS {pw}\r\n".encode())
            await w.drain()
            await r.readline()
            await asyncio.sleep(pause)
        w.write(b"QUIT\r\n")
        await w.drain()
    await _session(host, port, s, timeout=300)


def _free_port(host="127.0.0.1") -> int:
    with socket.socket() as sock:
        sock.bind((host, 0))
        return sock.getsockname()[1]


async def run_demo(workdir: str | None = None, out=print) -> dict:
    from . import archive, pki
    from .config import Config
    from .daemon import Mirage
    from .verify import verify

    workdir = workdir or tempfile.mkdtemp(prefix="mirage-demo-")
    ca, pki_dir = os.path.join(workdir, "ca"), os.path.join(workdir, "pki")
    evidence, anchor = os.path.join(workdir, "evidence"), os.path.join(workdir, "anchor")
    os.makedirs(evidence, exist_ok=True)
    os.makedirs(anchor, exist_ok=True)

    out(f"[1/6] throwaway PKI in {workdir} (demo only, unencrypted CA key)")
    pki.init_ca(ca, name="Mirage Demo CA", passphrase=None, days=120)
    pki.issue(ca, pki_dir, "demo-sensor", days=90)

    ports = {name: _free_port() for name in ("ssh", "ftp", "telnet", "http")}
    cfg = Config(bind=["127.0.0.1"], ssh_port=ports["ssh"], ftp_port=ports["ftp"],
                 telnet_port=ports["telnet"], http_port=ports["http"], live=False,
                 sensor_mode="off", protect_infrastructure=False, safe=[],
                 log_file=os.path.join(evidence, "events.jsonl"), pki_dir=pki_dir,
                 health_file=os.path.join(workdir, "health.json"), health_interval=1,
                 checkpoint_mirror=os.path.join(anchor, "checkpoints.mirror"),
                 color=False).validate()
    out(f"[2/6] starting Mirage (dry-run, no packet capture) on 127.0.0.1 ports {ports}")
    app = Mirage(cfg)
    await app.start()
    try:
        out("[3/6] benign visit, tool probe (sqlmap UA, libssh banner), "
            f"{len(SYNTHETIC_PASSWORDS)} synthetic FTP password guesses")
        await benign_http("127.0.0.1", ports["http"])
        await tool_probe("127.0.0.1", ports["http"], ports["ssh"])
        await ftp_guessing("127.0.0.1", ports["ftp"])
        await asyncio.sleep(0.5)
        while not app.queue.empty():
            await asyncio.sleep(0.05)
        health = app.health()
    finally:
        out("[4/6] graceful shutdown (final signed checkpoint)")
        app.request_stop()
        await app.stop()

    res = verify(cfg.log_file, ca=os.path.join(pki_dir, "ca.crt"),
                 certs_dir=os.path.join(pki_dir, "certs"), crl=os.path.join(pki_dir, "crl.pem"),
                 anchors=[cfg.checkpoint_mirror], strict=True)
    out(f"[5/6] mirage verify --strict --anchor: {res.message} "
        f"({res.records} records, {res.checkpoints} checkpoints)")

    with open(cfg.log_file) as f:
        events = [json.loads(line)["event"] for line in f]
    passphrase = "demo-only-" + os.urandom(8).hex()
    arc = archive.seal(cfg.log_file, os.path.join(workdir, "archive"), passphrase,
                       iterations=10_000)
    archive.open_archive(arc, os.path.join(workdir, "opened"), passphrase)
    out(f"[6/6] sealed and re-opened authenticated archive {arc}")

    decisions = [e for e in events if e["type"] in ("ips_block", "ips_skip")]
    with open(cfg.log_file) as f:  # whole raw log, not just parsed auth events
        raw_log = f.read()
    leaked = [pw for pw in SYNTHETIC_PASSWORDS if pw in raw_log]
    summary = {
        "workdir": workdir, "verified": res.ok, "records": res.records,
        "checkpoints": res.checkpoints, "health": health["status"],
        "auth_events": sum(e["type"] == "auth" for e in events),
        "plaintext_passwords_in_log": len(leaked),
        "decisions": [{k: d.get(k) for k in ("type", "src", "label", "score", "reason")}
                      for d in decisions],
        "archive": arc,
    }
    return summary


def main_demo(keep: bool = False) -> int:
    logging.getLogger("mirage").setLevel(logging.INFO)
    t0 = time.monotonic()
    summary = asyncio.run(run_demo())
    print("\nSummary")
    for k, v in summary.items():
        print(f"  {k:28} {v}")
    print(f"\nDemo finished in {time.monotonic() - t0:.0f}s. No firewall rule was changed and no "
          "traffic left this host.")
    if not keep:
        import shutil

        def onerror(func, p, _):
            os.chmod(p, 0o700)
            func(p)
        shutil.rmtree(summary["workdir"], onerror=onerror)
        print("Temporary files removed (use --keep to inspect them).")
    ok = summary["verified"] and summary["plaintext_passwords_in_log"] == 0
    return 0 if ok else 1


async def lab_client(host, ports: dict, allow_private: bool):
    """Synthetic traffic against a Mirage host you own (see scripts/demo_attack.sh)."""
    check_target(host, allow_private)
    await benign_http(host, ports["http"])
    await tool_probe(host, ports["http"], ports["ssh"])
    await ftp_guessing(host, ports["ftp"])
