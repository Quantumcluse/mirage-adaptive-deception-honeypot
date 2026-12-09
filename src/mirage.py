#!/usr/bin/env python3
"""Project Mirage: deception honeypot + attacker profiler + auto IPS + signed vault."""
import argparse, asyncio, time

from decoys import PORTS, start_decoys
from ips import IPS
from profiler import Profiler
from sensor import syn_sensor
from vault import Vault

TARPIT, BLOCK = 0.35, 0.70
COL = {"LOW": "\033[32m", "MID": "\033[33m", "HI": "\033[31m", "END": "\033[0m"}


async def reaper(ips):
    while True:
        await asyncio.sleep(5)
        ips.reap()


async def main(a):
    vault, ips, prof = Vault(a.log, a.key), IPS(a.backend, a.live, a.safe), Profiler()
    q = asyncio.Queue()
    await start_decoys(q.put_nowait, prof.tarpit_delay)
    asyncio.create_task(syn_sensor(q.put_nowait, set(PORTS)))
    asyncio.create_task(reaper(ips))
    print(f"Mirage up | decoys {sorted(PORTS)} | mode={'LIVE' if a.live else 'DRY-RUN'}")
    try:
        while True:
            ev = await q.get()
            src = ev["src"]
            if src in a.safe:
                continue
            if ev["type"] != "syn":  # keep SYN floods from filling the vault
                await asyncio.to_thread(vault.append, ev)
            score, label, _ = prof.update(ev)
            lvl = "HI" if score >= BLOCK else "MID" if score >= TARPIT else "LOW"
            detail = f'{ev["user"]}/{ev["pw"]}' if ev["type"] == "auth" else ev.get("fp", ev["port"])
            print(f'{COL[lvl]}[{time.strftime("%H:%M:%S")}] {src:<15} {ev["type"]:<11} '
                  f'{str(detail)[:24]:<24} score={score:.2f} {label}{COL["END"]}')
            if score >= BLOCK and not ips.is_blocked(src):
                ttl = await asyncio.to_thread(ips.block, src)
                if ttl:
                    await asyncio.to_thread(vault.append, {
                        "type": "ips_block", "src": src, "ttl": ttl, "label": label,
                        "score": round(score, 3), "ports_seen": len(prof.p[src].ports)})
                    print(f'{COL["HI"]}>>> BLOCKED {src} for {ttl}s ({label}){COL["END"]}')
    finally:
        ips.flush()
        vault.checkpoint()


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--log", default="/var/lib/mirage/events.jsonl")
    ap.add_argument("--key", default="/opt/mirage/pki/mirage.key")
    ap.add_argument("--backend", choices=["iptables", "firewalld"], default="iptables")
    ap.add_argument("--live", action="store_true", help="apply real firewall rules")
    ap.add_argument("--safe", nargs="*", default=["127.0.0.1"], help="never-block list (admin IP!)")
    try:
        asyncio.run(main(ap.parse_args()))
    except KeyboardInterrupt:
        pass
