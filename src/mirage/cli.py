"""Command-line entry point: ``mirage <command>``."""
from __future__ import annotations

import argparse
import asyncio
import logging
import sys

from . import __version__
from .config import ConfigError, load


def _setup_logging(level: str):
    logging.basicConfig(level=getattr(logging, level.upper()), stream=sys.stderr,
                        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s")


def _cmd_run(args) -> int:
    from .daemon import run

    try:
        cfg = load(args.config, {
            "log_file": args.log_file, "signing_key": args.signing_key,
            "backend": args.backend, "live": True if args.live else None,
            "safe": args.safe, "bind": args.bind, "log_level": args.log_level,
            "syn_block_ttl": args.syn_block_ttl,
        })
    except ConfigError as e:
        print(f"mirage: configuration error: {e}", file=sys.stderr)
        return 2
    _setup_logging(cfg.log_level)
    from .vault import VaultError

    try:
        return asyncio.run(run(cfg))
    except KeyboardInterrupt:  # Windows / no signal handlers
        return 0
    except VaultError as e:
        logging.getLogger("mirage").error("evidence vault: %s", e)
        return 1


def _cmd_verify(args) -> int:
    from .verify import verify

    res = verify(args.log, args.pubkey)
    color = sys.stdout.isatty()
    prefix, end = (("\033[32m" if res.ok else "\033[31m"), "\033[0m") if color else ("", "")
    print(f"{prefix}VERIFY: {res.message}{end} ({res.records} records, "
          f"{res.checkpoints} signed checkpoints)")
    for w in res.warnings:
        print(f"WARNING: {w}")
    return 0 if res.ok else 1


def _cmd_health(args) -> int:
    from .health import check

    code, msg = check(args.file, args.max_age)
    print(msg)
    return code


def _cmd_credential_key(args) -> int:
    from .redact import CredentialRedactor

    try:
        CredentialRedactor.generate_key_file(args.path)
    except FileExistsError:
        print(f"mirage: {args.path} already exists; refusing to overwrite", file=sys.stderr)
        return 1
    print(f"wrote credential fingerprint key to {args.path} (mode 0600)")
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="mirage", description=__doc__)
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = ap.add_subparsers(dest="command", required=True)

    r = sub.add_parser("run", help="run the honeypot daemon")
    r.add_argument("-c", "--config", help="INI config file (default: /etc/mirage/mirage.conf if present)")
    r.add_argument("--log", "--log-file", dest="log_file", help="evidence log path")
    r.add_argument("--key", "--signing-key", dest="signing_key", help="checkpoint signing key")
    r.add_argument("--backend", choices=["iptables", "firewalld"])
    r.add_argument("--live", action="store_true", help="apply real firewall rules")
    r.add_argument("--safe", nargs="*", help="never-block addresses/CIDRs (include your admin IP!)")
    r.add_argument("--syn-block-ttl", type=int,
                   help="allow short blocks (seconds) on SYN-only evidence; 0 = never (default)")
    r.add_argument("--bind", nargs="+", help="decoy listen addresses")
    r.add_argument("--log-level", choices=["DEBUG", "INFO", "WARNING", "ERROR"])
    r.set_defaults(func=_cmd_run)

    v = sub.add_parser("verify", help="verify an evidence log offline")
    v.add_argument("log", nargs="?", default="/var/lib/mirage/events.jsonl")
    v.add_argument("pubkey", nargs="?", default="/opt/mirage/pki/mirage.pub")
    v.set_defaults(func=_cmd_verify)

    h = sub.add_parser("health", help="check a running daemon's health file "
                       "(exit 0 ok, 1 degraded, 2 failed/stale)")
    h.add_argument("--file", default="/run/mirage/health.json")
    h.add_argument("--max-age", type=float, default=30.0,
                   help="seconds after which the file counts as stale")
    h.set_defaults(func=_cmd_health)

    k = sub.add_parser("credential-key", help="create a persistent credential fingerprint key")
    k.add_argument("path")
    k.set_defaults(func=_cmd_credential_key)
    return ap


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)
