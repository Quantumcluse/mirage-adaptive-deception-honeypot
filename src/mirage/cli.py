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
            "log_file": args.log_file, "pki_dir": args.pki_dir,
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

    import os

    if args.pubkey:
        res = verify(args.log, args.pubkey, anchors=args.anchor or (), strict=args.strict)
    else:
        ca = args.ca or os.path.join(args.pki_dir, "ca.crt")
        certs = args.certs or os.path.join(args.pki_dir, "certs")
        crl = args.crl or os.path.join(args.pki_dir, "crl.pem")
        res = verify(args.log, ca=ca, certs_dir=certs, crl=crl, anchors=args.anchor or (),
                     strict=args.strict)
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


def _passphrase(args, confirm=False):
    import getpass
    import os

    if getattr(args, "no_passphrase", False):
        return None
    if args.passphrase_env:
        value = os.environ.get(args.passphrase_env)
        if not value:
            raise SystemExit(f"mirage: environment variable {args.passphrase_env} is empty")
        return value
    if not sys.stdin.isatty():
        raise SystemExit("mirage: no TTY for the CA passphrase; use --passphrase-env VAR")
    value = getpass.getpass("CA key passphrase: ")
    if confirm and getpass.getpass("Repeat passphrase: ") != value:
        raise SystemExit("mirage: passphrases do not match")
    if confirm and len(value) < 12:
        raise SystemExit("mirage: use a passphrase of at least 12 characters")
    return value


def _ca_passphrase(args):
    from . import pki

    return _passphrase(args) if pki._ca_pass(args.ca_dir) else None


def _cmd_pki(args) -> int:
    import os

    from . import pki

    try:
        if args.pki_cmd == "init-ca":
            crt = pki.init_ca(args.ca_dir, args.name, args.days, _passphrase(args, confirm=True),
                              crl_days=args.crl_days)
            print(f"CA created: {crt}\nfingerprint: {pki.fingerprint(crt)}")
            print("Keep this directory offline; copy only ca.crt and crl.pem to sensors.")
        elif args.pki_cmd == "request":
            key, csr = pki.create_request(args.pki_dir, args.name, args.key_type)
            print(f"pending key: {key}\nCSR: {csr}  (send it to the CA; the key never leaves)")
        elif args.pki_cmd == "sign":
            pki.sign_csr(args.ca_dir, args.csr, args.out, args.name, args.days,
                         _ca_passphrase(args), args.dns or ())
            print(f"issued {args.out} (fingerprint {pki.fingerprint(args.out)})")
        elif args.pki_cmd == "install":
            fp = pki.install(args.pki_dir, args.cert, args.ca_cert, args.crl)
            print(f"installed signing certificate {fp}; restart Mirage to use it")
        elif args.pki_cmd in ("issue", "rotate"):
            fp = pki.issue(args.ca_dir, args.pki_dir, args.name, args.days, _ca_passphrase(args),
                           args.key_type, args.dns or ())
            print(f"installed signing certificate {fp} in {args.pki_dir}")
            if args.pki_cmd == "rotate":
                print("Restart Mirage now; the previous certificate stays in certs/ for "
                      "verifying older checkpoints.")
        elif args.pki_cmd == "revoke":
            crl = pki.revoke(args.ca_dir, args.cert, args.reason, _ca_passphrase(args))
            print(f"revoked; new CRL: {crl} (publish it to every sensor and verifier)")
        elif args.pki_cmd == "crl":
            crl = pki.gen_crl(args.ca_dir, _ca_passphrase(args), args.publish_to)
            print(f"CRL written: {crl}")
        elif args.pki_cmd == "check":
            res = pki.check(args.pki_dir, args.warn_days, args.log_dir)
            for k in ("subject", "issuer", "not_after", "fingerprint"):
                if k in res.info:
                    print(f"{k:12} {res.info[k]}")
            for w in res.warnings:
                print(f"WARNING: {w}")
            for e in res.errors:
                print(f"ERROR: {e}")
            print("PKI: OK" if res.ok else "PKI: FAILED")
            return 0 if res.ok else 1
        elif args.pki_cmd == "fingerprint":
            print(pki.fingerprint(args.cert))
    except (pki.PKIError, OSError) as e:
        print(f"mirage pki: {e}", file=sys.stderr)
        return 1
    return 0


def _cmd_archive(args) -> int:
    from . import archive

    try:
        if args.arc_cmd == "seal":
            out = archive.seal(args.log, args.out_dir, _passphrase(args, confirm=True),
                               rotate=args.rotate)
            print(f"sealed and verified: {out}")
            if args.rotate:
                print("live log and checkpoints truncated; a new chain starts on next start")
        elif args.arc_cmd == "verify":
            header = archive.authenticate(args.archive, _passphrase(args))
            print(f"AUTHENTIC: {len(header['files'])} file(s), created {header['created']}")
            for name, meta in sorted(header["files"].items()):
                print(f"  {name}  {meta['size']} bytes  sha256={meta['sha256']}")
        elif args.arc_cmd == "open":
            archive.open_archive(args.archive, args.out, _passphrase(args))
            print(f"authenticated, decrypted and checked into {args.out}")
    except (archive.ArchiveError, OSError) as e:
        print(f"mirage archive: {e}", file=sys.stderr)
        return 1
    return 0


def _cmd_demo(args) -> int:
    from .demo import main_demo

    _setup_logging("INFO")
    return main_demo(keep=args.keep)


def _cmd_lab_traffic(args) -> int:
    from .demo import check_target, lab_client

    try:
        check_target(args.target, allow_private=args.i_own_this_lab)
    except ValueError as e:
        print(f"mirage: {e}", file=sys.stderr)
        return 2
    ports = {"ssh": args.ssh_port, "ftp": args.ftp_port, "http": args.http_port}
    asyncio.run(lab_client(args.target, ports, args.i_own_this_lab))
    print("synthetic traffic sent")
    return 0


def _cmd_credential_key(args) -> int:
    from .redact import CredentialRedactor

    try:
        CredentialRedactor.generate_key_file(args.path)
    except FileExistsError:
        print(f"mirage: {args.path} already exists; refusing to overwrite", file=sys.stderr)
        return 1
    print(f"wrote credential fingerprint key to {args.path} (mode 0600)")
    return 0


def _add_pki_parser(sub):
    p = sub.add_parser("pki", help="manage the checkpoint-signing PKI")
    ps = p.add_subparsers(dest="pki_cmd", required=True)
    default_pki = "/etc/mirage/pki"

    def ca(sp):
        sp.add_argument("--ca-dir", required=True, help="CA directory (keep offline)")
        sp.add_argument("--passphrase-env", metavar="VAR",
                        help="read the CA passphrase from this environment variable")

    s = ps.add_parser("init-ca", help="create a root CA")
    ca(s)
    s.add_argument("--name", default="Mirage Root CA")
    s.add_argument("--days", type=int, default=3650)
    s.add_argument("--crl-days", type=int, default=30, help="CRL validity (refresh before)")
    s.add_argument("--no-passphrase", action="store_true",
                   help="store the CA key unencrypted (labs/tests only)")

    s = ps.add_parser("request", help="create the sensor signing key and a CSR")
    s.add_argument("--pki-dir", default=default_pki)
    s.add_argument("--name", required=True, help="sensor name (DNS-style)")
    s.add_argument("--key-type", choices=["ec", "rsa"], default="ec")

    s = ps.add_parser("sign", help="CA: issue a signing certificate for a CSR")
    ca(s)
    s.add_argument("--csr", required=True)
    s.add_argument("--out", required=True)
    s.add_argument("--name", required=True)
    s.add_argument("--days", type=int, default=365)
    s.add_argument("--dns", nargs="*", help="additional DNS subjectAltNames")

    s = ps.add_parser("install", help="sensor: activate an issued certificate")
    s.add_argument("--pki-dir", default=default_pki)
    s.add_argument("--cert", required=True)
    s.add_argument("--ca-cert", required=True)
    s.add_argument("--crl")

    for cmd, desc in (("issue", "single host: request + sign + install"),
                      ("rotate", "replace the signing key and certificate")):
        s = ps.add_parser(cmd, help=desc)
        ca(s)
        s.add_argument("--pki-dir", default=default_pki)
        s.add_argument("--name", help="sensor name (default: short hostname)")
        s.add_argument("--days", type=int, default=365)
        s.add_argument("--key-type", choices=["ec", "rsa"], default="ec")
        s.add_argument("--dns", nargs="*", help="additional DNS subjectAltNames")

    s = ps.add_parser("revoke", help="revoke a certificate and regenerate the CRL")
    ca(s)
    s.add_argument("--cert", required=True)
    s.add_argument("--reason", default="keyCompromise")

    s = ps.add_parser("crl", help="regenerate (and optionally publish) the CRL")
    ca(s)
    s.add_argument("--publish-to", metavar="DIR")

    s = ps.add_parser("check", help="validate the installed signing identity")
    s.add_argument("--pki-dir", default=default_pki)
    s.add_argument("--warn-days", type=int, default=30)
    s.add_argument("--log-dir", default="/var/lib/mirage",
                   help="evidence directory the key must not live in")

    s = ps.add_parser("fingerprint", help="print a certificate's SHA-256 fingerprint")
    s.add_argument("cert")
    p.set_defaults(func=_cmd_pki)


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="mirage", description=__doc__)
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = ap.add_subparsers(dest="command", required=True)

    r = sub.add_parser("run", help="run the honeypot daemon")
    r.add_argument("-c", "--config", help="INI config file (default: /etc/mirage/mirage.conf if present)")
    r.add_argument("--log", "--log-file", dest="log_file", help="evidence log path")
    r.add_argument("--pki-dir", help="signing key/certificate directory (default /etc/mirage/pki)")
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
    v.add_argument("--pki-dir", default="/etc/mirage/pki",
                   help="where ca.crt, crl.pem and certs/ are found (default /etc/mirage/pki)")
    v.add_argument("--ca", help="trusted CA certificate (overrides --pki-dir)")
    v.add_argument("--certs", help="directory of signing certificates named <sha256>.crt")
    v.add_argument("--crl", help="certificate revocation list")
    v.add_argument("--pubkey", help="verify with a raw public key instead (legacy logs; "
                   "skips certificate checks)")
    v.add_argument("--anchor", action="append", metavar="FILE",
                   help="checkpoint mirror or exported syslog to compare against (repeatable)")
    v.add_argument("--strict", action="store_true",
                   help="fail if any record is not covered by a signed checkpoint")
    v.set_defaults(func=_cmd_verify)

    h = sub.add_parser("health", help="check a running daemon's health file "
                       "(exit 0 ok, 1 degraded, 2 failed/stale)")
    h.add_argument("--file", default="/run/mirage/health.json")
    h.add_argument("--max-age", type=float, default=30.0,
                   help="seconds after which the file counts as stale")
    h.set_defaults(func=_cmd_health)

    _add_pki_parser(sub)

    a = sub.add_parser("archive", help="authenticated encrypted evidence archives")
    asub = a.add_subparsers(dest="arc_cmd", required=True)
    s = asub.add_parser("seal", help="archive the evidence log (and optionally rotate it)")
    s.add_argument("--log", default="/var/lib/mirage/events.jsonl")
    s.add_argument("--out-dir", default="/var/lib/mirage/archive")
    s.add_argument("--rotate", action="store_true",
                   help="truncate the live log after the archive is verified (daemon stopped)")
    s.add_argument("--passphrase-env", metavar="VAR")
    for cmd, desc in (("verify", "check an archive's authenticity without extracting"),
                      ("open", "authenticate, decrypt and extract an archive")):
        s = asub.add_parser(cmd, help=desc)
        s.add_argument("archive")
        s.add_argument("--passphrase-env", metavar="VAR")
        if cmd == "open":
            s.add_argument("--out", required=True, help="new or empty output directory")
    a.set_defaults(func=_cmd_archive)

    d = sub.add_parser("demo", help="run a complete, unprivileged localhost demonstration")
    d.add_argument("--keep", action="store_true", help="keep the temporary demo directory")
    d.set_defaults(func=_cmd_demo)

    t = sub.add_parser("lab-traffic", help="send synthetic attack-like traffic to a Mirage "
                       "host you own (loopback, or private ranges with --i-own-this-lab)")
    t.add_argument("target")
    t.add_argument("--i-own-this-lab", action="store_true",
                   help="allow private (RFC 1918 / ULA) targets in an isolated lab")
    t.add_argument("--ssh-port", type=int, default=2222)
    t.add_argument("--ftp-port", type=int, default=2121)
    t.add_argument("--http-port", type=int, default=8080)
    t.set_defaults(func=_cmd_lab_traffic)

    k = sub.add_parser("credential-key", help="create a persistent credential fingerprint key")
    k.add_argument("path")
    k.set_defaults(func=_cmd_credential_key)
    return ap


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)
