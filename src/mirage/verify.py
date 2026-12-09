"""Offline verification of a Mirage evidence log and its signed checkpoints.

Checks, in order:

1. the hash chain (every record links to its predecessor and hashes correctly;
   crash fragments are accepted only with a chained ``vault_recovery`` record);
2. the checkpoint chain (contiguous ``seq``, each ``prev_cp`` equal to the
   hash of the previous checkpoint line, ``head`` equal to the chain head at
   record ``n``);
3. each signature, with the certificate named by the checkpoint, which must
   chain to the trusted CA, be valid at the checkpoint time and not revoked
   (or with a raw public key in ``pubkey`` mode, which skips certificate checks);
4. optional external anchors (mirror file / syslog export): every anchored
   checkpoint must still be present, unchanged, in the log's checkpoint file,
   which detects truncation of the log tail together with its checkpoints;
5. records after the last checkpoint are reported (a failure with ``strict``).
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
from dataclasses import dataclass, field

from . import checkpoint, pki
from .vault import GENESIS, digest


@dataclass
class Result:
    ok: bool
    message: str
    records: int = 0
    checkpoints: int = 0
    warnings: list = field(default_factory=list)

    def __str__(self):
        return self.message


class _Fail(Exception):
    pass


class _Trust:
    """Resolves checkpoint certificates and caches per-certificate checks."""

    def __init__(self, pubkey, ca, certs_dir, crl, tmp):
        self.pubkey, self.ca, self.certs_dir, self.crl, self.tmp = pubkey, ca, certs_dir, crl, tmp
        self.keys, self.windows = {}, {}

    def key_for(self, cp) -> str:
        if self.pubkey:
            return self.pubkey
        fp = cp.get("cert")
        if not isinstance(fp, str) or not all(c in "0123456789abcdef" for c in fp) \
                or len(fp) != 64:
            raise _Fail(f"MALFORMED certificate reference in checkpoint {cp.get('seq')}")
        if fp not in self.keys:
            path = os.path.join(self.certs_dir or "", fp + ".crt")
            if not self.certs_dir or not os.path.exists(path):
                raise _Fail(f"UNKNOWN certificate {fp[:16]} for checkpoint {cp['seq']}")
            if pki.fingerprint(path) != fp:
                raise _Fail(f"certificate file {fp[:16]} does not match its fingerprint")
            info = pki.cert_info(path)
            if info["is_ca"] or not info["digital_signature"]:
                raise _Fail(f"certificate {fp[:16]} is not a signing certificate")
            pub = os.path.join(self.tmp, fp + ".pub")
            with open(pub, "wb") as f:
                f.write(pki.public_key_pem(path, True) + b"\n")
            self.keys[fp] = (pub, path)
        lo, hi = self.windows.get(fp, (cp["ts"], cp["ts"]))
        self.windows[fp] = (min(lo, cp["ts"]), max(hi, cp["ts"]))
        return self.keys[fp][0]

    def check_certificates(self, warnings):
        """Validity at signing time, then revocation status as of now.

        The chain (trust + validity window) is checked at the first and last
        time each certificate signed. Revocation is checked separately against
        the current CRL: a CRL is only valid from its issue date, so it cannot
        be applied "at" an earlier signing time. Any revocation fails the log,
        because the moment a key was really compromised is unknown.
        """
        for fp, (lo, hi) in self.windows.items():
            path = self.keys[fp][1]
            for t in {lo, hi}:
                ok, msg = pki.verify_chain(path, self.ca, attime=t)
                if not ok:
                    raise _Fail(f"UNTRUSTED certificate {fp[:16]}: {msg} (at signing time)")
            if self.crl:
                ok, msg = pki.verify_chain(path, self.ca, self.crl)
                if not ok and "revoked" in msg:
                    raise _Fail(f"REVOKED certificate {fp[:16]}: {msg}")
                if not ok and "CRL" in msg:
                    warnings.append(f"revocation status of {fp[:16]} unknown: {msg}; "
                                    "refresh the CRL")
                elif not ok and "expired" not in msg:
                    raise _Fail(f"UNTRUSTED certificate {fp[:16]}: {msg}")


def _scan_log(log):
    prev, heads, pending, n, warnings = GENESIS, {}, None, 0, []
    try:
        with open(log, "rb") as f:
            data = f.read()
    except OSError as e:
        raise _Fail(f"cannot read log: {e.strerror}") from None
    lines = data.split(b"\n")
    if lines and lines[-1] == b"":
        lines.pop()
    else:
        warnings.append("log ends with an incomplete record (crash during write?)")
        lines.pop()
    for lineno, raw in enumerate(lines, 1):
        try:
            rec = json.loads(raw)
            h = rec.pop("hash")
            if not isinstance(rec.get("event"), dict):
                raise ValueError
        except (ValueError, KeyError, AttributeError, TypeError):
            if pending is not None:
                raise _Fail(f"UNREADABLE record at line {lineno}") from None
            pending = (lineno, hashlib.sha256(raw).hexdigest())
            continue
        if rec.get("prev") != prev:
            raise _Fail(f"BROKEN CHAIN at record {n + 1}")
        if digest(rec) != h:
            raise _Fail(f"TAMPERED record {n + 1}")
        if pending is not None:
            ev = rec["event"]
            if ev.get("type") != "vault_recovery" or ev.get("sha256") != pending[1]:
                raise _Fail(f"UNREADABLE record at line {pending[0]}")
            warnings.append(f"line {pending[0]}: incomplete record from a crash, "
                            "acknowledged by a signed-chain recovery record")
            pending = None
        n += 1
        prev = heads[n] = h
    if pending is not None:
        raise _Fail(f"UNREADABLE record at line {pending[0]}")
    return heads, n, warnings


def verify(log: str, pubkey: str | None = None, *, ca: str | None = None,
           certs_dir: str | None = None, crl: str | None = None, anchors=(),
           strict: bool = False) -> Result:
    """Verify *log*. Use either *pubkey* (raw key, legacy) or *ca* + *certs_dir*."""
    state = {"n": 0, "cps": 0, "warnings": []}
    tmp = tempfile.mkdtemp(prefix="mirage-verify-")
    try:
        _verify(log, pubkey, ca, certs_dir, crl, anchors, strict, state, tmp)
    except _Fail as e:
        return Result(False, str(e), state["n"], state["cps"], state["warnings"])
    except pki.PKIError as e:
        return Result(False, f"PKI error: {e}", state["n"], state["cps"], state["warnings"])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return Result(True, "OK", state["n"], state["cps"], state["warnings"])


def _verify(log, pubkey, ca, certs_dir, crl, anchors, strict, st, tmp):
    if not pubkey and not ca:
        raise _Fail("no trust anchor: give a CA certificate (or a public key)")
    if crl and not os.path.exists(crl):
        st["warnings"].append(f"CRL {crl} not found; revocation not checked")
        crl = None
    heads, n, warnings = _scan_log(log)
    st["n"], st["warnings"] = n, warnings
    trust = _Trust(pubkey, ca, certs_dir, crl, tmp)
    if pubkey:
        warnings.append("raw public key mode: certificate validity and revocation not checked")

    cp_path = log + ".checkpoints"
    if not os.path.exists(cp_path):
        if n == 0:
            return
        raise _Fail("MISSING checkpoints file")
    seq, prev_cp, last_n, last_ts, torn = 0, GENESIS, 0, None, None
    by_seq = {}
    with open(cp_path, encoding="utf-8", errors="replace") as f:
        lines = f.read().splitlines()
    for idx, line in enumerate(lines, 1):
        cp = checkpoint.parse(line)
        if cp is None:
            if not line.strip():
                continue
            if torn is not None:
                raise _Fail(f"MALFORMED checkpoint line {idx}")
            torn = idx
            continue
        if cp["v"] == 1:
            if not pubkey:
                raise _Fail(f"legacy checkpoint at line {idx} needs a public key (--pubkey)")
            if heads.get(cp["n"]) != cp["head"]:
                raise _Fail(f"CHECKPOINT {cp['n']} does not match chain")
            if not checkpoint.verify_signature(pubkey, cp["head"].encode(), cp["sig"]):
                raise _Fail(f"BAD SIGNATURE at checkpoint {cp['n']}")
        else:
            if cp["seq"] != seq + 1:
                raise _Fail(f"CHECKPOINT SEQUENCE gap: expected {seq + 1}, found {cp['seq']} "
                            "(checkpoint removed?)")
            if cp["prev_cp"] != prev_cp:
                raise _Fail(f"CHECKPOINT CHAIN broken at checkpoint {cp['seq']}")
            if heads.get(cp["n"]) != cp["head"] or cp["n"] < last_n:
                raise _Fail(f"CHECKPOINT {cp['seq']} does not match chain")
            if not checkpoint.verify_signature(trust.key_for(cp), checkpoint.canonical(cp),
                                               cp["sig"]):
                raise _Fail(f"BAD SIGNATURE at checkpoint {cp['seq']}")
            if last_ts is not None and cp["ts"] < last_ts:
                warnings.append(f"checkpoint {cp['seq']} timestamp goes backwards")
            last_ts = cp["ts"]
            by_seq[cp["seq"]] = cp
        if torn is not None:
            warnings.append(f"checkpoint line {torn}: incomplete line from a crash, "
                            "skipped; the following checkpoint chains past it")
            torn = None
        seq += 1
        prev_cp = checkpoint.line_hash(line)
        last_n = cp["n"]
        st["cps"] += 1
    if torn is not None:
        warnings.append(f"checkpoint line {torn}: incomplete final line (crash during write?)")
    if not pubkey:
        trust.check_certificates(warnings)

    for path in anchors:
        for a in checkpoint.read_anchor_file(path):
            mine = by_seq.get(a["seq"])
            if mine is None:
                raise _Fail(f"TRUNCATED: anchored checkpoint {a['seq']} (record {a['n']}) is "
                            "missing from the log")
            if mine["sig"] != a["sig"] or mine["head"] != a["head"] or mine["n"] != a["n"]:
                raise _Fail(f"ANCHOR MISMATCH at checkpoint {a['seq']}")

    if n > last_n:
        msg = f"{n - last_n} record(s) after the last signed checkpoint"
        if strict:
            raise _Fail(f"UNSIGNED TAIL: {msg}")
        warnings.append(msg)
