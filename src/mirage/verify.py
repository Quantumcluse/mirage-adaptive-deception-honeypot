"""Offline verification of a Mirage evidence log and its signed checkpoints."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import tempfile
from dataclasses import dataclass, field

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


def _fail(msg, **kw):
    return Result(False, msg, **kw)


def verify(log: str, pub: str) -> Result:
    prev, heads, pending, n = GENESIS, {}, None, 0
    warnings = []
    try:
        with open(log, "rb") as f:
            data = f.read()
    except OSError as e:
        return _fail(f"cannot read log: {e.strerror}")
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
                return _fail(f"UNREADABLE record at line {lineno}", records=n)
            pending = (lineno, hashlib.sha256(raw).hexdigest())
            continue
        if rec.get("prev") != prev:
            return _fail(f"BROKEN CHAIN at record {n + 1}", records=n)
        if digest(rec) != h:
            return _fail(f"TAMPERED record {n + 1}", records=n)
        if pending is not None:
            ev = rec["event"]
            if ev.get("type") != "vault_recovery" or ev.get("sha256") != pending[1]:
                return _fail(f"UNREADABLE record at line {pending[0]}", records=n)
            warnings.append(f"line {pending[0]}: incomplete record from a crash, "
                            "acknowledged by a signed-chain recovery record")
            pending = None
        n += 1
        prev = heads[n] = h
    if pending is not None:
        return _fail(f"UNREADABLE record at line {pending[0]}", records=n)

    cp_path = log + ".checkpoints"
    if not os.path.exists(cp_path):
        if n == 0:
            return Result(True, "OK", warnings=warnings)
        return _fail("MISSING checkpoints file", records=n)
    cps, last_signed = 0, 0
    with open(cp_path, encoding="ascii", errors="replace") as f:
        for line in f:
            try:
                cn, head, sig = line.split()
                cn = int(cn)
                sig_bytes = base64.b64decode(sig, validate=True)
            except ValueError:
                return _fail(f"MALFORMED checkpoint line {cps + 1}", records=n, checkpoints=cps)
            if heads.get(cn) != head:
                return _fail(f"CHECKPOINT {cn} does not match chain", records=n, checkpoints=cps)
            with tempfile.NamedTemporaryFile(delete=False) as t:
                t.write(sig_bytes)
            try:
                r = subprocess.run(
                    ["openssl", "dgst", "-sha256", "-verify", pub, "-signature", t.name],
                    input=head.encode(), capture_output=True)
            finally:
                os.unlink(t.name)
            if r.returncode:
                return _fail(f"BAD SIGNATURE at checkpoint {cn}", records=n, checkpoints=cps)
            cps += 1
            last_signed = max(last_signed, cn)
    if n > last_signed:
        warnings.append(f"{n - last_signed} record(s) after the last signed checkpoint")
    return Result(True, "OK", records=n, checkpoints=cps, warnings=warnings)
