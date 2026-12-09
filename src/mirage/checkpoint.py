"""Certificate-bound, chained checkpoint records.

A v2 checkpoint is one JSON line::

    {"v": 2, "seq": 7, "n": 35, "head": "<chain head>", "ts": 1700000000.0,
     "cert": "<sha256 of the signing certificate>", "prev_cp": "<sha256 of the
     previous checkpoint line>", "sig": "<base64 signature>"}

The signature covers the canonical JSON of every field except ``sig``. Chaining
checkpoints (``seq`` + ``prev_cp``) makes removing or reordering any checkpoint
detectable; the certificate fingerprint lets a verifier pick the right
certificate after key rotation and check it was valid at signing time.

Legacy (v1) lines ``<n> <head> <base64 sig>`` are still understood.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import tempfile

VERSION = 2
ANCHOR_TAG = "mirage-checkpoint"


def canonical(fields: dict) -> bytes:
    return json.dumps({k: v for k, v in fields.items() if k != "sig"},
                      sort_keys=True, separators=(",", ":")).encode()


def line_hash(line: str) -> str:
    return hashlib.sha256(line.strip().encode()).hexdigest()


def parse(line: str):
    """Return a dict for a v2 line, a legacy dict ({"v": 1, ...}) or None if malformed."""
    line = line.strip()
    if not line:
        return None
    if line.startswith("{"):
        try:
            cp = json.loads(line)
        except ValueError:
            return None
        required = {"v", "seq", "n", "head", "ts", "cert", "prev_cp", "sig"}
        if not isinstance(cp, dict) or not required <= cp.keys() or cp["v"] != VERSION:
            return None
        if not (isinstance(cp["seq"], int) and isinstance(cp["n"], int)):
            return None
        return cp
    parts = line.split()
    if len(parts) == 3 and parts[0].isdigit():
        return {"v": 1, "n": int(parts[0]), "head": parts[1], "sig": parts[2]}
    return None


class Signer:
    """Signs with a private key file through OpenSSL (key material never enters Python)."""

    def __init__(self, key_path: str, cert_fingerprint: str):
        self.key_path, self.cert = key_path, cert_fingerprint

    def sign(self, data: bytes) -> bytes:
        r = subprocess.run(["openssl", "dgst", "-sha256", "-sign", self.key_path],
                           input=data, capture_output=True, timeout=30)
        if r.returncode:
            raise RuntimeError("checkpoint signing failed: "
                               + r.stderr.decode(errors="replace").strip()[-200:])
        return r.stdout

    def make(self, seq, n, head, ts, prev_cp) -> str:
        fields = {"v": VERSION, "seq": seq, "n": n, "head": head, "ts": round(ts, 3),
                  "cert": self.cert, "prev_cp": prev_cp}
        fields["sig"] = base64.b64encode(self.sign(canonical(fields))).decode()
        return json.dumps(fields, sort_keys=True, separators=(",", ":"))


def verify_signature(pubkey_pem_path: str, data: bytes, sig_b64: str) -> bool:
    try:
        sig = base64.b64decode(sig_b64, validate=True)
    except ValueError:
        return False
    fd, path = tempfile.mkstemp()
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(sig)
        r = subprocess.run(["openssl", "dgst", "-sha256", "-verify", pubkey_pem_path,
                            "-signature", path], input=data, capture_output=True, timeout=30)
        return r.returncode == 0
    finally:
        os.unlink(path)


def read_anchor_file(path: str) -> list:
    """Checkpoint lines from an anchor: a mirror file or exported syslog/journal text.

    Syslog lines look like ``... mirage-checkpoint {json}``; mirror files contain
    bare JSON lines. Anything else is ignored.
    """
    out = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            if ANCHOR_TAG in line:
                line = line.split(ANCHOR_TAG, 1)[1]
            i = line.find("{")
            if i >= 0:
                cp = parse(line[i:])
                if cp and cp["v"] == VERSION:
                    out.append(cp)
    return out
