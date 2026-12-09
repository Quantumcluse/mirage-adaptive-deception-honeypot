"""Credential redaction and sanitisation of attacker-controlled text.

Submitted passwords never leave the decoy handler in clear text. They are
replaced by a keyed fingerprint (HMAC-SHA256 truncated to 64 bits) that lets
the profiler and analysts see *whether* passwords repeat across attempts and
sources, without storing the passwords themselves. Without the key, the
fingerprints cannot be reversed by dictionary attack.
"""
from __future__ import annotations

import hashlib
import hmac
import logging
import os
import secrets

log = logging.getLogger("mirage.redact")

KEY_BYTES = 32
MAX_FIELD = 128


def clean(value, limit: int = MAX_FIELD) -> str:
    """Return *value* as a single printable line, safe to log or print to a terminal.

    Control characters (including ANSI escape sequences, CR/LF and NUL) are
    escaped as ``\\xNN``/``\\uNNNN``, and the result is truncated to *limit*.
    """
    s = value if isinstance(value, str) else str(value)
    out = []
    for c in s:
        if c.isprintable():
            out.append(c)
        elif ord(c) < 0x100:
            out.append(f"\\x{ord(c):02x}")
        else:
            out.append(f"\\u{ord(c):04x}")
    s = "".join(out)
    return s if len(s) <= limit else s[: limit - 3] + "..."


class CredentialRedactor:
    """Turns (user, password) into log-safe fields.

    mode="hmac"     -> {"user", "pw_fp", "pw_len"}
    mode="length"   -> {"user", "pw_len"}            (no fingerprint at all)
    hash_users=True -> usernames are fingerprinted as well ("user_fp")
    """

    MODES = ("hmac", "length")

    def __init__(self, key: bytes | None = None, mode: str = "hmac", hash_users: bool = False):
        if mode not in self.MODES:
            raise ValueError(f"unknown redaction mode {mode!r}")
        self.mode, self.hash_users = mode, hash_users
        self.key = key if key is not None else secrets.token_bytes(KEY_BYTES)
        if len(self.key) < 16:
            raise ValueError("redaction key must be at least 16 bytes")

    @classmethod
    def from_file(cls, path: str | None, **kw) -> "CredentialRedactor":
        """Load a persistent key (so fingerprints are comparable across restarts).

        With no path an ephemeral key is used: fingerprints are then only
        comparable within one daemon run.
        """
        if not path:
            log.info("credential fingerprints use an ephemeral per-run key")
            return cls(None, **kw)
        with open(path, "rb") as f:
            key = f.read()
        if os.name == "posix" and os.stat(path).st_mode & 0o077:
            raise PermissionError(f"{path} must not be accessible by group/other (chmod 600)")
        return cls(key.strip(), **kw)

    @staticmethod
    def generate_key_file(path: str):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(secrets.token_hex(KEY_BYTES).encode())

    def fingerprint(self, secret: str) -> str:
        mac = hmac.new(self.key, secret.encode("utf-8", "surrogateescape"), hashlib.sha256)
        return mac.hexdigest()[:16]

    def redact(self, user: str, password: str) -> dict:
        out = {"pw_len": len(password)}
        if self.hash_users:
            out["user_fp"] = self.fingerprint(user)
        else:
            out["user"] = clean(user, 64)
        if self.mode == "hmac":
            out["pw_fp"] = self.fingerprint(password)
        return out
