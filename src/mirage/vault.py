"""Hash-chained JSONL evidence log with periodic OpenSSL RSA-SHA256 checkpoints."""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import subprocess
import threading
import time

try:  # POSIX advisory locking; not available on Windows
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None

log = logging.getLogger("mirage.vault")

GENESIS = "0" * 64


class VaultError(RuntimeError):
    """The evidence log cannot be safely continued."""


def digest(rec: dict) -> str:
    return hashlib.sha256(json.dumps(rec, sort_keys=True).encode()).hexdigest()


def scan(path: str):
    """Walk an existing log and validate its hash chain.

    Returns ``(head, count, partial)`` where *partial* is the raw bytes of an
    unterminated final line (left behind by a crash mid-write), or None.
    A record is only trusted once its terminating newline has been written.
    Raises VaultError if the chain is broken or a complete line is invalid.

    Lines that are not JSON are accepted only in the form a previous recovery
    left them: immediately followed by a ``vault_recovery`` record that names
    their SHA-256.
    """
    head, n, pending = GENESIS, 0, None
    with open(path, "rb") as f:
        data = f.read()
    lines = data.split(b"\n")
    tail = lines.pop()  # b"" if the file ends with a newline
    for lineno, raw in enumerate(lines, 1):
        try:
            rec = json.loads(raw)
            h = rec.pop("hash")
        except (ValueError, KeyError, AttributeError, TypeError):
            if pending is not None:
                raise VaultError(f"line {lineno}: consecutive unreadable lines")
            pending = (lineno, hashlib.sha256(raw).hexdigest())
            continue
        if rec.get("prev") != head or digest(rec) != h:
            raise VaultError(f"line {lineno}: hash chain broken; refusing to append")
        if pending is not None:
            ev = rec.get("event", {})
            if ev.get("type") != "vault_recovery" or ev.get("sha256") != pending[1]:
                raise VaultError(f"line {pending[0]}: unreadable record without recovery marker")
            pending = None
        head, n = h, n + 1
    if pending is not None:
        raise VaultError(f"line {pending[0]}: unreadable record without recovery marker")
    return head, n, (tail or None)


class Vault:
    """Append-only, hash-chained evidence log.

    Each record is ``{ts, prev, event, hash}``; ``hash`` is the SHA-256 of the
    canonical JSON of the other three fields. Every *every* records (and on
    shutdown) the chain head is signed with an RSA key via OpenSSL.
    """

    def __init__(self, path, key, every=5, fsync=True):
        self.path, self.key, self.every, self.fsync = path, key, every, fsync
        self.lock = threading.Lock()
        self.prev, self.n, self.signed_n = GENESIS, 0, 0
        self.last_checkpoint: float | None = None
        self._lockfile = None
        self._acquire_writer_lock()
        if os.path.exists(path):  # on restart, continue the existing chain
            self.prev, self.n, partial = scan(path)
            if partial is not None:
                self._recover(partial)
            self.signed_n = self.n  # unknown: re-sign the head at the next checkpoint
            log.info("continuing evidence chain at record %d", self.n)

    def _acquire_writer_lock(self):
        """Prevent two daemons from interleaving writes to the same chain."""
        if fcntl is None:
            return
        self._lockfile = open(self.path + ".lock", "a")
        try:
            fcntl.flock(self._lockfile, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            self._lockfile.close()
            raise VaultError(f"{self.path} is in use by another Mirage process") from None

    def close(self):
        if self._lockfile is not None:
            self._lockfile.close()
            self._lockfile = None

    def _recover(self, partial: bytes):
        """Terminate a torn final line and record that it happened.

        The log is append-only, so the fragment cannot be removed; instead the
        recovery record binds its hash into the chain so verifiers can tell a
        crash artefact from tampering.
        """
        with open(self.path, "ab") as f:
            f.write(b"\n")
        try:  # the record was complete except for its newline: adopt it
            rec = json.loads(partial)
            h = rec.pop("hash")
            if rec.get("prev") == self.prev and digest(rec) == h:
                self.prev, self.n = h, self.n + 1
                log.warning("evidence log was missing a final newline; record adopted")
                return
        except (ValueError, KeyError, AttributeError, TypeError):
            pass
        log.warning("evidence log ends with an incomplete record (%d bytes); recording recovery",
                    len(partial))
        self.append({"type": "vault_recovery", "reason": "incomplete_record",
                     "sha256": hashlib.sha256(partial).hexdigest(), "bytes": len(partial)})

    @staticmethod
    def digest(rec):
        return digest(rec)

    def append(self, event):
        with self.lock:
            rec = {"ts": round(time.time(), 3), "prev": self.prev, "event": event}
            rec["hash"] = digest(rec)
            line = (json.dumps(rec, sort_keys=True) + "\n").encode()
            with open(self.path, "ab") as f:  # append mode also works with chattr +a
                f.write(line)
                f.flush()
                if self.fsync:
                    os.fsync(f.fileno())
            self.prev, self.n = rec["hash"], self.n + 1
            if self.n % self.every == 0:
                self._checkpoint()

    def checkpoint(self):
        with self.lock:
            self._checkpoint()

    def _checkpoint(self):
        if self.n == 0:
            return
        sig = subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", self.key],
            input=self.prev.encode(), capture_output=True, check=True,
        ).stdout
        with open(self.path + ".checkpoints", "a", encoding="ascii") as f:
            f.write(f"{self.n} {self.prev} {base64.b64encode(sig).decode()}\n")
            f.flush()
            if self.fsync:
                os.fsync(f.fileno())
        self.signed_n = self.n
        self.last_checkpoint = time.time()
