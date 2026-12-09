"""Hash-chained JSONL evidence log with periodic OpenSSL RSA-SHA256 checkpoints."""
from __future__ import annotations

import hashlib
import json
import logging
import os
import threading
import time

from . import checkpoint
from .checkpoint import Signer

try:  # POSIX advisory locking; not available on Windows
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None
try:
    import syslog
except ImportError:  # pragma: no cover
    syslog = None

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
    """Append-only, hash-chained evidence log with signed, chained checkpoints.

    Each record is ``{ts, prev, event, hash}``; ``hash`` is the SHA-256 of the
    canonical JSON of the other three fields. The chain head is signed (see
    :mod:`mirage.checkpoint`) every *every* records, when *interval* seconds
    have passed with unsigned records (via :meth:`maybe_checkpoint`), and on
    shutdown. Checkpoints can be copied to *mirror* (another file system) and
    to syslog, so that a truncated log can be detected against an external
    anchor.
    """

    def __init__(self, path, signer: Signer | None, every=5, fsync=True, interval=30.0,
                 mirror: str | None = None, use_syslog: bool = False):
        self.path, self.signer, self.every, self.fsync = path, signer, every, fsync
        self.interval, self.mirror, self.use_syslog = interval, mirror, use_syslog
        self.cp_path = path + ".checkpoints"
        self.lock = threading.Lock()
        self.prev, self.n, self.signed_n = GENESIS, 0, 0
        self.cp_seq, self.cp_prev = 0, GENESIS
        self.last_checkpoint: float | None = None
        self._lockfile = None
        self._acquire_writer_lock()
        try:
            partial = None
            if os.path.exists(path):  # on restart, continue the existing chain
                self.prev, self.n, partial = scan(path)
                log.info("continuing evidence chain at record %d", self.n)
            self._load_checkpoints()
            if partial is not None:
                self._recover(partial)
        except BaseException:
            self.close()
            raise

    def _load_checkpoints(self):
        if not os.path.exists(self.cp_path):
            return
        with open(self.cp_path, "rb") as f:
            data = f.read()
        if data and not data.endswith(b"\n"):  # torn checkpoint line from a crash
            log.warning("checkpoint file ends with an incomplete line; terminating it")
            with open(self.cp_path, "ab") as f:
                f.write(b"\n")
        for line in data.decode(errors="replace").splitlines():
            cp = checkpoint.parse(line)
            if cp is None:
                continue
            if cp["n"] > self.n:
                raise VaultError("checkpoint file is ahead of the log (log truncated?)")
            self.cp_seq += 1
            self.cp_prev = checkpoint.line_hash(line)
            self.signed_n = cp["n"]

    def _acquire_writer_lock(self):
        """Prevent two daemons from interleaving writes to the same chain."""
        if fcntl is None:
            return
        self._lockfile = open(self.path + ".lock", "a")
        try:
            fcntl.flock(self._lockfile, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            self._lockfile.close()
            self._lockfile = None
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

    def _write(self, path, line: bytes):
        with open(path, "ab") as f:  # append mode also works with chattr +a
            f.write(line)
            f.flush()
            if self.fsync:
                os.fsync(f.fileno())

    def append(self, event):
        with self.lock:
            rec = {"ts": round(time.time(), 3), "prev": self.prev, "event": event}
            rec["hash"] = digest(rec)
            self._write(self.path, (json.dumps(rec, sort_keys=True) + "\n").encode())
            self.prev, self.n = rec["hash"], self.n + 1
            if self.n - self.signed_n >= self.every:
                self._checkpoint()

    @property
    def unsigned(self) -> int:
        return self.n - self.signed_n

    def checkpoint(self):
        """Sign the current head if any record is not yet covered by a checkpoint."""
        with self.lock:
            self._checkpoint()

    def maybe_checkpoint(self, now=None):
        """Time-based checkpoint: bounds how long a record can stay unsigned."""
        now = time.time() if now is None else now
        with self.lock:
            if self.unsigned and (self.last_checkpoint is None
                                  or now - self.last_checkpoint >= self.interval):
                self._checkpoint()

    def _checkpoint(self):
        if self.n == self.signed_n or self.signer is None:
            return
        line = self.signer.make(self.cp_seq + 1, self.n, self.prev, time.time(), self.cp_prev)
        self._write(self.cp_path, (line + "\n").encode())
        self.cp_seq += 1
        self.cp_prev = checkpoint.line_hash(line)
        self.signed_n = self.n
        self.last_checkpoint = time.time()
        self._anchor(line)

    def _anchor(self, line: str):
        """Best-effort copies outside the evidence directory; failures are logged."""
        if self.mirror:
            try:
                self._write(self.mirror, (line + "\n").encode())
            except OSError as e:
                log.error("cannot write checkpoint mirror %s: %s", self.mirror, e)
        if self.use_syslog and syslog is not None:
            syslog.syslog(syslog.LOG_NOTICE, f"{checkpoint.ANCHOR_TAG} {line}")
