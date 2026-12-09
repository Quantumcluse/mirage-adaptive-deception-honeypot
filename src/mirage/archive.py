"""Authenticated, encrypted evidence archives (encrypt-then-MAC).

File layout::

    MIRAGEARC1 <header JSON>\\n      header: KDF parameters, MAC salt, file manifest
    <ciphertext>                    `openssl enc -aes-256-ctr -pbkdf2` of a tar.gz
    <32-byte tag>                   HMAC-SHA256(mac_key, header line || ciphertext)

The encryption key is derived by OpenSSL (PBKDF2-SHA256, random salt stored in
the ciphertext); the MAC key is derived independently in Python (PBKDF2-SHA256
with its own salt from the header). The tag authenticates the header, so the
manifest and KDF parameters cannot be altered either.

Opening an archive verifies the tag *before* decrypting anything, then extracts
only the regular files named in the manifest, checking each one's SHA-256.
The passphrase is passed to OpenSSL through the environment, never argv.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import subprocess
import tarfile
import tempfile
import time

MAGIC = b"MIRAGEARC1 "
TAG_LEN = 32
DEFAULT_ITERATIONS = 600_000
MAX_HEADER = 64 * 1024
_ENV = "MIRAGE_ARCHIVE_PASSPHRASE"

try:
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None


class ArchiveError(RuntimeError):
    pass


def _mac_key(passphrase: str, salt: bytes, iterations: int) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", passphrase.encode(), salt, iterations, dklen=32)


def _openssl_enc(decrypt: bool, passphrase: str, iterations: int, src, dst):
    args = ["openssl", "enc", "-aes-256-ctr", "-pbkdf2", "-iter", str(iterations),
            "-md", "sha256", "-pass", f"env:{_ENV}", "-in", src, "-out", dst]
    if decrypt:
        args.insert(2, "-d")
    env = dict(os.environ)
    env[_ENV] = passphrase
    try:
        r = subprocess.run(args, env=env, capture_output=True, timeout=600)
    except FileNotFoundError:
        raise ArchiveError("openssl not found") from None
    if r.returncode:
        raise ArchiveError("openssl enc failed: " + r.stderr.decode(errors="replace").strip()[-200:])


def _sha256_file(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def create(paths, out_path, passphrase: str, iterations: int = DEFAULT_ITERATIONS) -> dict:
    """Write an archive of *paths* (stored under their base names). Returns the header."""
    if not passphrase:
        raise ArchiveError("an archive passphrase is required")
    names = [os.path.basename(p) for p in paths]
    if len(set(names)) != len(names):
        raise ArchiveError("archive members must have distinct file names")
    manifest = {}
    with tempfile.TemporaryDirectory(prefix="mirage-arc-") as tmp:
        plain = os.path.join(tmp, "plain.tar.gz")
        with tarfile.open(plain, "w:gz") as tar:
            for p, name in zip(paths, names):
                manifest[name] = {"sha256": _sha256_file(p), "size": os.path.getsize(p)}
                tar.add(p, arcname=name, recursive=False)
        cipher = os.path.join(tmp, "cipher")
        _openssl_enc(False, passphrase, iterations, plain, cipher)
        mac_salt = secrets.token_bytes(16)
        header = {"format": 1, "kdf": "pbkdf2-sha256", "iterations": iterations,
                  "cipher": "aes-256-ctr", "mac": "hmac-sha256", "mac_salt": mac_salt.hex(),
                  "created": round(time.time(), 3), "files": manifest}
        header_line = MAGIC + json.dumps(header, sort_keys=True).encode() + b"\n"
        mac = hmac.new(_mac_key(passphrase, mac_salt, iterations), header_line, hashlib.sha256)
        tmp_out = out_path + ".partial"
        fd = os.open(tmp_out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as out, open(cipher, "rb") as c:
                out.write(header_line)
                for chunk in iter(lambda: c.read(1 << 20), b""):
                    mac.update(chunk)
                    out.write(chunk)
                out.write(mac.digest())
                out.flush()
                os.fsync(out.fileno())
            if os.path.exists(out_path):
                raise ArchiveError(f"{out_path} already exists")
            os.replace(tmp_out, out_path)
        finally:
            if os.path.exists(tmp_out):
                os.unlink(tmp_out)
    return header


def _read_header(f):
    line = f.readline(MAX_HEADER)
    if not line.startswith(MAGIC) or not line.endswith(b"\n"):
        raise ArchiveError("not a Mirage archive (or header damaged)")
    try:
        header = json.loads(line[len(MAGIC):])
        iterations = int(header["iterations"])
        salt = bytes.fromhex(header["mac_salt"])
        files = header["files"]
        if header.get("format") != 1 or not isinstance(files, dict) or iterations < 1:
            raise ValueError
    except (ValueError, KeyError, TypeError):
        raise ArchiveError("malformed archive header") from None
    return line, header, iterations, salt


def authenticate(path, passphrase: str) -> dict:
    """Check the archive's tag without decrypting. Returns the header or raises."""
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        line, header, iterations, salt = _read_header(f)
        body = size - len(line) - TAG_LEN
        if body < 0:
            raise ArchiveError("archive is truncated")
        mac = hmac.new(_mac_key(passphrase, salt, iterations), line, hashlib.sha256)
        remaining = body
        while remaining:
            chunk = f.read(min(1 << 20, remaining))
            if not chunk:
                raise ArchiveError("archive is truncated")
            mac.update(chunk)
            remaining -= len(chunk)
        tag = f.read(TAG_LEN)
    if not hmac.compare_digest(mac.digest(), tag):
        raise ArchiveError("authentication failed: wrong passphrase or the archive was modified")
    return header


def open_archive(path, out_dir, passphrase: str) -> dict:
    """Authenticate, decrypt and safely extract into *out_dir* (created, must be new/empty)."""
    header = authenticate(path, passphrase)
    files = header["files"]
    if os.path.exists(out_dir) and os.listdir(out_dir):
        raise ArchiveError(f"{out_dir} is not empty")
    os.makedirs(out_dir, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="mirage-arc-") as tmp:
        cipher, plain = os.path.join(tmp, "cipher"), os.path.join(tmp, "plain.tar.gz")
        with open(path, "rb") as f, open(cipher, "wb") as c:
            line = f.readline(MAX_HEADER)
            remaining = os.path.getsize(path) - len(line) - TAG_LEN
            while remaining:
                chunk = f.read(min(1 << 20, remaining))
                c.write(chunk)
                remaining -= len(chunk)
        _openssl_enc(True, passphrase, int(header["iterations"]), cipher, plain)
        seen = set()
        with tarfile.open(plain, "r:gz") as tar:
            for member in tar:
                name = member.name
                if (not member.isreg() or name not in files or name in seen
                        or os.path.basename(name) != name or name in ("", ".", "..")):
                    raise ArchiveError(f"unexpected archive member {name!r}")
                if member.size != files[name]["size"]:
                    raise ArchiveError(f"size mismatch for {name}")
                data = tar.extractfile(member).read()
                if hashlib.sha256(data).hexdigest() != files[name]["sha256"]:
                    raise ArchiveError(f"checksum mismatch for {name}")
                target = os.path.join(out_dir, name)
                fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as out:
                    out.write(data)
                seen.add(name)
        if seen != set(files):
            raise ArchiveError("archive is missing members: " + ", ".join(sorted(set(files) - seen)))
    return header


def _daemon_running(log_path) -> bool:
    if fcntl is None:
        return False
    lock = log_path + ".lock"
    if not os.path.exists(lock):
        return False
    with open(lock, "a") as f:
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return True
        fcntl.flock(f, fcntl.LOCK_UN)
    return False


def seal(log_path, out_dir, passphrase: str, rotate: bool = False,
         iterations: int = DEFAULT_ITERATIONS) -> str:
    """Archive the evidence log and its checkpoints; optionally start a fresh log.

    The archive is re-opened and fully checked before any truncation, and an
    entry is appended to ``out_dir/INDEX`` (archive name, SHA-256, final chain
    head) so the sequence of archives is itself recorded.
    """
    if rotate and _daemon_running(log_path):
        raise ArchiveError("Mirage is running on this log; stop it before rotating")
    members = [p for p in (log_path, log_path + ".checkpoints") if os.path.exists(p)]
    if log_path not in members:
        raise ArchiveError(f"{log_path} not found")
    os.makedirs(out_dir, exist_ok=True)
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    out = os.path.join(out_dir, f"mirage-{stamp}.marc")
    create(members, out, passphrase, iterations)
    with tempfile.TemporaryDirectory(prefix="mirage-seal-check-") as tmp:
        open_archive(out, os.path.join(tmp, "x"), passphrase)  # round-trip before rotating
    head = "-"
    with open(log_path, "rb") as f:
        lines = f.read().splitlines()
    for raw in reversed(lines):
        try:
            head = json.loads(raw)["hash"]
            break
        except (ValueError, KeyError, TypeError):
            continue
    with open(os.path.join(out_dir, "INDEX"), "a", encoding="ascii") as idx:
        idx.write(f"{os.path.basename(out)} sha256={_sha256_file(out)} "
                  f"records={len(lines)} head={head}\n")
    if rotate:
        for p in members:
            try:
                with open(p, "r+b") as f:
                    f.truncate(0)
            except PermissionError:
                raise ArchiveError(f"cannot truncate {p}: remove the append-only attribute first "
                                   "(scripts/seal.sh does this)") from None
    return out


__all__ = ["create", "authenticate", "open_archive", "seal", "ArchiveError"]
