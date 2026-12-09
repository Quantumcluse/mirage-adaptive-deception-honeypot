"""Authenticated archive tests. Uses disposable files and a low KDF cost for speed."""
import hashlib
import hmac
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from mirage import archive  # noqa: E402

PASS = "synthetic-archive-passphrase"
ITER = 1000  # tests only; production default is 600 000


@unittest.skipUnless(shutil.which("openssl"), "openssl CLI not available")
class ArchiveTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="mirage-arc-test-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.log = os.path.join(self.dir, "events.jsonl")
        with open(self.log, "w", newline="\n") as f:
            for i in range(50):
                f.write(json.dumps({"event": {"type": "connect", "i": i}, "hash": f"{i:064x}",
                                    "prev": "0" * 64, "ts": 1.0}) + "\n")
        with open(self.log + ".checkpoints", "w") as f:
            f.write('{"v":2}\n')
        self.arc = os.path.join(self.dir, "a.marc")

    def _create(self):
        return archive.create([self.log, self.log + ".checkpoints"], self.arc, PASS, ITER)

    def _bytes(self):
        with open(self.arc, "rb") as f:
            return bytearray(f.read())

    def _put(self, data):
        with open(self.arc, "wb") as f:
            f.write(bytes(data))

    def test_round_trip(self):
        header = self._create()
        self.assertEqual(set(header["files"]), {"events.jsonl", "events.jsonl.checkpoints"})
        self.assertEqual(archive.authenticate(self.arc, PASS)["files"], header["files"])
        out = os.path.join(self.dir, "out")
        archive.open_archive(self.arc, out, PASS)
        with open(self.log, "rb") as a, open(os.path.join(out, "events.jsonl"), "rb") as b:
            self.assertEqual(a.read(), b.read())

    def test_plaintext_not_visible_in_archive(self):
        self._create()
        self.assertNotIn(b'"type": "connect"', bytes(self._bytes()))

    def test_wrong_passphrase(self):
        self._create()
        with self.assertRaisesRegex(archive.ArchiveError, "authentication failed"):
            archive.authenticate(self.arc, "not-the-passphrase")

    def test_flipped_ciphertext_bit_is_rejected_before_decryption(self):
        self._create()
        data = self._bytes()
        data[len(data) // 2] ^= 0x01
        self._put(data)
        with mock.patch.object(archive, "_openssl_enc", side_effect=AssertionError("decrypted")):
            with self.assertRaisesRegex(archive.ArchiveError, "authentication failed"):
                archive.open_archive(self.arc, os.path.join(self.dir, "o"), PASS)
        self.assertFalse(os.path.exists(os.path.join(self.dir, "o")))

    def test_modified_manifest_is_rejected(self):
        self._create()
        data = bytes(self._bytes())
        line_end = data.index(b"\n") + 1
        header = json.loads(data[len(archive.MAGIC):line_end])
        header["files"]["events.jsonl"]["sha256"] = "0" * 64
        new_line = archive.MAGIC + json.dumps(header, sort_keys=True).encode() + b"\n"
        self._put(new_line + data[line_end:])
        with self.assertRaisesRegex(archive.ArchiveError, "authentication failed"):
            archive.authenticate(self.arc, PASS)

    def test_truncated_and_garbage_files(self):
        self._create()
        data = self._bytes()
        self._put(data[:-10])
        with self.assertRaises(archive.ArchiveError):
            archive.authenticate(self.arc, PASS)
        self._put(b"definitely not an archive")
        with self.assertRaisesRegex(archive.ArchiveError, "not a Mirage archive"):
            archive.authenticate(self.arc, PASS)

    def test_output_directory_must_be_empty(self):
        self._create()
        out = os.path.join(self.dir, "busy")
        os.makedirs(out)
        open(os.path.join(out, "x"), "w").close()
        with self.assertRaises(archive.ArchiveError):
            archive.open_archive(self.arc, out, PASS)

    def _forge(self, build_tar, manifest):
        """Build an archive with a *valid* tag around hostile content (worst case:
        the attacker knows the passphrase). Extraction must still refuse it."""
        plain = os.path.join(self.dir, "evil.tar.gz")
        with tarfile.open(plain, "w:gz") as tar:
            build_tar(tar)
        cipher = os.path.join(self.dir, "evil.enc")
        archive._openssl_enc(False, PASS, ITER, plain, cipher)
        salt = os.urandom(16)
        header = {"format": 1, "kdf": "pbkdf2-sha256", "iterations": ITER,
                  "cipher": "aes-256-ctr", "mac": "hmac-sha256", "mac_salt": salt.hex(),
                  "created": 0, "files": manifest}
        line = archive.MAGIC + json.dumps(header, sort_keys=True).encode() + b"\n"
        with open(cipher, "rb") as f:
            body = f.read()
        tag = hmac.new(archive._mac_key(PASS, salt, ITER), line + body, hashlib.sha256).digest()
        self._put(line + body + tag)

    def test_path_traversal_member_is_rejected(self):
        payload = b"owned"
        evil = os.path.join(self.dir, "payload")
        with open(evil, "wb") as f:
            f.write(payload)
        name = "../escaped.txt"
        self._forge(lambda t: t.add(evil, arcname=name),
                    {name: {"sha256": hashlib.sha256(payload).hexdigest(), "size": 5}})
        out = os.path.join(self.dir, "o", "inner")
        with self.assertRaisesRegex(archive.ArchiveError, "unexpected archive member"):
            archive.open_archive(self.arc, out, PASS)
        self.assertFalse(os.path.exists(os.path.join(self.dir, "o", "escaped.txt")))

    def test_symlink_member_is_rejected(self):
        def build(tar):
            info = tarfile.TarInfo("events.jsonl")
            info.type = tarfile.SYMTYPE
            info.linkname = "/etc/passwd"
            tar.addfile(info)
        self._forge(build, {"events.jsonl": {"sha256": "0" * 64, "size": 0}})
        with self.assertRaisesRegex(archive.ArchiveError, "unexpected archive member"):
            archive.open_archive(self.arc, os.path.join(self.dir, "o"), PASS)

    def test_member_not_matching_manifest_is_rejected(self):
        evil = os.path.join(self.dir, "events.jsonl.alt")
        with open(evil, "wb") as f:
            f.write(b"forged")
        self._forge(lambda t: t.add(evil, arcname="events.jsonl"),
                    {"events.jsonl": {"sha256": "1" * 64, "size": 6}})
        with self.assertRaisesRegex(archive.ArchiveError, "checksum mismatch"):
            archive.open_archive(self.arc, os.path.join(self.dir, "o"), PASS)

    def test_passphrase_never_on_command_line(self):
        calls = []
        real = subprocess.run

        def spy(cmd, *a, **kw):
            calls.append(" ".join(cmd))
            return real(cmd, *a, **kw)
        with mock.patch.object(archive.subprocess, "run", spy):
            self._create()
            archive.open_archive(self.arc, os.path.join(self.dir, "o"), PASS)
        self.assertEqual(len(calls), 2)
        self.assertFalse(any(PASS in c for c in calls))

    def test_seal_with_rotation(self):
        out_dir = os.path.join(self.dir, "archive")
        with mock.patch.object(archive, "DEFAULT_ITERATIONS", ITER):
            path = archive.seal(self.log, out_dir, PASS, rotate=True, iterations=ITER)
        self.assertEqual(os.path.getsize(self.log), 0)
        self.assertEqual(os.path.getsize(self.log + ".checkpoints"), 0)
        archive.authenticate(path, PASS)
        with open(os.path.join(out_dir, "INDEX")) as f:
            entry = f.read()
        self.assertIn(os.path.basename(path), entry)
        self.assertIn("records=50", entry)
        self.assertIn("head=" + f"{49:064x}", entry)

    def test_seal_without_rotation_keeps_log(self):
        size = os.path.getsize(self.log)
        archive.seal(self.log, os.path.join(self.dir, "archive"), PASS, iterations=ITER)
        self.assertEqual(os.path.getsize(self.log), size)

    def test_empty_passphrase_refused(self):
        with self.assertRaises(archive.ArchiveError):
            archive.create([self.log], self.arc, "", ITER)

    @unittest.skipIf(archive.fcntl is None, "POSIX file locking only")
    def test_rotation_refused_while_daemon_holds_lock(self):
        lock = open(self.log + ".lock", "a")
        self.addCleanup(lock.close)
        archive.fcntl.flock(lock, archive.fcntl.LOCK_EX)
        with self.assertRaisesRegex(archive.ArchiveError, "running"):
            archive.seal(self.log, os.path.join(self.dir, "archive"), PASS, rotate=True,
                         iterations=ITER)


if __name__ == "__main__":
    unittest.main()
