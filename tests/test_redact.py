"""Tests for credential redaction and text sanitisation."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from mirage.redact import CredentialRedactor, clean  # noqa: E402


class CleanTests(unittest.TestCase):
    def test_escapes_control_characters(self):
        self.assertEqual(clean("a\x1b[31mb\r\nc\x00"), "a\\x1b[31mb\\x0d\\x0ac\\x00")

    def test_keeps_printable_unicode(self):
        self.assertEqual(clean("café ✓"), "café ✓")

    def test_escapes_unicode_controls(self):
        self.assertEqual(clean("x‮y"), "x\\u202ey")  # right-to-left override

    def test_truncates(self):
        out = clean("x" * 500, 10)
        self.assertEqual(len(out), 10)
        self.assertTrue(out.endswith("..."))

    def test_non_string(self):
        self.assertEqual(clean(2121), "2121")


class RedactorTests(unittest.TestCase):
    def test_hmac_mode_never_contains_password(self):
        r = CredentialRedactor(b"k" * 32)
        out = r.redact("root", "hunter2-synthetic")
        self.assertEqual(set(out), {"user", "pw_fp", "pw_len"})
        self.assertNotIn("hunter2-synthetic", repr(out))
        self.assertEqual(out["pw_len"], len("hunter2-synthetic"))
        self.assertRegex(out["pw_fp"], r"^[0-9a-f]{16}$")

    def test_fingerprint_is_stable_per_key_and_differs_across_keys(self):
        a, b = CredentialRedactor(b"a" * 32), CredentialRedactor(b"b" * 32)
        self.assertEqual(a.fingerprint("pw"), a.fingerprint("pw"))
        self.assertNotEqual(a.fingerprint("pw"), a.fingerprint("pw2"))
        self.assertNotEqual(a.fingerprint("pw"), b.fingerprint("pw"))

    def test_ephemeral_keys_are_random(self):
        self.assertNotEqual(CredentialRedactor().fingerprint("pw"),
                            CredentialRedactor().fingerprint("pw"))

    def test_length_mode_has_no_fingerprint(self):
        out = CredentialRedactor(mode="length").redact("root", "secret")
        self.assertEqual(set(out), {"user", "pw_len"})

    def test_hash_usernames(self):
        out = CredentialRedactor(b"k" * 32, hash_users=True).redact("alice@example.org", "x")
        self.assertNotIn("user", out)
        self.assertNotIn("alice", repr(out))

    def test_username_is_sanitised(self):
        out = CredentialRedactor(b"k" * 32).redact("ro\x1bot" + "x" * 200, "x")
        self.assertNotIn("\x1b", out["user"])
        self.assertLessEqual(len(out["user"]), 64)

    def test_invalid_mode_and_short_key(self):
        with self.assertRaises(ValueError):
            CredentialRedactor(mode="plaintext")
        with self.assertRaises(ValueError):
            CredentialRedactor(b"short")

    def test_key_file_roundtrip(self):
        d = tempfile.mkdtemp()
        path = os.path.join(d, "cred.key")
        try:
            CredentialRedactor.generate_key_file(path)
            with self.assertRaises(FileExistsError):  # never overwrite an existing key
                CredentialRedactor.generate_key_file(path)
            a = CredentialRedactor.from_file(path)
            b = CredentialRedactor.from_file(path)
            self.assertEqual(a.fingerprint("pw"), b.fingerprint("pw"))
            if os.name == "posix":
                self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
                os.chmod(path, 0o644)
                with self.assertRaises(PermissionError):
                    CredentialRedactor.from_file(path)
        finally:
            os.unlink(path)
            os.rmdir(d)


if __name__ == "__main__":
    unittest.main()
