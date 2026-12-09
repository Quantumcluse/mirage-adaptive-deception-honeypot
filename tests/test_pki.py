"""PKI tests: CA creation, issuance, extensions, expiry, trust, revocation, rotation.

Every CA and key is generated in a temporary directory and deleted afterwards.
"""
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from mirage import pki  # noqa: E402
from mirage.cli import main as cli  # noqa: E402

TEST_PASS = "test-only-passphrase-0001"


@unittest.skipUnless(shutil.which("openssl"), "openssl CLI not available")
class PKITests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = tempfile.mkdtemp(prefix="mirage-pki-test-")
        cls.ca = os.path.join(cls.root, "ca")
        pki.init_ca(cls.ca, passphrase=None)
        cls.other_ca = os.path.join(cls.root, "other-ca")
        pki.init_ca(cls.other_ca, name="Untrusted CA", passphrase=None)

    @classmethod
    def tearDownClass(cls):
        _rmtree(cls.root)

    def setUp(self):
        self.dir = tempfile.mkdtemp(dir=self.root)
        self.pki_dir = os.path.join(self.dir, "pki")

    def _issue(self, name="sensor-01", ca=None):
        return pki.issue(ca or self.ca, self.pki_dir, name)

    # -- CA --------------------------------------------------------------
    def test_ca_certificate_extensions(self):
        info = pki.cert_info(os.path.join(self.ca, "ca.crt"))
        self.assertTrue(info["is_ca"])
        self.assertIn("pathlen:0", info["text"])
        self.assertIn("Certificate Sign", info["text"])
        self.assertIn("CRL Sign", info["text"])
        self.assertTrue(os.path.exists(os.path.join(self.ca, "crl.pem")))

    def test_init_ca_refuses_to_overwrite(self):
        with self.assertRaises(pki.PKIError):
            pki.init_ca(self.ca, passphrase=None)

    def test_encrypted_ca_requires_passphrase(self):
        ca = os.path.join(self.dir, "enc-ca")
        pki.init_ca(ca, passphrase=TEST_PASS)
        with open(os.path.join(ca, "ca.key"), "rb") as f:
            self.assertIn(b"ENCRYPTED", f.read())
        with self.assertRaises(pki.PKIError):
            pki.issue(ca, self.pki_dir, "sensor-enc")
        with self.assertRaises(pki.PKIError):
            pki.issue(ca, self.pki_dir, "sensor-enc", passphrase="wrong-passphrase-123")
        pki.issue(ca, self.pki_dir, "sensor-enc", passphrase=TEST_PASS)
        self.assertTrue(pki.check(self.pki_dir).ok)

    # -- issuance ----------------------------------------------------------
    def test_issued_signing_certificate(self):
        fp = self._issue()
        crt = os.path.join(self.pki_dir, "signing.crt")
        info = pki.cert_info(crt)
        self.assertFalse(info["is_ca"])
        self.assertTrue(info["digital_signature"])
        self.assertIn("Non Repudiation", info["text"])
        self.assertIn("DNS:sensor-01", info["text"])
        self.assertIn("URI:urn:mirage:sensor:sensor-01", info["text"])
        self.assertIn("CN=sensor-01", info["subject"])
        self.assertEqual(fp, pki.fingerprint(crt))
        self.assertTrue(os.path.exists(os.path.join(self.pki_dir, "certs", fp + ".crt")))
        self.assertFalse(os.path.exists(os.path.join(self.pki_dir, "signing.key.new")))
        self.assertFalse(os.path.exists(os.path.join(self.pki_dir, "signing.csr")))
        res = pki.check(self.pki_dir)
        self.assertTrue(res.ok, res.errors)
        self.assertEqual(res.info["fingerprint"], fp)

    @unittest.skipUnless(os.name == "posix", "POSIX permissions")
    def test_private_key_permissions(self):
        self._issue()
        key = os.path.join(self.pki_dir, "signing.key")
        self.assertEqual(os.stat(key).st_mode & 0o777, 0o400)
        self.assertEqual(os.stat(os.path.join(self.ca, "ca.key")).st_mode & 0o777, 0o400)
        os.chmod(key, 0o644)
        res = pki.check(self.pki_dir)
        self.assertFalse(res.ok)
        self.assertTrue(any("group/other" in e for e in res.errors))

    def test_csr_workflow_keeps_key_on_sensor(self):
        key, csr = pki.create_request(self.pki_dir, "sensor-02")
        out = os.path.join(self.dir, "issued.crt")
        pki.sign_csr(self.ca, csr, out, "sensor-02", extra_dns=["sensor-02.lab.internal"])
        self.assertIn("DNS:sensor-02.lab.internal", pki.cert_info(out)["text"])
        pki.install(self.pki_dir, out, os.path.join(self.ca, "ca.crt"),
                    os.path.join(self.ca, "crl.pem"))
        self.assertTrue(pki.check(self.pki_dir).ok)

    def test_install_rejects_certificate_for_another_key(self):
        self._issue("sensor-03")
        pki.create_request(self.pki_dir, "sensor-03")
        foreign = os.path.join(self.dir, "foreign")
        pki.issue(self.ca, foreign, "sensor-x")
        with self.assertRaises(pki.PKIError):
            pki.install(self.pki_dir, os.path.join(foreign, "signing.crt"),
                        os.path.join(self.ca, "ca.crt"))

    def test_invalid_names_rejected(self):
        for bad in ("", "a b", "x/../y", "-lead", "a" * 64, "evil\nCN=root"):
            with self.subTest(bad=bad), self.assertRaises(pki.PKIError):
                pki.create_request(self.pki_dir, bad)

    # -- validation failures -----------------------------------------------
    def test_untrusted_certificate_is_rejected(self):
        self._issue(ca=self.other_ca)
        shutil.copyfile(os.path.join(self.ca, "ca.crt"), os.path.join(self.pki_dir, "ca.crt"))
        os.unlink(os.path.join(self.pki_dir, "crl.pem"))
        res = pki.check(self.pki_dir)
        self.assertFalse(res.ok)
        self.assertTrue(any("does not verify" in e for e in res.errors), res.errors)

    def test_expired_certificate_is_rejected(self):
        _, csr = pki.create_request(self.pki_dir, "sensor-old")
        out = os.path.join(self.dir, "old.crt")
        pki.sign_csr(self.ca, csr, out, "sensor-old", startdate="20200101000000Z",
                     enddate="20200201000000Z")
        ok, msg = pki.verify_chain(out, os.path.join(self.ca, "ca.crt"))
        self.assertFalse(ok)
        self.assertIn("expired", msg)
        with self.assertRaises(pki.PKIError):
            pki.install(self.pki_dir, out, os.path.join(self.ca, "ca.crt"))

    def test_verification_at_a_given_time(self):
        self._issue("sensor-time")
        crt = os.path.join(self.pki_dir, "signing.crt")
        ca_crt = os.path.join(self.ca, "ca.crt")
        self.assertTrue(pki.verify_chain(crt, ca_crt, attime=time.time())[0])
        ok, msg = pki.verify_chain(crt, ca_crt, attime=time.time() + 400 * 86400)
        self.assertFalse(ok)
        self.assertIn("expired", msg)

    def test_not_yet_valid_certificate_is_rejected(self):
        _, csr = pki.create_request(self.pki_dir, "sensor-future")
        out = os.path.join(self.dir, "future.crt")
        pki.sign_csr(self.ca, csr, out, "sensor-future", startdate="20990101000000Z",
                     enddate="20991231000000Z")
        ok, msg = pki.verify_chain(out, os.path.join(self.ca, "ca.crt"))
        self.assertFalse(ok)
        self.assertIn("not yet valid", msg)

    def test_expiry_warning(self):
        _, csr = pki.create_request(self.pki_dir, "sensor-soon")
        out = os.path.join(self.dir, "soon.crt")
        pki.sign_csr(self.ca, csr, out, "sensor-soon", days=5)
        pki.install(self.pki_dir, out, os.path.join(self.ca, "ca.crt"),
                    os.path.join(self.ca, "crl.pem"))
        res = pki.check(self.pki_dir, warn_days=30)
        self.assertTrue(res.ok)
        self.assertTrue(any("expires in" in w for w in res.warnings), res.warnings)

    def test_revoked_certificate_is_rejected(self):
        ca = os.path.join(self.dir, "rev-ca")
        pki.init_ca(ca, passphrase=None)
        pki.issue(ca, self.pki_dir, "sensor-rev")
        self.assertTrue(pki.check(self.pki_dir).ok)
        crl = pki.revoke(ca, os.path.join(self.pki_dir, "signing.crt"), "keyCompromise")
        shutil.copyfile(crl, os.path.join(self.pki_dir, "crl.pem"))
        res = pki.check(self.pki_dir)
        self.assertFalse(res.ok)
        self.assertTrue(any("revoked" in e for e in res.errors), res.errors)

    def test_expired_crl_fails_chain_check(self):
        # the CA's CRL is valid for 30 days; evaluated later it must not be trusted
        self._issue()
        p = self.pki_dir
        later = int(time.time()) + 40 * 86400
        ok, msg = pki.verify_chain(os.path.join(p, "signing.crt"), os.path.join(p, "ca.crt"),
                                   os.path.join(p, "crl.pem"), attime=later)
        self.assertFalse(ok)
        self.assertIn("CRL has expired", msg)

    def test_ca_certificate_cannot_be_used_for_signing(self):
        os.makedirs(self.pki_dir)
        shutil.copyfile(os.path.join(self.ca, "ca.crt"), os.path.join(self.pki_dir, "signing.crt"))
        shutil.copyfile(os.path.join(self.ca, "ca.key"), os.path.join(self.pki_dir, "signing.key"))
        shutil.copyfile(os.path.join(self.ca, "ca.crt"), os.path.join(self.pki_dir, "ca.crt"))
        if os.name == "posix":
            os.chmod(os.path.join(self.pki_dir, "signing.key"), 0o400)
        res = pki.check(self.pki_dir)
        self.assertFalse(res.ok)
        self.assertTrue(any("CA certificate" in e for e in res.errors), res.errors)

    def test_mismatched_key_is_rejected(self):
        self._issue("sensor-a")
        other = os.path.join(self.dir, "other")
        pki.issue(self.ca, other, "sensor-b")
        key = os.path.join(self.pki_dir, "signing.key")
        if os.name == "posix":
            os.chmod(key, 0o600)
        shutil.copyfile(os.path.join(other, "signing.key"), key)
        if os.name == "posix":
            os.chmod(key, 0o400)
        res = pki.check(self.pki_dir)
        self.assertFalse(res.ok)
        self.assertTrue(any("does not match" in e for e in res.errors), res.errors)

    def test_key_inside_log_directory_is_rejected(self):
        self._issue()
        res = pki.check(self.pki_dir, log_dir=self.dir)
        self.assertFalse(res.ok)
        self.assertTrue(any("evidence log directory" in e for e in res.errors))
        self.assertTrue(pki.check(self.pki_dir, log_dir=os.path.join(self.dir, "logs")).ok)

    def test_missing_files_reported(self):
        res = pki.check(os.path.join(self.dir, "nothing-here"))
        self.assertFalse(res.ok)
        self.assertEqual(len(res.errors), 3)

    # -- rotation ------------------------------------------------------------
    def test_rotation_keeps_old_certificate_and_replaces_key(self):
        fp1 = self._issue("sensor-rot")
        with open(os.path.join(self.pki_dir, "signing.key"), "rb") as f:
            key1 = f.read()
        time.sleep(1)  # distinct serial/notBefore
        fp2 = pki.issue(self.ca, self.pki_dir, "sensor-rot")
        self.assertNotEqual(fp1, fp2)
        with open(os.path.join(self.pki_dir, "signing.key"), "rb") as f:
            self.assertNotEqual(f.read(), key1)
        certs = sorted(os.listdir(os.path.join(self.pki_dir, "certs")))
        self.assertEqual(certs, sorted([fp1 + ".crt", fp2 + ".crt"]))
        self.assertTrue(pki.check(self.pki_dir).ok)

    # -- CLI -------------------------------------------------------------------
    def test_cli_round_trip(self):
        ca = os.path.join(self.dir, "cli-ca")
        os.environ["MIRAGE_TEST_CA_PASS"] = TEST_PASS
        self.addCleanup(os.environ.pop, "MIRAGE_TEST_CA_PASS", None)
        with _quiet():
            self.assertEqual(cli(["pki", "init-ca", "--ca-dir", ca,
                                  "--passphrase-env", "MIRAGE_TEST_CA_PASS"]), 0)
            self.assertEqual(cli(["pki", "issue", "--ca-dir", ca, "--pki-dir", self.pki_dir,
                                  "--name", "cli-sensor",
                                  "--passphrase-env", "MIRAGE_TEST_CA_PASS"]), 0)
            self.assertEqual(cli(["pki", "check", "--pki-dir", self.pki_dir,
                                  "--log-dir", os.path.join(self.dir, "logs")]), 0)
            self.assertEqual(cli(["pki", "revoke", "--ca-dir", ca, "--cert",
                                  os.path.join(self.pki_dir, "signing.crt"),
                                  "--passphrase-env", "MIRAGE_TEST_CA_PASS"]), 0)
            self.assertEqual(cli(["pki", "crl", "--ca-dir", ca, "--publish-to", self.pki_dir,
                                  "--passphrase-env", "MIRAGE_TEST_CA_PASS"]), 0)
            self.assertEqual(cli(["pki", "check", "--pki-dir", self.pki_dir,
                                  "--log-dir", os.path.join(self.dir, "logs")]), 1)

    def test_passphrase_not_on_command_line(self):
        calls = []
        real = subprocess.run

        def spy(cmd, *a, **kw):
            calls.append(cmd)
            return real(cmd, *a, **kw)
        ca = os.path.join(self.dir, "spy-ca")
        from unittest import mock
        with mock.patch.object(pki.subprocess, "run", spy):
            pki.init_ca(ca, passphrase=TEST_PASS)
        self.assertTrue(calls)
        self.assertFalse(any(TEST_PASS in " ".join(c) for c in calls))


class _quiet:
    def __enter__(self):
        import contextlib
        import io
        self._cm = [contextlib.redirect_stdout(io.StringIO()),
                    contextlib.redirect_stderr(io.StringIO())]
        for c in self._cm:
            c.__enter__()

    def __exit__(self, *exc):
        for c in reversed(self._cm):
            c.__exit__(*exc)


def _rmtree(path):
    def onerror(func, p, _):
        os.chmod(p, 0o700)
        func(p)
    shutil.rmtree(path, onerror=onerror)


if __name__ == "__main__":
    unittest.main()
