"""Evidence vault, checkpoint and verifier tests.

Uses a throwaway CA and signing certificates generated in a temporary
directory (requires the `openssl` CLI).
"""
import base64
import gc
import json
import logging
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import warnings

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from mirage import pki  # noqa: E402
from mirage.checkpoint import Signer  # noqa: E402
from mirage.vault import GENESIS, Vault, VaultError  # noqa: E402
from mirage.verify import verify  # noqa: E402

try:
    import fcntl
except ImportError:
    fcntl = None


def _rmtree(path):
    def onerror(func, p, _):
        os.chmod(p, 0o700)
        func(p)
    shutil.rmtree(path, onerror=onerror)


@unittest.skipUnless(shutil.which("openssl"), "openssl CLI not available")
class VaultTestBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        logging.disable(logging.WARNING)
        cls.root = tempfile.mkdtemp(prefix="mirage-vault-test-")
        cls.ca = os.path.join(cls.root, "ca")
        pki.init_ca(cls.ca, passphrase=None)
        cls.pki_dir = os.path.join(cls.root, "pki")
        pki.issue(cls.ca, cls.pki_dir, "vault-test")
        cls.signer = cls._signer(cls.pki_dir)
        cls.other_ca = os.path.join(cls.root, "other-ca")
        pki.init_ca(cls.other_ca, passphrase=None)

    @classmethod
    def tearDownClass(cls):
        logging.disable(logging.NOTSET)
        _rmtree(cls.root)

    @staticmethod
    def _signer(pki_dir):
        return Signer(os.path.join(pki_dir, "signing.key"),
                      pki.fingerprint(os.path.join(pki_dir, "signing.crt")))

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="mirage-test-log-")
        self.log = os.path.join(self.dir, "events.jsonl")

    def tearDown(self):
        _rmtree(self.dir)

    def vault(self, **kw):
        v = Vault(self.log, kw.pop("signer", self.signer), **kw)
        self.addCleanup(v.close)
        return v

    def _fill(self, n, **kw):
        v = Vault(self.log, kw.pop("signer", self.signer), **kw)
        for i in range(n):
            v.append({"type": "connect", "src": "192.0.2.20", "port": 2121, "seq": i})
        v.close()  # release the writer lock, as the daemon does on shutdown
        return v

    def _records(self):
        with open(self.log) as f:
            return [json.loads(line) for line in f]

    def _write(self, records):
        with open(self.log, "w", newline="\n") as f:
            for r in records:
                f.write(json.dumps(r, sort_keys=True) + "\n")

    def _cps(self):
        with open(self.log + ".checkpoints") as f:
            return f.read().splitlines()

    def _write_cps(self, lines):
        with open(self.log + ".checkpoints", "w", newline="\n") as f:
            f.write("".join(line + "\n" for line in lines))

    def check(self, pki_dir=None, ca=None, **kw):
        pki_dir = pki_dir or self.pki_dir
        return verify(self.log, ca=ca or os.path.join(self.ca, "ca.crt"),
                      certs_dir=os.path.join(pki_dir, "certs"),
                      crl=os.path.join(self.ca, "crl.pem"), **kw)


class ChainAndCheckpointTests(VaultTestBase):
    def test_chain_structure_and_checkpoint_format(self):
        self._fill(12)
        recs = self._records()
        self.assertEqual(len(recs), 12)
        self.assertEqual(recs[0]["prev"], GENESIS)
        for a, b in zip(recs, recs[1:]):
            self.assertEqual(b["prev"], a["hash"])
        cps = [json.loads(line) for line in self._cps()]
        self.assertEqual([(c["seq"], c["n"]) for c in cps], [(1, 5), (2, 10)])
        self.assertEqual(cps[1]["head"], recs[9]["hash"])
        self.assertEqual(cps[0]["prev_cp"], GENESIS)
        self.assertEqual(cps[0]["cert"], self.signer.cert)

    def test_untampered_log_verifies(self):
        v = self.vault()
        for _ in range(7):
            v.append({"type": "connect", "src": "192.0.2.21", "port": 2121})
        v.checkpoint()  # final checkpoint, as on daemon shutdown
        v.checkpoint()  # nothing new: no duplicate checkpoint
        res = self.check(strict=True)
        self.assertTrue(res.ok, res.message)
        self.assertEqual((res.records, res.checkpoints), (7, 2))

    def test_time_based_checkpoint_bounds_unsigned_window(self):
        v = self.vault(every=1000, interval=30)
        v.append({"type": "connect", "src": "192.0.2.22", "port": 2121})
        v.maybe_checkpoint(now=time.time())
        self.assertEqual(v.unsigned, 0)  # first checkpoint is immediate
        v.append({"type": "connect", "src": "192.0.2.22", "port": 2121})
        v.maybe_checkpoint(now=time.time() + 5)
        self.assertEqual(v.unsigned, 1)  # interval not yet elapsed
        v.maybe_checkpoint(now=time.time() + 31)
        self.assertEqual(v.unsigned, 0)


class TamperDetectionTests(VaultTestBase):
    def test_modified_record(self):
        self._fill(6)
        recs = self._records()
        recs[2]["event"]["src"] = "198.51.100.1"
        self._write(recs)
        self.assertEqual(self.check().message, "TAMPERED record 3")

    def test_deleted_record(self):
        self._fill(6)
        recs = self._records()
        del recs[1]
        self._write(recs)
        self.assertEqual(self.check().message, "BROKEN CHAIN at record 2")

    def test_recomputed_chain_fails_checkpoint(self):
        # an attacker rewrites history and recomputes every hash, but cannot re-sign
        self._fill(5)
        recs = self._records()
        prev = GENESIS
        for r in recs:
            r.pop("hash")
            r["prev"] = prev
            r["event"]["port"] = 9999
            r["hash"] = prev = Vault.digest(r)
        self._write(recs)
        self.assertEqual(self.check().message, "CHECKPOINT 1 does not match chain")

    def test_forged_checkpoint_signature(self):
        self._fill(10)
        cps = self._cps()
        cp = json.loads(cps[1])
        cp["sig"] = json.loads(cps[0])["sig"]
        cps[1] = json.dumps(cp, sort_keys=True, separators=(",", ":"))
        self._write_cps(cps)
        self.assertEqual(self.check().message, "BAD SIGNATURE at checkpoint 2")

    def test_removed_middle_checkpoint(self):
        self._fill(15)
        cps = self._cps()
        del cps[1]
        self._write_cps(cps)
        self.assertIn("CHECKPOINT SEQUENCE gap", self.check().message)

    def test_unsigned_tail_warns_and_fails_strict(self):
        self._fill(7)  # checkpoint at 5 only
        res = self.check()
        self.assertTrue(res.ok)
        self.assertIn("2 record(s) after the last signed checkpoint", res.warnings)
        res = self.check(strict=True)
        self.assertFalse(res.ok)
        self.assertIn("UNSIGNED TAIL", res.message)

    def test_tail_truncation_detected_only_with_anchor(self):
        mirror = os.path.join(self.dir, "mirror", "checkpoints.mirror")
        os.makedirs(os.path.dirname(mirror))
        self._fill(10, mirror=mirror)
        # attacker removes records 6-10 *and* the checkpoint that covered them
        self._write(self._records()[:5])
        self._write_cps(self._cps()[:1])
        self.assertTrue(self.check(strict=True).ok)  # locally indistinguishable...
        res = self.check(anchors=[mirror])            # ...but the anchor shows it
        self.assertFalse(res.ok)
        self.assertIn("TRUNCATED", res.message)

    def test_syslog_export_is_accepted_as_anchor(self):
        self._fill(5)
        export = os.path.join(self.dir, "journal.txt")
        with open(export, "w") as f:
            f.write("Dec 09 12:00:00 host mirage[42]: mirage-checkpoint " + self._cps()[0] + "\n")
            f.write("Dec 09 12:00:01 host sshd[7]: unrelated line\n")
        self.assertTrue(self.check(anchors=[export]).ok)

    def test_anchor_mismatch(self):
        mirror = os.path.join(self.dir, "m.anchor")
        self._fill(5, mirror=mirror)
        with open(mirror) as f:
            cp = json.loads(f.read())
        cp["head"] = "f" * 64
        with open(mirror, "w") as f:
            f.write(json.dumps(cp) + "\n")
        self.assertIn("ANCHOR MISMATCH", self.check(anchors=[mirror]).message)

    def test_missing_checkpoint_file(self):
        self._fill(3)
        self.assertEqual(self.check().message, "MISSING checkpoints file")

    def test_malformed_checkpoint_lines(self):
        self._fill(5)
        with open(self.log + ".checkpoints", "a") as f:
            f.write("not a checkpoint\nstill not\n")
        self.assertIn("MALFORMED checkpoint line", self.check().message)


class TrustTests(VaultTestBase):
    def test_untrusted_ca(self):
        self._fill(5)
        res = self.check(ca=os.path.join(self.other_ca, "ca.crt"))
        self.assertFalse(res.ok)
        self.assertIn("UNTRUSTED certificate", res.message)

    def test_unknown_certificate(self):
        self._fill(5)
        empty = os.path.join(self.dir, "empty")
        os.makedirs(os.path.join(empty, "certs"))
        self.assertIn("UNKNOWN certificate", self.check(pki_dir=empty).message)

    def test_substituted_certificate_file(self):
        self._fill(5)
        fake = os.path.join(self.dir, "fake")
        os.makedirs(os.path.join(fake, "certs"))
        shutil.copyfile(os.path.join(self.ca, "ca.crt"),
                        os.path.join(fake, "certs", self.signer.cert + ".crt"))
        self.assertIn("does not match its fingerprint", self.check(pki_dir=fake).message)

    def test_revoked_signing_certificate(self):
        ca = os.path.join(self.dir, "rev-ca")
        pki.init_ca(ca, passphrase=None)
        pdir = os.path.join(self.dir, "rev-pki")
        pki.issue(ca, pdir, "rev-sensor")
        self._fill(5, signer=self._signer(pdir))
        args = dict(ca=os.path.join(ca, "ca.crt"), certs_dir=os.path.join(pdir, "certs"))
        self.assertTrue(verify(self.log, crl=os.path.join(ca, "crl.pem"), **args).ok)
        crl = pki.revoke(ca, os.path.join(pdir, "signing.crt"))
        res = verify(self.log, crl=crl, **args)
        self.assertFalse(res.ok)
        self.assertIn("REVOKED", res.message)

    def test_expired_certificate_still_verifies_old_checkpoints(self):
        # validity is judged at signing time: a certificate that expired later is fine
        self._fill(5)
        cps = self._cps()
        res = self.check()
        self.assertTrue(res.ok, res.message)
        from mirage import verify as verify_mod
        trust = verify_mod._Trust(None, os.path.join(self.ca, "ca.crt"),
                                  os.path.join(self.pki_dir, "certs"), None, self.dir)
        cp = json.loads(cps[0])
        trust.key_for(cp)
        trust.windows[cp["cert"]] = (cp["ts"], cp["ts"])
        trust.check_certificates([])  # does not raise
        trust.windows[cp["cert"]] = (time.time() + 400 * 86400,) * 2  # signed "after expiry"
        with self.assertRaises(verify_mod._Fail):
            trust.check_certificates([])

    def test_rotation_mid_log(self):
        pdir = os.path.join(self.dir, "rot-pki")
        pki.issue(self.ca, pdir, "rot-sensor")
        s1 = self._signer(pdir)
        self._fill(5, signer=s1)
        time.sleep(1)
        pki.issue(self.ca, pdir, "rot-sensor")  # rotate
        s2 = self._signer(pdir)
        self.assertNotEqual(s1.cert, s2.cert)
        self._fill(5, signer=s2)
        certs = {json.loads(line)["cert"] for line in self._cps()}
        self.assertEqual(certs, {s1.cert, s2.cert})
        res = self.check(pki_dir=pdir, strict=True)
        self.assertTrue(res.ok, res.message)

    def test_legacy_v1_checkpoints_with_public_key(self):
        self._fill(5, signer=None)  # records only
        head = self._records()[-1]["hash"]
        key = os.path.join(self.pki_dir, "signing.key")
        sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", key], input=head.encode(),
                             capture_output=True, check=True).stdout
        self._write_cps([f"5 {head} {base64.b64encode(sig).decode()}"])
        pub = os.path.join(self.dir, "legacy.pub")
        with open(pub, "wb") as f:
            f.write(pki.public_key_pem(os.path.join(self.pki_dir, "signing.crt"), True) + b"\n")
        res = verify(self.log, pub)
        self.assertTrue(res.ok, res.message)
        self.assertTrue(any("raw public key" in w for w in res.warnings))
        self.assertIn("needs a public key", self.check().message)


class RestartAndRecoveryTests(VaultTestBase):
    def test_restart_continues_record_and_checkpoint_chains(self):
        self._fill(7)
        last = self._records()[-1]["hash"]
        v = self.vault()
        self.assertEqual((v.prev, v.n, v.signed_n, v.cp_seq), (last, 7, 5, 1))
        for _ in range(3):
            v.append({"type": "connect", "src": "192.0.2.32", "port": 2323})
        v.checkpoint()
        self.assertEqual(self._records()[7]["prev"], last)
        self.assertEqual([json.loads(c)["seq"] for c in self._cps()], [1, 2])
        self.assertTrue(self.check(strict=True).ok)

    def test_restart_does_not_leak_file_handles(self):
        self._fill(6)
        with warnings.catch_warnings():
            warnings.simplefilter("error", ResourceWarning)
            v = Vault(self.log, self.signer)
            v.close()
            gc.collect()

    def test_restart_refuses_tampered_log(self):
        self._fill(4)
        recs = self._records()
        recs[1]["event"]["port"] = 1
        self._write(recs)
        with self.assertRaises(VaultError):
            Vault(self.log, self.signer)

    def test_restart_refuses_truncated_log(self):
        self._fill(10)
        self._write(self._records()[:7])  # checkpoint 2 covers record 10
        with self.assertRaises(VaultError):
            Vault(self.log, self.signer)

    def test_crash_mid_write_is_recovered_and_verifiable(self):
        self._fill(6)
        with open(self.log, "ab") as f:
            f.write(b'{"event": {"type": "conn')  # torn write
        v2 = self.vault()
        self.assertEqual(v2.n, 7)  # 6 records + recovery marker
        v2.append({"type": "connect", "src": "192.0.2.33", "port": 2121})
        v2.checkpoint()
        res = self.check(strict=True)
        self.assertTrue(res.ok, res.message)
        self.assertEqual(res.records, 8)
        self.assertTrue(any("incomplete record" in w for w in res.warnings))

    def test_torn_checkpoint_line_is_tolerated(self):
        self._fill(5)
        with open(self.log + ".checkpoints", "ab") as f:
            f.write(b'{"v":2,"seq":2,"n"')  # crash while writing a checkpoint
        v = self.vault()
        for _ in range(5):
            v.append({"type": "connect", "src": "192.0.2.34", "port": 2121})
        res = self.check(strict=True)
        self.assertTrue(res.ok, res.message)
        self.assertTrue(any("incomplete line" in w for w in res.warnings))

    def test_complete_record_missing_newline_is_adopted(self):
        self._fill(3)
        with open(self.log, "rb") as f:
            data = f.read()
        with open(self.log, "wb") as f:
            f.write(data[:-1])
        v = self.vault()
        self.assertEqual(v.n, 3)
        v.checkpoint()
        self.assertTrue(self.check(strict=True).ok)

    def test_unreadable_line_without_recovery_marker_fails(self):
        self._fill(5)
        with open(self.log, "ab") as f:
            f.write(b"garbage inserted by someone\n")
        self.assertEqual(self.check().message, "UNREADABLE record at line 6")
        with self.assertRaises(VaultError):
            Vault(self.log, self.signer)

    @unittest.skipIf(fcntl is None, "POSIX file locking only")
    def test_second_writer_is_refused(self):
        self.vault()
        with self.assertRaises(VaultError):
            Vault(self.log, self.signer)

    def test_signing_failure_is_reported(self):
        bad = Signer(os.path.join(self.dir, "missing.key"), self.signer.cert)
        v = self.vault(signer=bad)
        with self.assertRaises(RuntimeError):
            for _ in range(5):
                v.append({"type": "connect", "src": "192.0.2.35", "port": 2121})


if __name__ == "__main__":
    unittest.main()
