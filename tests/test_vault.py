"""Integration tests for the hash-chained vault and the offline verifier.

Requires the `openssl` CLI. A throwaway RSA key pair is generated in a
temporary directory for each test run and deleted afterwards.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from mirage.vault import GENESIS, Vault  # noqa: E402
from mirage.verify import verify  # noqa: E402


@unittest.skipUnless(shutil.which("openssl"), "openssl CLI not available")
class VaultTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pki = tempfile.mkdtemp(prefix="mirage-test-pki-")
        cls.key = os.path.join(cls.pki, "test.key")
        cls.pub = os.path.join(cls.pki, "test.pub")
        cls.other_pub = os.path.join(cls.pki, "other.pub")
        other_key = os.path.join(cls.pki, "other.key")
        for k, p in ((cls.key, cls.pub), (other_key, cls.other_pub)):
            subprocess.run(["openssl", "genrsa", "-out", k, "2048"], check=True, capture_output=True)
            subprocess.run(["openssl", "rsa", "-in", k, "-pubout", "-out", p], check=True, capture_output=True)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.pki, ignore_errors=True)

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="mirage-test-log-")
        self.log = os.path.join(self.dir, "events.jsonl")

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def _fill(self, n):
        v = Vault(self.log, self.key)
        for i in range(n):
            v.append({"type": "connect", "src": "192.0.2.20", "port": 2121, "seq": i})
        return v

    def _records(self):
        with open(self.log) as f:
            return [json.loads(line) for line in f]

    def _write(self, records):
        with open(self.log, "w") as f:
            for r in records:
                f.write(json.dumps(r, sort_keys=True) + "\n")

    def test_chain_structure_and_periodic_checkpoints(self):
        self._fill(12)
        recs = self._records()
        self.assertEqual(len(recs), 12)
        self.assertEqual(recs[0]["prev"], GENESIS)
        for a, b in zip(recs, recs[1:]):
            self.assertEqual(b["prev"], a["hash"])
        with open(self.log + ".checkpoints") as f:
            cps = [line.split() for line in f]
        self.assertEqual([int(c[0]) for c in cps], [5, 10])
        self.assertEqual(cps[-1][1], recs[9]["hash"])

    def test_untampered_log_verifies(self):
        v = self._fill(7)
        v.checkpoint()  # final checkpoint, as on daemon shutdown
        self.assertEqual(verify(self.log, self.pub), "OK")

    def test_modified_record_is_detected(self):
        self._fill(6)
        recs = self._records()
        recs[2]["event"]["src"] = "198.51.100.1"
        self._write(recs)
        self.assertEqual(verify(self.log, self.pub), "TAMPERED record 3")

    def test_deleted_record_breaks_chain(self):
        self._fill(6)
        recs = self._records()
        del recs[1]
        self._write(recs)
        self.assertEqual(verify(self.log, self.pub), "BROKEN CHAIN at record 2")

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
        self.assertEqual(verify(self.log, self.pub), "CHECKPOINT 5 does not match chain")

    def test_wrong_public_key_rejected(self):
        self._fill(5)
        self.assertEqual(verify(self.log, self.other_pub), "BAD SIGNATURE at checkpoint 5")

    def test_restart_continues_existing_chain(self):
        self._fill(3)
        last = self._records()[-1]["hash"]
        v = Vault(self.log, self.key)
        self.assertEqual((v.prev, v.n), (last, 3))
        v.append({"type": "connect", "src": "192.0.2.21", "port": 2323})
        v.append({"type": "connect", "src": "192.0.2.21", "port": 2323})  # n=5 -> checkpoint
        self.assertEqual(self._records()[3]["prev"], last)
        self.assertEqual(verify(self.log, self.pub), "OK")


if __name__ == "__main__":
    unittest.main()
