#!/usr/bin/env python3
import base64, json, os, subprocess, sys, tempfile
from vault import Vault, GENESIS


def verify(log, pub):
    prev, heads = GENESIS, {}
    with open(log) as f:
        for n, line in enumerate(f, 1):
            rec = json.loads(line)
            h = rec.pop("hash")
            if rec["prev"] != prev:
                return f"BROKEN CHAIN at record {n}"
            if Vault.digest(rec) != h:
                return f"TAMPERED record {n}"
            prev = heads[n] = h
    with open(log + ".checkpoints") as f:
        for line in f:
            n, head, sig = line.split()
            n = int(n)
            if heads.get(n) != head:
                return f"CHECKPOINT {n} does not match chain"
            with tempfile.NamedTemporaryFile(delete=False) as t:
                t.write(base64.b64decode(sig))
            r = subprocess.run(
                ["openssl", "dgst", "-sha256", "-verify", pub, "-signature", t.name],
                input=head.encode(), capture_output=True,
            )
            os.unlink(t.name)
            if r.returncode:
                return f"BAD SIGNATURE at checkpoint {n}"
    return "OK"


if __name__ == "__main__":
    log = sys.argv[1] if len(sys.argv) > 1 else "/var/lib/mirage/events.jsonl"
    pub = sys.argv[2] if len(sys.argv) > 2 else "/opt/mirage/pki/mirage.pub"
    res = verify(log, pub)
    print(("\033[32m" if res == "OK" else "\033[31m") + "VERIFY: " + res + "\033[0m")
    sys.exit(res != "OK")
