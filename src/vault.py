import base64, hashlib, json, os, subprocess, threading, time

GENESIS = "0" * 64


class Vault:
    """Hash-chained JSONL log + periodic OpenSSL RSA-SHA256 checkpoints."""

    def __init__(self, path, key, every=5):
        self.path, self.key, self.every = path, key, every
        self.lock = threading.Lock()
        self.prev, self.n = GENESIS, 0
        if os.path.exists(path):  # on restart, continue the existing chain
            for line in open(path):
                self.prev, self.n = json.loads(line)["hash"], self.n + 1

    @staticmethod
    def digest(rec):
        return hashlib.sha256(json.dumps(rec, sort_keys=True).encode()).hexdigest()

    def append(self, event):
        with self.lock:
            rec = {"ts": round(time.time(), 3), "prev": self.prev, "event": event}
            rec["hash"] = self.digest(rec)
            with open(self.path, "a") as f:  # append mode also works with chattr +a
                f.write(json.dumps(rec, sort_keys=True) + "\n")
            self.prev, self.n = rec["hash"], self.n + 1
            if self.n % self.every == 0:
                self.checkpoint()

    def checkpoint(self):
        if self.n == 0:
            return
        sig = subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", self.key],
            input=self.prev.encode(), capture_output=True, check=True,
        ).stdout
        with open(self.path + ".checkpoints", "a") as f:
            f.write(f"{self.n} {self.prev} {base64.b64encode(sig).decode()}\n")
