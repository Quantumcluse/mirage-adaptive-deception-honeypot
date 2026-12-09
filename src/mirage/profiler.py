"""Per-source behavioral profiling and logistic threat scoring.

Memory is bounded: at most ``max_sources`` profiles are kept (least recently
seen evicted first), idle profiles expire after ``idle_ttl`` seconds, and
every per-profile collection has a fixed maximum size.
"""
from __future__ import annotations

import math
import statistics
import time
from collections import OrderedDict, deque

# hand-initialised weights; tune on test traffic or learn from labelled sessions
W = {"rate": 1.6, "ports": 2.0, "auth": 1.8, "regular": 0.9, "tool": 2.0, "variety": 0.5}
BIAS = -2.8
TOOLS = ("libssh", "nmap", "nikto", "sqlmap", "hydra", "masscan", "python-requests")

MAX_TIMES = 200      # timestamps kept per source
MAX_PORTS = 256      # distinct ports remembered per source (feature saturates at 10)
MAX_PW = 50          # recent password fingerprints per source


class Profile:
    __slots__ = ("times", "ports", "pws", "tools", "auths", "verified", "skip_noted",
                 "score", "last_seen")

    def __init__(self):
        self.times = deque(maxlen=MAX_TIMES)
        self.ports, self.tools = set(), set()
        self.pws = deque(maxlen=MAX_PW)
        self.auths = 0
        # True once the source completed a TCP handshake with a decoy. SYN-only
        # evidence can be spoofed; a completed handshake cannot be (off-path).
        self.verified = False
        self.skip_noted = False
        self.score = 0.0
        self.last_seen = time.time()


class Profiler:
    def __init__(self, max_sources: int = 10000, idle_ttl: float = 3600):
        self.p: OrderedDict = OrderedDict()
        self.max_sources, self.idle_ttl = max_sources, idle_ttl
        self.evicted = 0

    def profile(self, src) -> Profile:
        """Get or create the profile for *src*, marking it most recently used."""
        prof = self.p.get(src)
        if prof is None:
            prof = self.p[src] = Profile()
            while len(self.p) > self.max_sources:
                self.p.popitem(last=False)
                self.evicted += 1
        else:
            self.p.move_to_end(src)
        return prof

    def expire(self, now=None) -> int:
        """Drop profiles idle for longer than idle_ttl. Returns how many were removed."""
        now = time.time() if now is None else now
        removed = 0
        while self.p:
            src, prof = next(iter(self.p.items()))
            if now - prof.last_seen < self.idle_ttl:
                break
            del self.p[src]
            removed += 1
        return removed

    @staticmethod
    def features(p):
        now = time.time()
        recent = sum(1 for t in p.times if now - t <= 10)
        ts = list(p.times)[-10:]
        gaps = [b - a for a, b in zip(ts, ts[1:])]
        # automated clients have regular timing: the lower the CV, the higher the feature
        cv = statistics.pstdev(gaps) / (statistics.mean(gaps) + 1e-9) if len(gaps) >= 5 else 1
        return {
            "rate": min(recent / 15, 1),
            "ports": min(len(p.ports) / 10, 1),
            "auth": min(p.auths / 10, 1),
            "regular": max(0, 1 - cv),
            "tool": 1.0 if p.tools else 0.0,
            "variety": len(set(p.pws)) / len(p.pws) if len(p.pws) >= 3 else 0,
        }

    def update(self, ev):
        src, t = ev["src"], ev["type"]
        p = self.profile(src)
        now = time.time()
        p.last_seen = now
        if t in ("connect", "auth", "fingerprint"):
            p.verified = True
        if t in ("connect", "syn", "auth"):
            p.times.append(now)
        if t in ("connect", "syn"):
            if len(p.ports) < MAX_PORTS:
                p.ports.add(ev["port"])
        elif t == "auth":
            p.auths += 1
            if ev.get("pw_fp"):  # keyed fingerprint; plaintext is never available
                p.pws.append(ev["pw_fp"])
        elif t == "fingerprint":
            fp = ev["fp"].lower()
            p.tools |= {k for k in TOOLS if k in fp}
        f = self.features(p)
        z = BIAS + sum(W[k] * v for k, v in f.items())
        p.score = 1 / (1 + math.exp(-z))
        return p.score, self.label(f), f

    @staticmethod
    def label(f):
        if f["auth"] >= 0.3:
            return "BRUTE_FORCE"
        if f["ports"] >= 0.5:
            return "PORT_SCAN"
        if f["tool"]:
            return "TOOL_PROBE"
        return "LOW_SIGNAL"

    def tarpit_delay(self, src):
        # the higher the score, the slower the response; unknown sources get none
        prof = self.p.get(src)
        return round(prof.score * 2.5, 1) if prof else 0
