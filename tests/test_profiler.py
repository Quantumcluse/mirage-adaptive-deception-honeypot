"""Unit tests for the behavioural profiler (pure Python, no I/O)."""
import math
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from mirage import profiler  # noqa: E402
from mirage.profiler import BIAS, W, Profiler  # noqa: E402

BLOCK = 0.70  # mirrors mirage.BLOCK


class ProfilerTests(unittest.TestCase):
    def setUp(self):
        self.prof = Profiler()

    def test_single_connection_is_low_signal(self):
        score, label, f = self.prof.update({"type": "connect", "src": "10.0.0.5", "port": 2121})
        self.assertEqual(label, "LOW_SIGNAL")
        self.assertLess(score, 0.35)
        self.assertGreater(score, 0.0)

    def test_baseline_score_is_sigmoid_of_bias(self):
        # a fingerprint with no known tool adds no feature weight
        score, _, f = self.prof.update({"type": "fingerprint", "src": "10.0.0.6", "port": 2222,
                                        "fp": "SSH-2.0-OpenSSH_9.6"})
        self.assertTrue(all(v == 0 for v in f.values()), f)
        self.assertAlmostEqual(score, 1 / (1 + 2.718281828459045 ** -BIAS), places=6)

    def test_regular_auth_attempts_classified_as_brute_force_and_blockable(self):
        # 10 distinct synthetic passwords at a metronomic 0.5 s interval
        clock = [1_000_000.0]
        with mock.patch.object(profiler.time, "time", side_effect=lambda: clock[0]):
            for i in range(10):
                score, label, f = self.prof.update(
                    {"type": "auth", "src": "10.0.0.7", "port": 2121, "user": "testuser",
                     "pw_fp": f"fp-{i}"})
                clock[0] += 0.5
        self.assertEqual(label, "BRUTE_FORCE")
        self.assertAlmostEqual(f["regular"], 1.0)
        self.assertGreaterEqual(score, BLOCK)

    def test_auth_volume_without_regular_timing_stays_below_block_threshold(self):
        # documents current tuning: 10 auths, 10 distinct passwords, irregular timing
        f = {"rate": 10 / 15, "ports": 0, "auth": 1, "regular": 0, "tool": 0, "variety": 1}
        z = BIAS + sum(W[k] * v for k, v in f.items())
        self.assertLess(1 / (1 + math.exp(-z)), BLOCK)
        self.assertEqual(Profiler.label(f), "BRUTE_FORCE")

    def _scan(self, src, n, interval):
        clock = [1_000_000.0]
        with mock.patch.object(profiler.time, "time", side_effect=lambda: clock[0]):
            for port in range(20, 20 + n):
                result = self.prof.update({"type": "syn", "src": src, "port": port})
                clock[0] += interval
        return result

    def test_regular_fast_scan_classified_as_port_scan_and_blockable(self):
        # 20 SYNs to distinct ports at a metronomic 0.1 s: rate, ports and regularity all saturate
        score, label, f = self._scan("10.0.0.8", 20, 0.1)
        self.assertEqual(label, "PORT_SCAN")
        self.assertEqual((f["ports"], f["rate"]), (1, 1))
        self.assertAlmostEqual(f["regular"], 1.0)
        self.assertGreaterEqual(score, BLOCK)

    def test_rate_and_ports_alone_stay_just_below_block_threshold(self):
        # documents current tuning: sigmoid(-2.8 + 1.6 + 2.0) ~= 0.69 < 0.70, so blocking a
        # scan additionally depends on the timing-regularity (or another) feature
        f = {"rate": 1, "ports": 1, "auth": 0, "regular": 0, "tool": 0, "variety": 0}
        z = BIAS + sum(W[k] * v for k, v in f.items())
        self.assertLess(1 / (1 + math.exp(-z)), BLOCK)
        self.assertEqual(Profiler.label(f), "PORT_SCAN")

    def test_tool_fingerprint_classified_as_tool_probe(self):
        _, label, f = self.prof.update({"type": "fingerprint", "src": "10.0.0.9", "port": 8080,
                                        "fp": "User-Agent: Mozilla/5.0 (compatible; Nmap Scripting Engine)"})
        self.assertEqual(label, "TOOL_PROBE")
        self.assertEqual(f["tool"], 1.0)

    def test_password_variety_feature(self):
        src = "10.0.0.10"
        for pw in ("a", "a", "b", "c"):
            _, _, f = self.prof.update({"type": "auth", "src": src, "port": 2323, "user": "u", "pw_fp": pw})
        self.assertAlmostEqual(f["variety"], 3 / 4)

    def test_sources_are_profiled_independently(self):
        for i in range(10):
            self.prof.update({"type": "auth", "src": "10.0.0.11", "port": 2121, "user": "u", "pw_fp": str(i)})
        score, label, _ = self.prof.update({"type": "connect", "src": "10.0.0.12", "port": 2121})
        self.assertEqual(label, "LOW_SIGNAL")
        self.assertLess(score, 0.35)

    def test_tarpit_delay_scales_with_last_score(self):
        self.assertEqual(self.prof.tarpit_delay("10.0.0.99"), 0)  # unseen source
        score, _, _ = self.prof.update({"type": "connect", "src": "10.0.0.13", "port": 2121})
        self.assertEqual(self.prof.tarpit_delay("10.0.0.13"), round(score * 2.5, 1))



class ProfilerResourceBoundTests(unittest.TestCase):
    def test_lru_eviction_caps_number_of_profiles(self):
        prof = Profiler(max_sources=3)
        for i in range(10):
            prof.update({"type": "connect", "src": f"198.51.100.{i}", "port": 2121})
        self.assertEqual(list(prof.p), ["198.51.100.7", "198.51.100.8", "198.51.100.9"])
        self.assertEqual(prof.evicted, 7)

    def test_recently_seen_source_survives_eviction(self):
        prof = Profiler(max_sources=2)
        prof.update({"type": "connect", "src": "198.51.100.1", "port": 1})
        prof.update({"type": "connect", "src": "198.51.100.2", "port": 1})
        prof.update({"type": "connect", "src": "198.51.100.1", "port": 2})  # touch
        prof.update({"type": "connect", "src": "198.51.100.3", "port": 1})
        self.assertEqual(set(prof.p), {"198.51.100.1", "198.51.100.3"})

    def test_idle_profiles_expire(self):
        prof = Profiler(idle_ttl=60)
        clock = [1000.0]
        with mock.patch.object(profiler.time, "time", side_effect=lambda: clock[0]):
            prof.update({"type": "connect", "src": "198.51.100.1", "port": 1})
            clock[0] += 30
            prof.update({"type": "connect", "src": "198.51.100.2", "port": 1})
            clock[0] += 40
            self.assertEqual(prof.expire(), 1)
        self.assertEqual(list(prof.p), ["198.51.100.2"])

    def test_per_profile_collections_are_bounded(self):
        prof = Profiler()
        for i in range(2000):
            prof.update({"type": "syn", "src": "198.51.100.9", "port": i + 1})
            prof.update({"type": "auth", "src": "198.51.100.9", "port": 2121, "pw_fp": str(i)})
        p = prof.p["198.51.100.9"]
        self.assertEqual(len(p.ports), profiler.MAX_PORTS)
        self.assertEqual(len(p.pws), profiler.MAX_PW)
        self.assertEqual(len(p.times), profiler.MAX_TIMES)

    def test_tarpit_lookup_does_not_create_profiles(self):
        prof = Profiler()
        self.assertEqual(prof.tarpit_delay("198.51.100.77"), 0)
        self.assertEqual(len(prof.p), 0)

if __name__ == "__main__":
    unittest.main()
