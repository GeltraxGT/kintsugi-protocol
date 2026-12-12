import json
import unittest

from kintsugi.sim import run_benchmark, run_simulation

REQUIRED_KEYS = {
    "policy",
    "seed",
    "corruptions",
    "detected",
    "detection_rate",
    "repaired",
    "unrecoverable",
    "false_clean",
    "provenance_coverage",
    "audit_trail_complete",
    "tamper_attempts",
    "tamper_detected",
    "mean_trust",
    "overhead_bytes_per_record",
    "final_cracked",
}


class SimulationShapeTest(unittest.TestCase):
    def test_metrics_include_contract_keys(self):
        for policy in ("silent", "kintsugi", "none"):
            result = run_simulation(policy, seed=42, n_records=50, ticks=20)
            self.assertTrue(REQUIRED_KEYS <= set(result), policy)
            self.assertEqual(result["policy"], policy)
            self.assertEqual(result["seed"], 42)
            json.dumps(result)  # JSON-serialisable

    def test_deterministic_per_seed(self):
        first = run_simulation("kintsugi", seed=7, n_records=80, ticks=50)
        second = run_simulation("kintsugi", seed=7, n_records=80, ticks=50)
        self.assertEqual(first, second)

    def test_different_seed_differs(self):
        first = run_simulation("kintsugi", seed=7, n_records=80, ticks=50)
        other = run_simulation("kintsugi", seed=8, n_records=80, ticks=50)
        self.assertNotEqual(first["corruptions"], other["corruptions"])

    def test_invalid_policy_and_rates_rejected(self):
        with self.assertRaises(ValueError):
            run_simulation("loud")
        with self.assertRaises(ValueError):
            run_simulation("silent", corruption_rate=1.5)
        with self.assertRaises(ValueError):
            run_simulation("silent", replica_coverage=-0.1)

    def test_no_corruption_no_damage(self):
        result = run_simulation(
            "kintsugi", seed=1, n_records=20, ticks=10, corruption_rate=0.0
        )
        self.assertEqual(result["corruptions"], 0)
        self.assertEqual(result["false_clean"], 0)
        self.assertEqual(result["mean_trust"], 1.0)
        self.assertEqual(result["provenance_coverage"], 1.0)
        self.assertEqual(result["final_cracked"], 0)


class PolicySanityTest(unittest.TestCase):
    def test_kintsugi_provenance_full_silent_zero(self):
        kintsugi = run_simulation("kintsugi", seed=42)
        silent = run_simulation("silent", seed=42)
        self.assertGreater(kintsugi["corruptions"], 0)
        self.assertAlmostEqual(kintsugi["provenance_coverage"], 1.0)
        self.assertEqual(silent["provenance_coverage"], 0.0)
        self.assertEqual(silent["total_seams"], 0)
        self.assertEqual(kintsugi["total_seams"], kintsugi["corruptions"])

    def test_same_corruption_stream_across_policies(self):
        # Separate RNG streams: silent and kintsugi face identical damage
        # and identical replica availability, so the comparison is fair --
        # same data restored, only the accounting differs.
        kintsugi = run_simulation("kintsugi", seed=42)
        silent = run_simulation("silent", seed=42)
        none = run_simulation("none", seed=42)
        self.assertEqual(kintsugi["corruptions"], silent["corruptions"])
        self.assertEqual(kintsugi["corruptions"], none["corruptions"])
        self.assertEqual(kintsugi["detected"], silent["detected"])
        self.assertEqual(kintsugi["detected"], none["detected"])

    def test_silent_manufactures_false_clean_kintsugi_does_not(self):
        kintsugi = run_simulation("kintsugi", seed=42)
        silent = run_simulation("silent", seed=42)
        self.assertEqual(kintsugi["false_clean"], 0)
        self.assertGreater(silent["false_clean"], 0)
        self.assertEqual(kintsugi["audit_trail_complete"], 1.0)
        self.assertEqual(silent["audit_trail_complete"], 0.0)

    def test_none_detects_but_never_repairs(self):
        result = run_simulation("none", seed=42)
        self.assertGreater(result["corruptions"], 0)
        self.assertEqual(result["repaired"], 0)
        self.assertEqual(result["unrecoverable"], 0)
        self.assertGreater(result["final_cracked"], 0)
        # None never pretends: open cracks are visible, not false-clean.
        self.assertEqual(result["false_clean"], 0)
        self.assertEqual(result["provenance_coverage"], 0.0)

    def test_detection_rate_high_for_all_policies(self):
        for policy in ("silent", "kintsugi", "none"):
            result = run_simulation(policy, seed=42)
            self.assertGreaterEqual(result["detection_rate"], 0.99, policy)

    def test_kintsugi_resolves_every_crack(self):
        result = run_simulation("kintsugi", seed=42, replica_coverage=0.5)
        self.assertEqual(result["final_cracked"], 0)
        self.assertGreater(result["unrecoverable"], 0)
        self.assertEqual(
            result["repaired"] + result["unrecoverable"], result["corruptions"]
        )

    def test_partial_replica_silent_leaves_cracks_and_retries(self):
        result = run_simulation("silent", seed=42, replica_coverage=0.0)
        self.assertEqual(result["repaired"], 0)
        self.assertGreater(result["final_cracked"], 0)
        self.assertEqual(result["false_clean"], 0)

    def test_overhead_only_for_kintsugi(self):
        kintsugi = run_simulation("kintsugi", seed=42)
        silent = run_simulation("silent", seed=42)
        self.assertGreater(kintsugi["overhead_bytes_per_record"], 0)
        # Silent "overhead" is just the empty seams list: b"[]".
        self.assertEqual(silent["overhead_bytes_per_record"], 2.0)

    def test_mean_trust_ordering(self):
        # Silent looks most trustworthy (it hid everything); none least.
        silent = run_simulation("silent", seed=42)
        kintsugi = run_simulation("kintsugi", seed=42)
        none = run_simulation("none", seed=42)
        self.assertGreater(silent["mean_trust"], kintsugi["mean_trust"])
        self.assertGreater(kintsugi["mean_trust"], none["mean_trust"])


class TamperTest(unittest.TestCase):
    def test_kintsugi_detects_most_tampering_silent_none(self):
        kintsugi = run_simulation("kintsugi", seed=42, tamper_rate=0.2)
        silent = run_simulation("silent", seed=42, tamper_rate=0.2)
        self.assertGreater(kintsugi["tamper_attempts"], 0)
        self.assertEqual(silent["tamper_attempts"], 40)
        self.assertEqual(silent["tamper_detected"], 0)
        # Edits and non-final deletions are caught; final-seam truncation
        # is not, so detection is high but honestly below 100%.
        rate = kintsugi["tamper_detected"] / kintsugi["tamper_attempts"]
        self.assertGreater(rate, 0.5)

    def test_tampering_erodes_kintsugi_provenance(self):
        clean = run_simulation("kintsugi", seed=42)
        tampered = run_simulation("kintsugi", seed=42, tamper_rate=0.2)
        self.assertLess(
            tampered["provenance_coverage"], clean["provenance_coverage"]
        )
        self.assertLess(
            tampered["audit_trail_complete"], clean["audit_trail_complete"]
        )

    def test_no_tamper_rate_no_attempts(self):
        result = run_simulation("kintsugi", seed=42)
        self.assertEqual(result["tamper_attempts"], 0)
        self.assertEqual(result["tamper_detected"], 0)


class BenchmarkTest(unittest.TestCase):
    def test_benchmark_scenarios_and_policies(self):
        benchmark = run_benchmark(seeds=(42, 43))
        self.assertEqual(
            set(benchmark),
            {"baseline", "heavy_corruption", "partial_replica", "tampering"},
        )
        for scenario, policies in benchmark.items():
            self.assertEqual(set(policies), {"silent", "kintsugi", "none"})
            for policy, metrics in policies.items():
                self.assertEqual(metrics["policy"], policy)
                self.assertEqual(metrics["seeds"], [42, 43])
        json.dumps(benchmark)  # JSON-serialisable

    def test_benchmark_deterministic(self):
        self.assertEqual(run_benchmark(seeds=(42,)), run_benchmark(seeds=(42,)))

    def test_benchmark_scenario_sanity(self):
        benchmark = run_benchmark(seeds=(42, 43, 44))
        baseline = benchmark["baseline"]
        heavy = benchmark["heavy_corruption"]
        self.assertGreater(
            heavy["kintsugi"]["corruptions"], baseline["kintsugi"]["corruptions"]
        )
        partial = benchmark["partial_replica"]
        self.assertGreater(
            partial["kintsugi"]["unrecoverable"],
            baseline["kintsugi"]["unrecoverable"],
        )
        tampering = benchmark["tampering"]
        self.assertGreater(tampering["kintsugi"]["tamper_detected"], 0)
        self.assertEqual(tampering["silent"]["tamper_detected"], 0)
        self.assertAlmostEqual(baseline["kintsugi"]["provenance_coverage"], 1.0)
        self.assertEqual(baseline["silent"]["provenance_coverage"], 0.0)


if __name__ == "__main__":
    unittest.main()
