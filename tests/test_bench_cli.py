import importlib.util
import json
import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
CLI = ROOT / "bin" / "kintsugi"
BENCH = ROOT / "bench" / "benchmark.py"
SPEC = ROOT / "SPEC.md"

CORE_PRESENT = importlib.util.find_spec("kintsugi") is not None or (
    ROOT / "kintsugi" / "sim.py"
).exists()


def run(*args):
    return subprocess.run(
        [sys.executable, *args],
        capture_output=True, text=True, cwd=ROOT, timeout=120,
    )


class SpecTest(unittest.TestCase):
    def test_spec_exists_and_is_honest(self):
        text = SPEC.read_text()
        self.assertIn("not IETF", text)
        for topic in ("forged", "privacy", "stigma", "seam-stripping",
                      "Honest limits", "false clean"):
            self.assertIn(topic.lower(), text.lower())


class CliWithoutCoreTest(unittest.TestCase):
    def test_help_exit_0(self):
        result = run(str(CLI), "--help")
        self.assertEqual(result.returncode, 0)
        self.assertIn("demo|bench|audit", result.stdout)

    def test_unknown_command_exit_1(self):
        result = run(str(CLI), "frobnicate")
        self.assertEqual(result.returncode, 1)

    @unittest.skipIf(CORE_PRESENT, "core present; refusal path not applicable")
    def test_commands_refuse_exit_2_without_core(self):
        for command in ("demo", "bench", "audit"):
            result = run(str(CLI), command)
            self.assertEqual(result.returncode, 2, command)
            self.assertIn("refusing to fabricate", result.stderr)

    @unittest.skipIf(CORE_PRESENT, "core present; refusal path not applicable")
    def test_benchmark_refuses_and_writes_nothing(self):
        results = ROOT / "bench" / "results.json"
        existed = results.exists()
        result = run(str(BENCH))
        self.assertEqual(result.returncode, 2)
        self.assertIn("refusing to fabricate", result.stderr)
        self.assertEqual(results.exists(), existed)


@unittest.skipUnless(CORE_PRESENT, "kintsugi core not merged yet")
class CliWithCoreTest(unittest.TestCase):
    def test_demo_story(self):
        result = run(str(CLI), "demo")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("cracked", result.stdout)
        self.assertIn("gold seam", result.stdout)
        self.assertIn("seams_valid=True", result.stdout)

    def test_demo_json(self):
        result = run(str(CLI), "demo", "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertTrue(payload["seams_valid"])
        self.assertEqual(payload["cracks_after"], [])

    def test_audit_summary(self):
        result = run(str(CLI), "audit")
        self.assertEqual(result.returncode, 0, result.stderr)
        for policy in ("silent", "kintsugi", "none"):
            self.assertIn(policy, result.stdout)

    def test_bench_json(self):
        result = run(str(CLI), "bench", "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        results = json.loads(result.stdout)
        for scenario in ("baseline", "heavy_corruption",
                         "partial_replica", "tampering"):
            self.assertIn(scenario, results)

    def test_benchmark_script_writes_results(self):
        result = run(str(BENCH))
        self.assertEqual(result.returncode, 0, result.stderr)
        results = json.loads((ROOT / "bench" / "results.json").read_text())
        self.assertIn("baseline", results)


if __name__ == "__main__":
    unittest.main()
