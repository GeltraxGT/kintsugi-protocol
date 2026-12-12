#!/usr/bin/env python3
"""Run the Kintsugi benchmark and write bench/results.json.

Refuses (exit 2) if the core package is absent: benchmark numbers are
never fabricated. Exit 0 on success, 1 on unexpected error.
"""
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

try:
    from kintsugi.sim import run_benchmark
except ImportError as exc:
    print(
        "error: kintsugi core package is not available "
        f"({exc}); refusing to fabricate benchmark results. "
        "Merge Slice A (kintsugi/core.py, kintsugi/sim.py) first.",
        file=sys.stderr,
    )
    sys.exit(2)


def main() -> int:
    try:
        results = run_benchmark()
    except Exception as exc:  # core present but broken: report, don't invent
        print(f"error: benchmark failed: {exc}", file=sys.stderr)
        return 1
    out = ROOT / "bench" / "results.json"
    out.write_text(json.dumps(results, indent=2, sort_keys=True) + "\n")
    for scenario in sorted(results):
        for policy in sorted(results[scenario]):
            m = results[scenario][policy]
            print(
                f"{scenario:18s} {policy:9s} "
                f"provenance={m.get('provenance_coverage')} "
                f"false_clean={m.get('false_clean')} "
                f"mean_trust={m.get('mean_trust')} "
                f"overhead={m.get('overhead_bytes_per_record')}"
            )
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
