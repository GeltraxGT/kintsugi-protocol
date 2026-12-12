# Kintsugi Protocol — binding contract

Crazy slate 6. GeltraxGT only. Python stdlib only. MIT.
Owner confirmation (2026-12-13): "I confirm you may go ahead in all ten crazy-slate-6 clones despite the execution-risk check: write and run code, PRs, merge, benchmarks, deploy Pages"

Idea: visible mending of broken data. Corruption cracks a record; repair lays a
gold seam that records provenance. A repaired record carries its scar history
forever, so trust can be based on visible scars instead of silent repair that
pretends nothing happened.

## Shared model (Slice A implements, B/C consume/mirror)

Package `kintsugi/`:

- `kintsugi/core.py`
  - `Seam` dataclass (frozen): `field`, `corrupted_hash` (sha256 hex of the
    corrupted value's canonical JSON), `restored_value`, `source`
    (e.g. `"replica"`, `"backup"`, `"unrecoverable"`), `cause`
    (e.g. `"bitrot"`, `"bad-write"`, `"unknown"`), `tick`, `repairer`,
    `confidence` (0.0–1.0), `prev_hash`, `seam_hash`.
    `seam_hash` = sha256 over canonical JSON of all other fields.
    `Seam.create(...)` computes the hash; `seam.verify()` recomputes it.
  - `Record` dataclass: `record_id`, `fields` (dict), `checksums`
    (field -> sha256 hex of canonical JSON of the value at last known-good
    state), `seams` (list[Seam], hash-chained in order), `created_tick`.
    - `Record.create(record_id, fields, tick=0)`
    - `record.corrupt(field, new_value)` — mutates value, checksum untouched
      (this is how corruption is detected later).
    - `record.cracks()` -> list of fields whose value no longer matches checksum.
    - `record.is_clean()` -> no cracks.
    - `record.scar_count()`, `record.trust()` -> float in [0,1]:
      clean+unscarred = 1.0; each visible seam lowers trust slightly but a
      fully-seamed record stays well above a cracked one; cracked fields
      lower trust a lot. Exact formula is Slice A's, documented in code.
    - `record.verify_seams()` -> bool: every seam hash recomputes and the
      `prev_hash` chain is intact (genesis prev_hash = `"0"*64`).
    - `record.to_dict()` / `Record.from_dict(d)` round-trip.
    - `record.overhead_bytes()` -> bytes of canonical JSON of seams list.
  - Repair functions:
    - `repair_silent(record, replica_fields, tick)` -> int (fields repaired):
      restores cracked fields from replica, updates checksums, records
      NOTHING. Afterward the record is indistinguishable from never-broken.
    - `repair_kintsugi(record, replica_fields, tick, cause="unknown",
      repairer="mender", source="replica")` -> list[Seam]: restores cracked
      fields, appends one hash-chained seam per repaired field
      (confidence 1.0 when replica value present). Cracked fields missing
      from the replica get a seam with `source="unrecoverable"`,
      `restored_value=None`, confidence 0.0, and the field is set to None
      with checksum updated to match (visible loss, not silent loss).
  - `audit(records)` -> dict with at least: `records`, `cracked_records`,
    `scarred_records`, `total_seams`, `seams_valid` (bool, all chains),
    `provenance_coverage` — not knowable from records alone, so audit()
    reports only what is visible; simulation tracks ground truth separately.
- `kintsugi/sim.py`
  - `run_simulation(policy, seed=42, n_records=200, ticks=100,
    corruption_rate=0.02, replica_coverage=0.9, tamper_rate=0.0)` -> dict.
    Policies: `"silent"`, `"kintsugi"`, `"none"` (detect, never repair).
    Deterministic per seed (random.Random(seed)). Each tick: corrupt random
    fields (ground truth logged), detect via cracks(), repair per policy.
    Optional tamper phase: an attacker edits/deletes seams (kintsugi) or
    quietly alters values+checksums (silent) — measure detection.
    Metrics dict must include: `policy`, `seed`, `corruptions`,
    `detected`, `detection_rate`, `repaired`, `unrecoverable`,
    `false_clean` (records believed clean at end that were corrupted and
    never visibly accounted), `provenance_coverage` (fraction of
    corruptions with a visible seam), `audit_trail_complete` (bool/fraction),
    `tamper_attempts`, `tamper_detected`, `mean_trust`,
    `overhead_bytes_per_record`, `final_cracked`.
  - `run_benchmark(seeds=(42,43,44,45,46))` -> dict keyed by scenario name,
    each scenario maps policy -> averaged metrics. Scenarios at least:
    `baseline`, `heavy_corruption`, `partial_replica`, `tampering`.
    Pure function, JSON-serialisable, deterministic.

## Slice A (core) — clone ~/workspace/kintsugi-protocol-a, branch slice-a-core
`kintsugi/__init__.py`, `kintsugi/core.py`, `kintsugi/sim.py`,
`tests/test_core.py`, `tests/test_sim.py`. unittest, thorough: seam hash
chain, tamper breaks verify, silent repair leaves no trace, kintsugi repair
leaves seams, unrecoverable visible loss, trust ordering
(clean > scarred > cracked), determinism, policy metric sanity
(kintsugi provenance_coverage ~1, silent = 0).

## Slice B (SPEC + bench + CLI) — clone ~/workspace/kintsugi-protocol-b, branch slice-b-spec-bench-cli
`SPEC.md` RFC-style (explicitly not IETF): record/seam format, crack
detection, repair protocol, trust model, audit, security (forged seams
without signing, scar privacy leakage, stigma, seam-stripping), honest
limits. `bench/benchmark.py` runs `kintsugi.sim.run_benchmark`, writes
`bench/results.json`; refuses (exit 2, no fabricated results) if core
absent. `bin/kintsugi` executable CLI: `demo|bench|audit`, exit 0/2/1,
demo prints a small cracked->mended story with seams. Tests
`tests/test_bench_cli.py` (skip cleanly if core absent).

## Slice C (demo) — clone ~/workspace/kintsugi-protocol-c, branch slice-c-demo
`web/index.html` (+ js/css inline or sibling files), zero external
resources. Cracked bowl visual (SVG/canvas), records crack and are mended
with gold seams; toggle silent vs kintsugi repair; counters in words
(corruptions, seams laid, provenance coverage, false-clean); honestly
labelled in-browser simulation mirroring core rules (not byte-identical);
loading state; keyboard + prefers-reduced-motion support; status in words,
not colour alone. `tests/test_demo.py` static checks (files exist, no
external URLs, label present).

## Integration (coordinator)
Merge PRs only after green CI (Python 3.10 + 3.12). Run real benchmark ->
`bench/results.json`. Screenshots + GIF via headless Chromium + ffmpeg.
Full README: design, real numbers table, honest reading (gold seams buy
auditability, not correctness — same replica, same restored data; overhead
and privacy costs), honest limits, future work. Exec-bit mode-fix if API
push drops it (verify remote tree 100755). Fresh-clone test run, CI green
on final main, Pages 200 by curl.

Rules: real PRs/issues, no backdating, never credentials, Geltrax69 untouched.
