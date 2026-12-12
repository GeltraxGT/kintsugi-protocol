"""Deterministic simulation: silent repair vs kintsugi repair vs none.

Each tick, every record is corrupted with probability ``corruption_rate``
(one randomly chosen field). Corruptions are logged as
ground truth -- the thing a real auditor never gets to see. Cracks are then
detected via checksums and repaired according to the policy:

- ``"silent"``: restore from the replica, record nothing.
- ``"kintsugi"``: restore and lay a gold seam; fields the replica lacks
  become visible loss.
- ``"none"``: detect, never repair. Cracks stay open and visible.

``replica_coverage`` is the probability that the replica holds a given
cracked field at repair time. Silent repair retries on later ticks (the
crack is still there); kintsugi repair resolves every crack immediately,
one way or the other, because even loss gets a seam.

Optional tamper phase (``tamper_rate`` = fraction of records attacked,
rounded): against kintsugi, the attacker edits a seam's contents or deletes
a seam; detection is ``verify_seams()`` failing. Editing always breaks the
seam hash and deleting a non-final seam breaks the chain, but deleting the
*final* seam (truncation) is undetectable from the record alone -- the
benchmark reports that honestly instead of hiding it. Against silent/none,
the attacker alters a value *and* its checksum together, so crack detection
sees nothing: tamper detection is 0, which is exactly the silent-repair
blind spot this protocol exists to expose.

Metric definitions worth pinning down:

- ``detected`` counts corruption events whose crack was observed at a
  detection phase (each event counted once, even if a silent repair fails
  and the crack is seen again on later ticks).
- ``repaired`` counts fields restored from the replica; ``unrecoverable``
  counts fields declared visibly lost (kintsugi only -- silent repair
  declares nothing, its failures show up in ``final_cracked`` instead).
- ``false_clean`` counts records that look clean at the end (no cracks,
  seam chain valid) yet were corrupted and are not fully accounted for by
  visible seams. Silent repair manufactures these wholesale; kintsugi
  produces them only via undetected seam truncation; ``none`` produces
  none, because it never pretends.
- ``provenance_coverage`` is visible seams / corruptions (1.0 vacuously
  when nothing was corrupted). ``audit_trail_complete`` is the fraction of
  corrupted records whose every corruption is seamed and whose chain
  verifies (1.0 vacuously when no record was corrupted).
- ``final_cracked`` counts records with at least one open crack at the end
  (``final_cracked_fields`` counts the fields).

Determinism: separate ``random.Random`` streams for corruption, replica
availability and tampering, all derived from ``seed``. The corruption
schedule (which record, which field, how badly, on which tick) is generated
up front, before any policy runs, so every policy faces *identical* damage
for a given seed -- only the accounting differs. A field that is already
cracked can be corrupted again; it counts as a new corruption event and is
detected the same tick, because the crack is right there.
"""

from __future__ import annotations

import copy
import random

from .core import Record, hash_value, repair_kintsugi, repair_silent

POLICIES = ("silent", "kintsugi", "none")

_FIELDS = ("name", "balance", "status", "score")


def _initial_fields(index: int) -> dict:
    return {
        "name": f"record-{index}",
        "balance": 1000 + index,
        "status": "active",
        "score": index % 100,
    }


def _corrupted_value(value, tick: int, counter: int, delta: int):
    """A replacement value guaranteed to differ from the original."""
    if isinstance(value, bool) or value is None:
        return f"corrupted-{tick}-{counter}"
    if isinstance(value, (int, float)):
        return value + delta
    return f"{value}-x{tick}-{counter}"


def run_simulation(
    policy: str,
    seed: int = 42,
    n_records: int = 200,
    ticks: int = 100,
    corruption_rate: float = 0.02,
    replica_coverage: float = 0.9,
    tamper_rate: float = 0.0,
) -> dict:
    """Run one deterministic simulation and return its metrics dict."""
    if policy not in POLICIES:
        raise ValueError(f"policy must be one of {POLICIES}, got {policy!r}")
    if n_records < 0 or ticks < 0:
        raise ValueError("n_records and ticks must be non-negative")
    for name, rate in (
        ("corruption_rate", corruption_rate),
        ("replica_coverage", replica_coverage),
        ("tamper_rate", tamper_rate),
    ):
        if not 0.0 <= rate <= 1.0:
            raise ValueError(f"{name} must be in [0, 1], got {rate!r}")

    corrupt_rng = random.Random(f"kintsugi:{seed}:corruption")
    replica_rng = random.Random(f"kintsugi:{seed}:replica")
    tamper_rng = random.Random(f"kintsugi:{seed}:tamper")

    # The full corruption schedule, generated before any policy runs so
    # that silent / kintsugi / none face identical damage for a seed.
    schedule = []
    for _tick in range(ticks):
        events = []
        for index in range(n_records):
            if corrupt_rng.random() < corruption_rate:
                events.append(
                    (
                        index,
                        corrupt_rng.choice(_FIELDS),
                        corrupt_rng.randint(1, 999),
                    )
                )
        schedule.append(events)

    records = [
        Record.create(f"rec-{i}", _initial_fields(i), tick=0)
        for i in range(n_records)
    ]
    replica = [copy.deepcopy(r.fields) for r in records]

    corruptions = 0
    detected = 0
    repaired = 0
    unrecoverable = 0
    corruptions_per_record = [0] * n_records
    pending_detection = set()  # (record index, field) corrupted, not yet seen
    unresolved = set()  # record indices known cracked after the last repair

    for tick in range(1, ticks + 1):
        # Corruption phase: ground truth logged, checksums untouched.
        newly_corrupted = set()
        for index, name, delta in schedule[tick - 1]:
            record = records[index]
            corruptions += 1
            record.corrupt(
                name,
                _corrupted_value(record.fields[name], tick, corruptions, delta),
            )
            corruptions_per_record[index] += 1
            pending_detection.add((index, name))
            newly_corrupted.add(index)

        # Detection + repair phase. Only records that changed this tick --
        # plus, for silent repair, records still cracked from before (it
        # retries; kintsugi resolves every crack at once and "none" never
        # repairs) -- can have anything new to detect. Every other record
        # is exactly as clean as it was last tick, so re-hashing it would
        # only burn time. Ascending index order keeps RNG consumption, and
        # therefore every metric, identical to a full scan.
        to_check = newly_corrupted | (unresolved if policy == "silent" else set())
        for index in sorted(to_check):
            record = records[index]
            cracks = record.cracks()
            for name in cracks:
                if (index, name) in pending_detection:
                    pending_detection.discard((index, name))
                    detected += 1
            if policy == "none" or not cracks:
                if cracks:
                    unresolved.add(index)
                continue
            replica_fields = {
                name: replica[index][name]
                for name in cracks
                if replica_rng.random() < replica_coverage
            }
            if policy == "silent":
                repaired += repair_silent(record, replica_fields, tick)
            else:  # kintsugi
                seams = repair_kintsugi(
                    record, replica_fields, tick, cause="bitrot"
                )
                repaired += sum(1 for s in seams if s.source != "unrecoverable")
                unrecoverable += sum(
                    1 for s in seams if s.source == "unrecoverable"
                )
            if record.cracks():
                unresolved.add(index)
            else:
                unresolved.discard(index)

    # Tamper phase.
    tamper_attempts = 0
    tamper_detected = 0
    if tamper_rate > 0 and n_records > 0:
        wanted = round(tamper_rate * n_records)
        if policy == "kintsugi":
            targets = [r for r in records if r.seams]
            tamper_rng.shuffle(targets)
            for record in targets[:wanted]:
                tamper_attempts += 1
                position = tamper_rng.randrange(len(record.seams))
                if tamper_rng.random() < 0.5:
                    # Edit a seam's contents without fixing its hash.
                    seam = record.seams[position]
                    record.seams[position] = type(seam)(
                        field=seam.field,
                        corrupted_hash=seam.corrupted_hash,
                        restored_value="tampered",
                        source=seam.source,
                        cause=seam.cause,
                        tick=seam.tick,
                        repairer=seam.repairer,
                        confidence=seam.confidence,
                        prev_hash=seam.prev_hash,
                        seam_hash=seam.seam_hash,
                    )
                else:
                    # Delete a seam. Deleting the final one (truncation)
                    # leaves a valid shorter chain: undetectable here.
                    del record.seams[position]
                if not record.verify_seams():
                    tamper_detected += 1
        else:
            order = list(range(n_records))
            tamper_rng.shuffle(order)
            for index in order[:wanted]:
                record = records[index]
                tamper_attempts += 1
                name = tamper_rng.choice(_FIELDS)
                record.fields[name] = _corrupted_value(
                    record.fields[name],
                    ticks + 1,
                    tamper_attempts,
                    tamper_rng.randint(1, 999),
                )
                # The quiet part: checksum updated to match, so crack
                # detection sees a perfectly clean field.
                record.checksums[name] = hash_value(record.fields[name])
                if name in record.cracks():
                    tamper_detected += 1

    total_seams = sum(r.scar_count() for r in records)
    corrupted_records = sum(1 for c in corruptions_per_record if c > 0)
    false_clean = sum(
        1
        for record, count in zip(records, corruptions_per_record)
        if count > 0
        and record.is_clean()
        and record.verify_seams()
        and record.scar_count() < count
    )
    complete_trails = sum(
        1
        for record, count in zip(records, corruptions_per_record)
        if count > 0 and record.scar_count() >= count and record.verify_seams()
    )

    return {
        "policy": policy,
        "seed": seed,
        "n_records": n_records,
        "ticks": ticks,
        "corruptions": corruptions,
        "detected": detected,
        "detection_rate": detected / corruptions if corruptions else 1.0,
        "repaired": repaired,
        "unrecoverable": unrecoverable,
        "false_clean": false_clean,
        "provenance_coverage": (
            min(1.0, total_seams / corruptions) if corruptions else 1.0
        ),
        "audit_trail_complete": (
            complete_trails / corrupted_records if corrupted_records else 1.0
        ),
        "tamper_attempts": tamper_attempts,
        "tamper_detected": tamper_detected,
        "mean_trust": (
            sum(r.trust() for r in records) / n_records if n_records else 0.0
        ),
        "overhead_bytes_per_record": (
            sum(r.overhead_bytes() for r in records) / n_records
            if n_records
            else 0.0
        ),
        "total_seams": total_seams,
        "seams_valid": all(r.verify_seams() for r in records),
        "final_cracked": sum(1 for r in records if not r.is_clean()),
        "final_cracked_fields": sum(len(r.cracks()) for r in records),
        "final_scarred": sum(1 for r in records if r.scar_count() > 0),
    }


_SCENARIOS = {
    "baseline": {},
    "heavy_corruption": {"corruption_rate": 0.10},
    "partial_replica": {"replica_coverage": 0.5},
    "tampering": {"tamper_rate": 0.2},
}

_AVERAGED_KEYS = (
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
    "total_seams",
    "final_cracked",
    "final_cracked_fields",
    "final_scarred",
)


def run_benchmark(seeds=(42, 43, 44, 45, 46)) -> dict:
    """Benchmark every policy under every scenario, averaged over seeds.

    Returns ``{scenario: {policy: averaged_metrics}}``. Pure function,
    deterministic, JSON-serialisable. Averaged metrics carry ``policy`` and
    the ``seeds`` list instead of a single ``seed``.
    """
    seeds = tuple(seeds)
    if not seeds:
        raise ValueError("seeds must be non-empty")
    benchmark = {}
    for scenario, overrides in _SCENARIOS.items():
        benchmark[scenario] = {}
        for policy in POLICIES:
            runs = [
                run_simulation(policy, seed=seed, **overrides) for seed in seeds
            ]
            averaged = {"policy": policy, "seeds": list(seeds)}
            for key in _AVERAGED_KEYS:
                averaged[key] = sum(run[key] for run in runs) / len(runs)
            benchmark[scenario][policy] = averaged
    return benchmark
