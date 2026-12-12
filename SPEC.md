# Kintsugi Protocol

```
Independent specification                    Kintsugi Protocol
Category: Experimental (not IETF)            Crazy slate 6
Status: Draft, implemented in Python         2026-12-13
```

## Abstract

Kintsugi Protocol is a visible-mending discipline for broken data. When
corruption cracks a record, repair does not silently restore it and pretend
nothing happened. Instead, repair lays a *gold seam*: a hash-chained,
append-only provenance entry recording what cracked, what it was restored
from, who mended it, and with what confidence. A repaired record carries its
scar history forever, so trust can rest on visible scars instead of on the
absence of evidence.

The central claim is narrow and honest: **gold seams buy auditability, not
correctness.** Kintsugi and silent repair restore from the same replica and
therefore produce the same field values. They differ in what a later reader
can know about the record's past.

## Status of this memo

This document is written in RFC style for readability. It is **not** an IETF
RFC, has not been reviewed by the IETF, and claims no standards status. It
specifies the behaviour implemented by the reference code in this repository
(`kintsugi/core.py`, `kintsugi/sim.py`) as fixed by `CONTRACT.md`. Where this
spec and the code disagree, the contract and the tests are authoritative and
this spec is the bug.

## 1. Terminology

The key words MUST, MUST NOT, SHOULD, and MAY are used in their ordinary
engineering sense in this draft.

- **Record**: a unit of data with named fields, per-field checksums of the
  last known-good values, and an ordered list of seams.
- **Crack**: a field whose current value no longer matches its checksum.
  A crack is *detected damage*, not yet repaired damage.
- **Seam** (gold seam, scar): one immutable provenance entry recording the
  repair of one cracked field.
- **Silent repair**: restoring cracked fields and updating checksums while
  recording nothing. Afterwards the record is indistinguishable from
  never-broken.
- **Kintsugi repair**: restoring cracked fields and appending one seam per
  repaired field.
- **Unrecoverable field**: a cracked field with no replica value. Kintsugi
  repair records a visible loss rather than a silent one.
- **False clean**: a record believed clean at audit time that was corrupted
  and never visibly accounted for. This is the failure mode the protocol
  exists to expose.
- **Provenance coverage**: the fraction of corruptions that have a visible
  seam. Silent repair has coverage 0 by construction; kintsugi repair aims
  for 1.

## 2. Record format

A record MUST carry:

| Field          | Type             | Meaning                                            |
|----------------|------------------|----------------------------------------------------|
| `record_id`    | string           | Stable identifier.                                 |
| `fields`       | object           | Field name -> JSON-serialisable value.             |
| `checksums`    | object           | Field name -> sha256 hex of the canonical JSON of the value at last known-good state. |
| `seams`        | array of Seam    | Hash-chained repair history, in repair order.      |
| `created_tick` | integer          | Logical clock value at creation.                   |

`Record.create(record_id, fields, tick=0)` establishes the known-good state:
checksums are computed over the initial field values and `seams` is empty.

Canonical JSON means a deterministic serialisation (sorted keys, no
incidental whitespace) so that equal values always hash equally. All hashes
in this protocol are sha256 hex digests over canonical JSON.

Records MUST round-trip through `to_dict()` / `Record.from_dict(d)` without
losing fields, checksums, or seams. `overhead_bytes()` reports the size of
the canonical JSON of the seam list — the storage price of visibility,
charged per record and reported, never hidden.

## 3. Seam format

A seam is a frozen (immutable) dataclass with:

| Field            | Type         | Meaning                                                   |
|------------------|--------------|-----------------------------------------------------------|
| `field`          | string       | The cracked field that was repaired.                      |
| `corrupted_hash` | sha256 hex   | Hash of the corrupted value's canonical JSON. The corrupted value itself is not stored. |
| `restored_value` | JSON value   | The value restored from the replica, or `null` if unrecoverable. |
| `source`         | string       | Where the restored value came from, e.g. `"replica"`, `"backup"`, `"unrecoverable"`. |
| `cause`          | string       | Attributed cause, e.g. `"bitrot"`, `"bad-write"`, `"unknown"`. Attribution is a claim, not a proof. |
| `tick`           | integer      | Logical clock value at repair.                            |
| `repairer`       | string       | Identity of the mending agent (a name, not a credential). |
| `confidence`     | float 0.0–1.0| 1.0 when a replica value was present; 0.0 for unrecoverable. |
| `prev_hash`      | sha256 hex   | `seam_hash` of the previous seam, or `"0"*64` for the genesis seam. |
| `seam_hash`      | sha256 hex   | sha256 over the canonical JSON of all other seam fields.  |

`Seam.create(...)` computes `seam_hash`; `seam.verify()` recomputes it.
Because `prev_hash` is inside the hashed material, the seam list is a hash
chain: editing, reordering, inserting, or deleting any seam breaks
verification of that seam and every seam after it — *provided the verifier
has an untampered copy of the chain head or an external anchor* (see
Section 8.1; a chain that can be rewritten wholesale proves nothing by
itself).

Note what a seam deliberately does **not** store: the corrupted value. Only
its hash is kept, enough to recognise the same corruption again, not enough
to reconstruct what was there. The restored value *is* stored, which has
privacy consequences discussed in Section 8.2.

## 4. Crack detection

Corruption, in this model, is any mutation of a field value that does not
update the field's checksum: `record.corrupt(field, new_value)` mutates the
value and leaves the checksum untouched, which is exactly how real bitrot
and bad writes present.

Detection is checksum comparison and nothing more:

- `record.cracks()` returns every field whose current value's canonical-JSON
  hash differs from its stored checksum.
- `record.is_clean()` is true iff `cracks()` is empty.

Detection therefore has precise, limited semantics:

1. It detects *change since last known-good*, not *wrongness*. A value that
   was wrong at creation and checksummed as good will never crack.
2. It cannot detect corruption that also updates the checksum (Section 8.4).
3. It says nothing about *when* or *why* the value changed; `cause` in a seam
   is the repairer's attribution.
4. A field set to a different-but-equal-canonical-JSON value does not crack.
   That is correct behaviour: nothing observable changed.

## 5. Repair protocol

Repair is driven by a replica: a mapping of field name to last-known-good
value, obtained from wherever the deployment keeps one (a second copy, a
backup, an upstream source of truth). This protocol does not specify replica
storage, replication, or consensus; it specifies what repair records.

### 5.1 Silent repair (the control)

`repair_silent(record, replica_fields, tick)` restores each cracked field
present in the replica, updates its checksum, and records **nothing**. It
returns the number of fields repaired. Afterwards the record is
indistinguishable from never-broken: no seams, full trust, no history.

Silent repair is specified here because it is the honest baseline. It is
cheaper (zero overhead), more private (no scar history), and equally
correct in restored values. Its cost is epistemic: after silent repair,
nobody — including a later auditor with ground truth in hand — can tell
from the record that anything happened. Every silently repaired corruption
is a false-clean record waiting to be miscounted.

### 5.2 Kintsugi repair

`repair_kintsugi(record, replica_fields, tick, cause="unknown",
repairer="mender", source="replica")` MUST, for each cracked field:

1. If the replica holds a value: restore it, update the checksum to the
   restored value, and append a seam with that `restored_value`, the given
   `source`/`cause`/`repairer`/`tick`, `confidence` 1.0, `corrupted_hash`
   of the value being replaced, and `prev_hash` chaining to the previous
   seam (genesis `"0"*64` if none).
2. If the replica lacks the field: set the field to `None`, update the
   checksum to match, and append a seam with `source="unrecoverable"`,
   `restored_value=None`, `confidence` 0.0. This is *visible loss*: the
   record admits the value is gone and why, instead of quietly presenting
   `None` (or a stale corrupted value) as if it were data.

It returns the list of seams laid, in field order. Repair MUST NOT modify
existing seams, MUST NOT repair fields that are not cracked, and MUST NOT
lay a seam for a field it did not touch. A record with no cracks is
unchanged and gains no seams.

### 5.3 The no-repair policy

Detecting cracks and repairing nothing (`"none"` in the simulation) is a
legitimate policy for comparison: damage stays visible as cracks, trust
stays low, and nothing is falsely clean — at the price of serving corrupted
values indefinitely. Kintsugi repair is the middle path: values restored,
history kept.

## 6. Trust model

`record.trust()` returns a float in [0, 1] summarising how much a reader
should trust the record *as presented*:

- Clean and unscarred: **1.0**.
- Clean but scarred (all cracks seamed): below 1.0, decreasing slightly with
  each seam, but remaining **well above** a cracked record. A visible scar
  is a small, bounded deduction — the record was hurt and honestly mended.
- Cracked (unrepaired damage present): a large deduction per cracked field.
  Present damage is far worse than past, accounted damage.

The required ordering is therefore:

```
clean (1.0)  >  scarred-and-mended  >  cracked
```

The exact formula is the reference implementation's (documented in code);
this spec fixes the ordering and the endpoints, not the constants. Two
warnings about trust scores in general apply here with force: a trust score
is a *summary for triage*, not a proof of correctness (a scarred record's
restored values are only as good as its replica), and a score that punishes
scars too heavily creates an incentive to hide them — see stigma, Section
8.3. The deduction for an honest seam MUST stay small relative to the
deduction for an open crack, or the protocol defeats itself.

`record.scar_count()` exposes the raw seam count for readers who prefer
counts to scores.

## 7. Audit

`audit(records)` inspects a collection of records and reports only what is
visible in the records themselves, including at least:

- `records` — how many records were audited;
- `cracked_records` — how many currently have cracks;
- `scarred_records` — how many carry at least one seam;
- `total_seams` — seams across all records;
- `seams_valid` — whether every seam hash recomputes and every
  `prev_hash` chain is intact (`record.verify_seams()` per record);
- `provenance_coverage` — **not knowable from records alone.** An auditor
  holding only the records cannot know how many corruptions occurred, so
  cannot know what fraction was seamed. Audit reports visible state;
  ground-truth coverage is measurable only where ground truth exists (the
  simulation tracks it separately). Any audit tool that reports coverage
  without an external ground truth is fabricating a number.

`verify_seams()` returning false means the history as presented is
inconsistent — edited, reordered, or truncated mid-chain. It does not by
itself identify who tampered, and (Section 8.1) a fully rewritten,
self-consistent chain verifies cleanly.

### 7.1 Simulation and benchmark

`kintsugi.sim.run_simulation(policy, seed=42, n_records=200, ticks=100,
corruption_rate=0.02, replica_coverage=0.9, tamper_rate=0.0)` runs a
deterministic (per-seed) population of records through repeated corruption,
detection, and per-policy repair (`"silent"`, `"kintsugi"`, `"none"`), with
an optional tamper phase. Because the simulation logs ground truth, it can
report what audit cannot: `corruptions`, `detected`, `detection_rate`,
`repaired`, `unrecoverable`, `false_clean`, `provenance_coverage`,
`audit_trail_complete`, `tamper_attempts`, `tamper_detected`, `mean_trust`,
`overhead_bytes_per_record`, and `final_cracked`.

`run_benchmark(seeds=(42, 43, 44, 45, 46))` averages those metrics over
seeds for at least the scenarios `baseline`, `heavy_corruption`,
`partial_replica`, and `tampering`, keyed scenario -> policy -> metrics. It
is a pure, deterministic, JSON-serialisable function. `bench/benchmark.py`
runs it and writes `bench/results.json`; if the core package is absent it
MUST refuse (exit 2) rather than fabricate numbers.

The expected honest reading of any such benchmark: kintsugi and silent
repair restore the same values from the same replica, so detection and
repair counts match; kintsugi wins on provenance coverage, false-clean
count, and tamper evidence, and loses on overhead bytes and scar privacy.
A benchmark claiming kintsugi restores *better data* would be lying.

## 8. Security considerations

### 8.1 Forged seams without signing

Seams are hash-chained but **not signed**. Anyone who can write the record
can fabricate a seam — invent a corruption that never happened, attribute a
cause falsely, name another repairer — and, by recomputing hashes from that
point on, present a perfectly self-consistent chain. The hash chain detects
*careless or partial* tampering (editing one seam, deleting a middle seam)
and proves internal consistency; it does not prove authorship or truth.

Deployments that need provenance to withstand an adversary MUST add what
this draft deliberately omits: repairer signatures over `seam_hash`, and/or
external anchoring of chain heads (append-only log, timestamping service,
witness cosigning) so wholesale rewriting is detectable. Until then, seams
are evidence among cooperating parties, not proof against hostile ones.

### 8.2 Scar privacy leakage

A seam history is a disclosure. `restored_value` republishes the field's
value at repair time even if the field is later changed or deleted;
`corrupted_hash` lets anyone who can guess a candidate corrupted value
confirm the guess offline; seam ticks reveal *when* damage occurred and
repair cadence; causes and repairer names reveal operational detail. For
records about people, a scar can leak that a field was once wrong — a
corrected diagnosis, a fixed balance, an amended status — long after the
correction.

Mitigations are deployment choices this draft names but does not mandate:
store hashes instead of restored values where the value is sensitive (at
the cost of weaker provenance), salt corrupted hashes, coarsen ticks,
restrict seam visibility to auditors rather than all readers, and apply
retention limits to seam history. Each mitigation trades auditability for
privacy; the trade MUST be made consciously, per field sensitivity, not by
default in either direction.

### 8.3 Stigma

Visible scars can stigmatise. If downstream consumers rank, filter, or
price records by `trust()` or `scar_count()`, honestly mended records will
be penalised relative to silently repaired ones that merely *look*
pristine — rewarding concealment and punishing the honesty the protocol
exists to encourage. The same dynamic applies to people and institutions
whose records carry scars: a repaired record may be treated as a damaged
one forever, even when its current values are exactly as good as an
unscarred record's.

The protocol's defences are normative, and therefore weak: seam deductions
in trust MUST stay small (Section 6); consumers SHOULD treat a fully seamed
record as *more* trustworthy than an unscarred record of unknown history,
not less; and scar counts SHOULD NOT be used as a quality ranking without
accounting for the fact that unscarred may mean unexamined. A deployment
that cannot honour these norms may do net harm by making damage visible.

### 8.4 Seam-stripping and checksum rewriting

The dual attack: remove the evidence. Stripping all seams from a mended
record yields a clean, unscarred, full-trust record — silent repair after
the fact. Nothing in the record itself detects this; only an external
anchor (Section 8.1) or a copy of the chain head held elsewhere can.
Likewise, an attacker who alters a field value *and* its checksum produces
no crack at all: detection (Section 4) is blind to it, under every policy.
The simulation's tamper phase measures exactly this asymmetry — seam edits
under kintsugi are detectable as chain breaks, while value+checksum edits
under silent repair are not detectable from the record — but measurement is
not prevention.

Consequently: kintsugi raises the cost of *undetectable* history rewriting
from "edit a value" to "rewrite the whole chain and every external anchor",
but in this unsigned, unanchored draft the second step is only as hard as
the deployment makes it.

### 8.5 Replica trust

Repair restores whatever the replica says. A corrupted, stale, or hostile
replica produces confidently seamed wrong values (`confidence` 1.0 records
that a replica value was present, not that it was right). Seams make bad
restorations *attributable* — source, tick, and repairer are on record —
which aids after-the-fact investigation, but replica integrity is out of
scope and remains the deployment's problem.

## 9. Honest limits

- **Auditability, not correctness.** Same replica, same restored data.
  Kintsugi changes what can be known afterwards, not what the values are.
- **Detection is change-detection.** Wrong-at-birth values and
  value+checksum rewrites never crack.
- **Unsigned, unanchored.** Forged and stripped histories are possible
  (Sections 8.1, 8.4). This is a cooperating-parties protocol.
- **Overhead is real and unbounded.** Every repair appends a seam forever;
  frequently corrupted records accumulate history without limit. There is
  no compaction, summarisation, or seam expiry in this draft, and any of
  those would weaken the very provenance the protocol sells.
- **Privacy cost is real.** Section 8.2. Visibility is the mechanism and
  the liability.
- **Stigma risk is real.** Section 8.3. Honest records can be punished for
  their honesty.
- **Trust is a heuristic.** The formula's constants are chosen, not derived;
  the ordering is the spec, the numbers are an opinion.
- **Logical ticks, not time.** Ordering within a record is meaningful;
  wall-clock claims are not made or verified.
- **Single-record scope.** No cross-record transactions, no replica
  protocol, no consensus, no conflict resolution between divergent seam
  chains for the same record. Merging two mended copies of one record is
  future work, and it is not obviously well-defined.
- **Simulation, not deployment evidence.** Benchmark numbers come from a
  seeded simulation with chosen corruption and coverage rates. They compare
  policies under those assumptions; they do not predict any real system's
  corruption behaviour.

## 10. Future work

Repairer signatures and chain-head anchoring; hash-only seams for sensitive
fields; seam compaction with summarised provenance; divergent-chain merge
rules; replica disagreement recorded as competing seams rather than a
single confident restore; trust models calibrated against observed
re-corruption rates instead of chosen constants.

## References

- `CONTRACT.md` — the binding contract this spec implements.
- `kintsugi/core.py`, `kintsugi/sim.py` — reference implementation (Slice A).
- `bench/benchmark.py`, `bin/kintsugi` — benchmark runner and CLI (Slice B).
