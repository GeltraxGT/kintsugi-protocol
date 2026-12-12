# Kintsugi Protocol

Visible mending of broken data. Corruption cracks a record; repair lays a
gold seam that records provenance — which field broke, what the corrupted
value hashed to, what it was restored to, from where, by whom, when, and
with what confidence. The repaired record carries its scar history forever,
hash-chained so the history itself is tamper-evident. Trust rests on
visible scars instead of silent repair that pretends nothing happened.

Crazy slate 6. Spec, working implementation, honest benchmark, losses
included.

- **Live demo:** https://geltraxgt.github.io/kintsugi-protocol/
- **Spec:** [SPEC.md](SPEC.md) (RFC-style, explicitly not IETF)

![Demo: five cracks mended with gold seams, provenance coverage 100%](docs/screenshots/demo.png)
![Whole, cracked, seamed, cracked again, silently repaired](docs/screenshots/mending.gif)

## Design

- **Cracks are detectable.** Every field carries a checksum of its last
  known-good value. A value that no longer matches its checksum is a crack.
  (Detection is change-detection, not wrongness: a legitimate write updates
  the checksum, corruption does not.)
- **Seams are provenance.** `repair_kintsugi` restores cracked fields from a
  replica and appends one hash-chained `Seam` per field: corrupted hash,
  restored value, source, cause, tick, repairer, confidence. Editing,
  deleting or reordering seams breaks `verify_seams()`.
- **Loss is visible too.** A cracked field with no replica value becomes an
  `unrecoverable` seam (restored `None`, confidence 0.0) — visible loss,
  not silent loss.
- **Trust by scars.** Clean and unscarred = 1.0. Each seam lowers trust
  slightly (floor 0.60); any open crack at most halves it. By construction:
  clean > scarred > cracked, at any scar count. A silently repaired record
  scores a spotless 1.0 — which is precisely the lie being measured.
- **Silent repair is the control.** `repair_silent` restores the same data
  from the same replica and records nothing. Afterwards the record is
  byte-identical to never-broken.

CLI: `./bin/kintsugi demo|bench|audit` (exit 0/2/1).

## Benchmark (real run, `bench/results.json`)

200 records, 100 ticks, identical pre-generated corruption schedule for all
three policies, averaged over 5 seeds.

| scenario | policy | corruptions | provenance coverage | false-clean | mean trust | overhead B/record |
|---|---|---:|---:|---:|---:|---:|
| baseline | **kintsugi** | 389 | **1.00** | **0** | 0.924 | 717 |
| baseline | silent | 389 | 0.00 | 172.0 / 200 | 1.000 | 2 |
| baseline | none | 389 | 0.00 | 0 | 0.418 | 2 |
| heavy corruption | **kintsugi** | 1,990 | **1.00** | **0** | 0.746 | 3,664 |
| heavy corruption | silent | 1,990 | 0.00 | 198.0 / 200 | 0.995 | 2 |
| partial replica | **kintsugi** | 389 | **1.00** | **0** | 0.880 | 720 |
| partial replica | silent | 389 | 0.00 | 169.2 / 200 | 0.993 | 2 |
| tampering | **kintsugi** | 389 | **0.95** | 12.8 | 0.928 | 682 |
| tampering | silent | 389 | 0.00 | 172.0 / 200 | 1.000 | 2 |

Tampering: 40 seam-edit/delete attacks per run — kintsugi detects
**27.2 / 40** on average; silent detects **0 / 40** (there is no history to
attack, and quietly rewriting value+checksum is invisible). The undetected
kintsugi cases are mostly final-seam truncation, which is undetectable from
the record alone without an external anchor — measured, not hidden.

## Honest reading

- **Gold seams buy auditability, not correctness.** Same replica, same
  restored data: silent and kintsugi repair the data equally well. What
  differs is what you can prove afterwards. In baseline, silent repair
  leaves 172 of 200 records false-clean — believed pristine, actually
  mended — with mean trust a spotless 1.000. Kintsugi leaves 0, at trust
  0.924: lower, and honest.
- **Scars cost bytes.** ~717 B/record baseline, 3.7 KB/record under heavy
  corruption, forever. Silent costs 2 bytes (the empty list). Provenance
  is a storage commitment that grows with every break.
- **Partial replica exposes a real difference.** Silent repair retries
  until the replica answers and eventually restores almost everything
  (384.4/389); kintsugi resolves immediately, marking 188.0 fields
  unrecoverable visible loss. Immediacy + honesty loses data that patience
  would have saved — a retrying kintsugi variant is future work.
- **Seams are unsigned.** Anyone who can write a record can forge a seam or
  strip the whole history and rewrite checksums; the chain makes casual
  tampering evident, not impossible. Real deployment needs signatures and
  an external anchor (see SPEC security section).
- **Scars leak.** Seam history reveals what broke, when, and how often —
  operationally sensitive, and a stigma risk if scar count is read as
  quality rather than honesty.

## Honest limits

Simulation with chosen parameters; corruption is field-level value mutation
against per-field checksums (real bitrot, bad writes and malicious edits
differ); replica trust is assumed; trust constants are illustrative, not
calibrated; demo is a labelled in-browser simulation mirroring the rules,
not byte-identical to the Python core; single-process, no transport,
persistence or signing.

## Future work

Signed seams + external anchoring; retrying kintsugi repair before declaring
visible loss; seam compaction/summarisation with proof retention; scar
privacy (redacted seams); trust calibration against downstream outcomes;
second implementation against SPEC.

MIT. Crazy slate 6, GeltraxGT.
