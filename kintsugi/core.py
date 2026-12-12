"""Core model for the Kintsugi Protocol: visible mending of broken data.

A record carries a checksum per field, taken at its last known-good state.
When a value no longer matches its checksum the field is *cracked*.
Repairing a crack can be done two ways:

- silently (:func:`repair_silent`): restore the value, update the checksum,
  record nothing. Afterwards the record is indistinguishable from one that
  was never broken -- including to an auditor.
- kintsugi-style (:func:`repair_kintsugi`): restore the value and lay a
  *gold seam* -- an immutable, hash-chained provenance entry recording what
  the corrupted value hashed to, what was restored, from where, why, when,
  by whom, and with what confidence. A field that cannot be restored gets a
  visible-loss seam (``source="unrecoverable"``) instead of vanishing.

Seams are hash-chained: each seam's ``prev_hash`` is the previous seam's
``seam_hash`` (genesis ``prev_hash`` is ``"0" * 64``), and ``seam_hash`` is
the sha256 of the canonical JSON of every other seam field. Editing or
deleting a non-final seam therefore breaks verification. (Deleting the
*final* seam -- truncation -- is not detectable from the record alone;
that needs an external anchor. The simulation's tamper phase measures
exactly this, honestly.)

Trust model (see :meth:`Record.trust`): clean and unscarred is 1.0. Visible
scars lower trust a little, with diminishing returns and a floor well above
any cracked record; visible loss lowers it a bit more; an open crack cuts
trust at least in half. The ordering clean > scarred > cracked therefore
holds by construction, no matter how many scars accumulate.

Stdlib only. Values stored in fields must be JSON-serialisable, because
checksums and seam hashes are taken over canonical JSON.
"""

from __future__ import annotations

import copy
import hashlib
import json
from dataclasses import dataclass, field as dataclass_field
from typing import Any, Iterable, Mapping, Optional

GENESIS_HASH = "0" * 64


def canonical_json(value: Any) -> str:
    """Canonical JSON encoding used for every hash in this package.

    Sorted keys, no insignificant whitespace, UTF-8 text preserved. The
    same value always encodes to the same string, on any machine.
    """
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )


def hash_value(value: Any) -> str:
    """sha256 hex digest of the canonical JSON of ``value``."""
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Seam:
    """One gold seam: the immutable provenance record of a single repair.

    ``corrupted_hash`` is the sha256 hex of the corrupted value's canonical
    JSON (the corrupted value itself is not retained -- a scar records that
    damage happened and how it was mended, without necessarily keeping the
    damaged bytes). ``seam_hash`` is the sha256 over the canonical JSON of
    all other fields; construct seams with :meth:`Seam.create` so the hash
    is computed for you.
    """

    field: str
    corrupted_hash: str
    restored_value: Any
    source: str
    cause: str
    tick: int
    repairer: str
    confidence: float
    prev_hash: str
    seam_hash: str

    @classmethod
    def create(
        cls,
        field: str,
        corrupted_hash: str,
        restored_value: Any,
        source: str,
        cause: str,
        tick: int,
        repairer: str,
        confidence: float,
        prev_hash: str = GENESIS_HASH,
    ) -> "Seam":
        """Create a seam, computing ``seam_hash`` from the other fields."""
        if not 0.0 <= confidence <= 1.0:
            raise ValueError(f"confidence must be in [0, 1], got {confidence!r}")
        payload = {
            "field": field,
            "corrupted_hash": corrupted_hash,
            "restored_value": restored_value,
            "source": source,
            "cause": cause,
            "tick": tick,
            "repairer": repairer,
            "confidence": confidence,
            "prev_hash": prev_hash,
        }
        return cls(**payload, seam_hash=hash_value(payload))

    def _payload(self) -> dict:
        return {
            "field": self.field,
            "corrupted_hash": self.corrupted_hash,
            "restored_value": self.restored_value,
            "source": self.source,
            "cause": self.cause,
            "tick": self.tick,
            "repairer": self.repairer,
            "confidence": self.confidence,
            "prev_hash": self.prev_hash,
        }

    def verify(self) -> bool:
        """True iff ``seam_hash`` recomputes from the seam's other fields."""
        return self.seam_hash == hash_value(self._payload())

    def to_dict(self) -> dict:
        data = self._payload()
        data["restored_value"] = copy.deepcopy(self.restored_value)
        data["seam_hash"] = self.seam_hash
        return data

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "Seam":
        return cls(
            field=data["field"],
            corrupted_hash=data["corrupted_hash"],
            restored_value=copy.deepcopy(data["restored_value"]),
            source=data["source"],
            cause=data["cause"],
            tick=data["tick"],
            repairer=data["repairer"],
            confidence=data["confidence"],
            prev_hash=data["prev_hash"],
            seam_hash=data["seam_hash"],
        )


@dataclass
class Record:
    """A record: field values, per-field checksums, and a chain of seams.

    ``checksums[field]`` is the sha256 hex of the canonical JSON of the
    value at its last known-good state. A field whose current value hashes
    differently is cracked. Seams accumulate forever; nothing in this
    package ever removes one (an attacker might -- see the tamper phase in
    :mod:`kintsugi.sim`).
    """

    record_id: str
    fields: dict
    checksums: dict
    seams: list = dataclass_field(default_factory=list)
    created_tick: int = 0

    @classmethod
    def create(cls, record_id: str, fields: Mapping[str, Any], tick: int = 0) -> "Record":
        """Create a clean, unscarred record, checksumming every field."""
        values = copy.deepcopy(dict(fields))
        return cls(
            record_id=record_id,
            fields=values,
            checksums={name: hash_value(value) for name, value in values.items()},
            seams=[],
            created_tick=tick,
        )

    def corrupt(self, field: str, new_value: Any) -> None:
        """Mutate a field's value without touching its checksum.

        This models bitrot / a bad write: the damage is only discovered
        later, when :meth:`cracks` compares value against checksum.
        """
        if field not in self.fields:
            raise KeyError(f"record {self.record_id!r} has no field {field!r}")
        self.fields[field] = copy.deepcopy(new_value)

    def cracks(self) -> list:
        """Fields whose current value no longer matches their checksum.

        Returned in field-insertion order, so repair order (and therefore
        seam order) is deterministic.
        """
        return [
            name
            for name, value in self.fields.items()
            if self.checksums.get(name) != hash_value(value)
        ]

    def is_clean(self) -> bool:
        """True iff no field is cracked. Says nothing about scars."""
        return not self.cracks()

    def scar_count(self) -> int:
        """Number of visible seams this record carries."""
        return len(self.seams)

    def trust(self) -> float:
        """Trust in this record, in [0, 1].

        Formula (documented here, per contract Slice A owns it)::

            scar_penalty = 0.25 * (1 - 0.85 ** scar_count)      # max 0.25
            loss_penalty = 0.15 * (1 - 0.50 ** unrecoverable)   # max 0.15
            base         = 1 - scar_penalty - loss_penalty      # min 0.60
            trust        = base * 0.5 ** crack_count

        Consequences, by construction:

        - clean + unscarred = 1.0 exactly;
        - one seam costs ~0.04 (trust ~0.96), and no amount of scarring
          pushes an uncracked record below 0.60 -- scars are evidence of
          honest repair, not a death sentence;
        - visible loss (unrecoverable seams) costs extra, because data
          really is gone, but still floors at 0.60 combined with scars;
        - a single open crack at most halves trust (<= 0.50), so *every*
          fully-seamed record outranks *every* cracked one:
          clean > scarred > cracked, always.
        """
        unrecoverable = sum(1 for s in self.seams if s.source == "unrecoverable")
        scar_penalty = 0.25 * (1 - 0.85 ** self.scar_count())
        loss_penalty = 0.15 * (1 - 0.50 ** unrecoverable)
        base = 1.0 - scar_penalty - loss_penalty
        trust = base * 0.5 ** len(self.cracks())
        return max(0.0, min(1.0, trust))

    def verify_seams(self) -> bool:
        """True iff every seam hash recomputes and the chain is intact.

        The first seam must chain from the genesis hash; each later seam's
        ``prev_hash`` must equal its predecessor's ``seam_hash``. An empty
        chain verifies trivially (a silent record has nothing to check --
        which is precisely its problem).
        """
        prev_hash = GENESIS_HASH
        for seam in self.seams:
            if seam.prev_hash != prev_hash or not seam.verify():
                return False
            prev_hash = seam.seam_hash
        return True

    def overhead_bytes(self) -> int:
        """Bytes of canonical JSON of the seams list: the price of scars."""
        return len(
            canonical_json([seam.to_dict() for seam in self.seams]).encode("utf-8")
        )

    def to_dict(self) -> dict:
        return {
            "record_id": self.record_id,
            "fields": copy.deepcopy(self.fields),
            "checksums": dict(self.checksums),
            "seams": [seam.to_dict() for seam in self.seams],
            "created_tick": self.created_tick,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "Record":
        return cls(
            record_id=data["record_id"],
            fields=copy.deepcopy(dict(data["fields"])),
            checksums=dict(data["checksums"]),
            seams=[Seam.from_dict(s) for s in data.get("seams", [])],
            created_tick=data.get("created_tick", 0),
        )


def repair_silent(record: Record, replica_fields: Mapping[str, Any], tick: int) -> int:
    """Restore cracked fields from the replica, recording NOTHING.

    Updates values and checksums for every cracked field present in
    ``replica_fields``; cracked fields missing from the replica are left
    cracked. ``tick`` is accepted for symmetry with :func:`repair_kintsugi`
    and deliberately discarded -- that is the point. Returns the number of
    fields repaired. Afterwards a fully repaired record is indistinguishable
    from one that was never broken.
    """
    repaired = 0
    for name in record.cracks():
        if name in replica_fields:
            record.fields[name] = copy.deepcopy(replica_fields[name])
            record.checksums[name] = hash_value(record.fields[name])
            repaired += 1
    return repaired


def repair_kintsugi(
    record: Record,
    replica_fields: Mapping[str, Any],
    tick: int,
    cause: str = "unknown",
    repairer: str = "mender",
    source: str = "replica",
) -> list:
    """Restore cracked fields, laying one hash-chained gold seam per field.

    Fields present in ``replica_fields`` are restored with confidence 1.0
    and the given ``source``. Cracked fields missing from the replica get a
    visible-loss seam: ``source="unrecoverable"``, ``restored_value=None``,
    confidence 0.0, the field set to ``None`` and its checksum updated to
    match -- the loss is on the record forever, not silently papered over.

    Returns the list of seams created (also appended to ``record.seams``),
    in crack order. Repairing a clean record creates no seams.
    """
    created = []
    for name in record.cracks():
        corrupted_hash = hash_value(record.fields[name])
        prev_hash = record.seams[-1].seam_hash if record.seams else GENESIS_HASH
        if name in replica_fields:
            restored = copy.deepcopy(replica_fields[name])
            seam = Seam.create(
                field=name,
                corrupted_hash=corrupted_hash,
                restored_value=restored,
                source=source,
                cause=cause,
                tick=tick,
                repairer=repairer,
                confidence=1.0,
                prev_hash=prev_hash,
            )
        else:
            restored = None
            seam = Seam.create(
                field=name,
                corrupted_hash=corrupted_hash,
                restored_value=None,
                source="unrecoverable",
                cause=cause,
                tick=tick,
                repairer=repairer,
                confidence=0.0,
                prev_hash=prev_hash,
            )
        record.fields[name] = restored
        record.checksums[name] = hash_value(restored)
        record.seams.append(seam)
        created.append(seam)
    return created


def audit(records: Iterable[Record]) -> dict:
    """Summarise what is *visible* on a collection of records.

    Reports only what the records themselves show. In particular
    ``provenance_coverage`` is ``None``: coverage is a fraction of
    corruptions accounted for, and corruptions that were silently repaired
    (or silently inflicted) leave no trace on the record, so the denominator
    is not knowable from records alone. The simulation, which logs ground
    truth, computes real coverage; an auditor holding only records cannot.
    """
    records = list(records)
    total_seams = sum(r.scar_count() for r in records)
    overhead = sum(r.overhead_bytes() for r in records)
    return {
        "records": len(records),
        "clean_records": sum(1 for r in records if r.is_clean()),
        "cracked_records": sum(1 for r in records if not r.is_clean()),
        "scarred_records": sum(1 for r in records if r.scar_count() > 0),
        "total_seams": total_seams,
        "unrecoverable_seams": sum(
            1 for r in records for s in r.seams if s.source == "unrecoverable"
        ),
        "seams_valid": all(r.verify_seams() for r in records),
        "mean_trust": (
            sum(r.trust() for r in records) / len(records) if records else 0.0
        ),
        "total_overhead_bytes": overhead,
        "overhead_bytes_per_record": overhead / len(records) if records else 0.0,
        "provenance_coverage": None,
    }
