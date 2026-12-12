"""Kintsugi Protocol: visible mending of broken data.

Corruption cracks a record; repair lays a gold seam that records
provenance. A repaired record carries its scar history forever, so trust
rests on visible scars instead of silent repair that pretends nothing
happened.
"""

from .core import (
    GENESIS_HASH,
    Record,
    Seam,
    audit,
    canonical_json,
    hash_value,
    repair_kintsugi,
    repair_silent,
)
from .sim import POLICIES, run_benchmark, run_simulation

__all__ = [
    "GENESIS_HASH",
    "POLICIES",
    "Record",
    "Seam",
    "audit",
    "canonical_json",
    "hash_value",
    "repair_kintsugi",
    "repair_silent",
    "run_benchmark",
    "run_simulation",
]
