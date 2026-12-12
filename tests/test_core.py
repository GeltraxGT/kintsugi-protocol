import copy
import dataclasses
import json
import unittest

from kintsugi.core import (
    GENESIS_HASH,
    Record,
    Seam,
    audit,
    hash_value,
    repair_kintsugi,
    repair_silent,
)


def make_record():
    return Record.create(
        "rec-1", {"name": "ada", "balance": 100, "status": "active"}, tick=0
    )


class RecordBasicsTest(unittest.TestCase):
    def test_create_is_clean_unscarred_full_trust(self):
        record = make_record()
        self.assertTrue(record.is_clean())
        self.assertEqual(record.cracks(), [])
        self.assertEqual(record.scar_count(), 0)
        self.assertEqual(record.trust(), 1.0)
        self.assertTrue(record.verify_seams())
        self.assertEqual(record.overhead_bytes(), len("[]"))

    def test_checksums_are_hash_of_value(self):
        record = make_record()
        self.assertEqual(record.checksums["balance"], hash_value(100))
        self.assertEqual(record.checksums["name"], hash_value("ada"))

    def test_corrupt_creates_crack_checksum_untouched(self):
        record = make_record()
        before = dict(record.checksums)
        record.corrupt("balance", 999999)
        self.assertEqual(record.cracks(), ["balance"])
        self.assertFalse(record.is_clean())
        self.assertEqual(record.checksums, before)

    def test_corrupt_unknown_field_raises(self):
        with self.assertRaises(KeyError):
            make_record().corrupt("nope", 1)

    def test_corrupt_to_same_value_is_not_a_crack(self):
        record = make_record()
        record.corrupt("balance", 100)
        self.assertTrue(record.is_clean())

    def test_create_deep_copies_fields(self):
        fields = {"tags": ["a"]}
        record = Record.create("r", fields)
        fields["tags"].append("b")
        self.assertEqual(record.fields["tags"], ["a"])
        self.assertTrue(record.is_clean())


class SeamTest(unittest.TestCase):
    def test_create_computes_verifiable_hash(self):
        seam = Seam.create(
            field="balance",
            corrupted_hash=hash_value(999999),
            restored_value=100,
            source="replica",
            cause="bitrot",
            tick=7,
            repairer="mender",
            confidence=1.0,
        )
        self.assertEqual(seam.prev_hash, GENESIS_HASH)
        self.assertEqual(len(seam.seam_hash), 64)
        self.assertTrue(seam.verify())

    def test_seam_is_frozen(self):
        seam = Seam.create("f", hash_value(1), 2, "replica", "bitrot", 1, "m", 1.0)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            seam.restored_value = 3

    def test_confidence_out_of_range_rejected(self):
        with self.assertRaises(ValueError):
            Seam.create("f", hash_value(1), 2, "replica", "bitrot", 1, "m", 1.5)

    def test_tampered_seam_fails_verify(self):
        seam = Seam.create("f", hash_value(1), 2, "replica", "bitrot", 1, "m", 1.0)
        forged = dataclasses.replace(seam, restored_value=1000000)
        self.assertFalse(forged.verify())

    def test_seam_dict_round_trip(self):
        seam = Seam.create(
            "f", hash_value("x"), {"nested": [1, 2]}, "backup", "bad-write", 3, "m", 0.9,
            prev_hash="a" * 64,
        )
        clone = Seam.from_dict(json.loads(json.dumps(seam.to_dict())))
        self.assertEqual(clone, seam)
        self.assertTrue(clone.verify())


class SilentRepairTest(unittest.TestCase):
    def test_silent_repair_leaves_no_trace(self):
        record = make_record()
        pristine = make_record()
        record.corrupt("balance", 999999)
        repaired = repair_silent(record, {"balance": 100}, tick=5)
        self.assertEqual(repaired, 1)
        self.assertTrue(record.is_clean())
        self.assertEqual(record.scar_count(), 0)
        self.assertEqual(record.trust(), 1.0)
        # Indistinguishable from never-broken: the whole point, and problem.
        self.assertEqual(record.to_dict(), pristine.to_dict())

    def test_silent_repair_missing_replica_leaves_crack(self):
        record = make_record()
        record.corrupt("balance", 999999)
        self.assertEqual(repair_silent(record, {}, tick=5), 0)
        self.assertEqual(record.cracks(), ["balance"])

    def test_silent_repair_only_touches_cracked_fields(self):
        record = make_record()
        record.corrupt("balance", 999999)
        repaired = repair_silent(
            record, {"balance": 100, "name": "mallory"}, tick=5
        )
        self.assertEqual(repaired, 1)
        self.assertEqual(record.fields["name"], "ada")


class KintsugiRepairTest(unittest.TestCase):
    def test_kintsugi_repair_leaves_chained_seams(self):
        record = make_record()
        record.corrupt("balance", 999999)
        record.corrupt("status", "pwned")
        seams = repair_kintsugi(
            record, {"balance": 100, "status": "active"}, tick=5, cause="bitrot"
        )
        self.assertEqual(len(seams), 2)
        self.assertTrue(record.is_clean())
        self.assertEqual(record.fields["balance"], 100)
        self.assertEqual(record.scar_count(), 2)
        self.assertEqual(seams[0].prev_hash, GENESIS_HASH)
        self.assertEqual(seams[1].prev_hash, seams[0].seam_hash)
        self.assertTrue(all(s.verify() for s in seams))
        self.assertTrue(record.verify_seams())
        self.assertEqual(seams[0].field, "balance")
        self.assertEqual(seams[0].corrupted_hash, hash_value(999999))
        self.assertEqual(seams[0].restored_value, 100)
        self.assertEqual(seams[0].source, "replica")
        self.assertEqual(seams[0].cause, "bitrot")
        self.assertEqual(seams[0].tick, 5)
        self.assertEqual(seams[0].confidence, 1.0)

    def test_seams_accumulate_across_repairs(self):
        record = make_record()
        for tick in (1, 2, 3):
            record.corrupt("balance", 100 + tick)
            repair_kintsugi(record, {"balance": 100}, tick=tick)
        self.assertEqual(record.scar_count(), 3)
        self.assertTrue(record.verify_seams())
        hashes = [s.seam_hash for s in record.seams]
        self.assertEqual(len(set(hashes)), 3)

    def test_unrecoverable_is_visible_loss(self):
        record = make_record()
        record.corrupt("balance", 999999)
        seams = repair_kintsugi(record, {}, tick=5)
        self.assertEqual(len(seams), 1)
        seam = seams[0]
        self.assertEqual(seam.source, "unrecoverable")
        self.assertIsNone(seam.restored_value)
        self.assertEqual(seam.confidence, 0.0)
        self.assertIsNone(record.fields["balance"])
        # Checksum updated to match the loss: clean, but scarred and known.
        self.assertTrue(record.is_clean())
        self.assertEqual(record.checksums["balance"], hash_value(None))
        self.assertTrue(record.verify_seams())

    def test_repair_clean_record_creates_no_seams(self):
        record = make_record()
        self.assertEqual(repair_kintsugi(record, {"balance": 100}, tick=5), [])
        self.assertEqual(record.scar_count(), 0)

    def test_custom_source_and_repairer_recorded(self):
        record = make_record()
        record.corrupt("name", "mallory")
        seams = repair_kintsugi(
            record, {"name": "ada"}, tick=9, repairer="night-shift", source="backup"
        )
        self.assertEqual(seams[0].source, "backup")
        self.assertEqual(seams[0].repairer, "night-shift")


class TamperTest(unittest.TestCase):
    def scarred_record(self, repairs=3):
        record = make_record()
        for tick in range(1, repairs + 1):
            record.corrupt("balance", 100 + tick)
            repair_kintsugi(record, {"balance": 100}, tick=tick)
        return record

    def test_edited_seam_breaks_verification(self):
        record = self.scarred_record()
        record.seams[1] = dataclasses.replace(
            record.seams[1], restored_value=1000000
        )
        self.assertFalse(record.verify_seams())

    def test_deleted_middle_seam_breaks_chain(self):
        record = self.scarred_record()
        del record.seams[1]
        self.assertFalse(record.verify_seams())

    def test_deleted_first_seam_breaks_chain(self):
        record = self.scarred_record()
        del record.seams[0]
        self.assertFalse(record.verify_seams())

    def test_truncation_is_undetectable_from_record_alone(self):
        # Honest limit: deleting the final seam leaves a valid shorter
        # chain. Detecting this needs an external anchor (see SPEC).
        record = self.scarred_record()
        del record.seams[-1]
        self.assertTrue(record.verify_seams())

    def test_reordered_seams_break_chain(self):
        record = self.scarred_record()
        record.seams[0], record.seams[1] = record.seams[1], record.seams[0]
        self.assertFalse(record.verify_seams())

    def test_forged_genesis_prev_hash_rejected(self):
        record = self.scarred_record(repairs=1)
        seam = record.seams[0]
        record.seams[0] = Seam.create(
            seam.field, seam.corrupted_hash, seam.restored_value, seam.source,
            seam.cause, seam.tick, seam.repairer, seam.confidence,
            prev_hash="f" * 64,
        )
        self.assertTrue(record.seams[0].verify())  # self-consistent...
        self.assertFalse(record.verify_seams())  # ...but not chained.


class TrustTest(unittest.TestCase):
    def test_trust_ordering_clean_scarred_cracked(self):
        clean = make_record()

        scarred = make_record()
        scarred.corrupt("balance", 999999)
        repair_kintsugi(scarred, {"balance": 100}, tick=1)

        cracked = make_record()
        cracked.corrupt("balance", 999999)

        self.assertEqual(clean.trust(), 1.0)
        self.assertGreater(scarred.trust(), cracked.trust())
        self.assertGreater(clean.trust(), scarred.trust())
        self.assertLess(cracked.trust(), 0.6)
        self.assertGreater(scarred.trust(), 0.9)

    def test_heavily_scarred_still_beats_singly_cracked(self):
        scarred = make_record()
        for tick in range(1, 51):
            scarred.corrupt("balance", 100 + tick)
            repair_kintsugi(scarred, {"balance": 100}, tick=tick)
        cracked = make_record()
        cracked.corrupt("balance", 999999)
        self.assertGreater(scarred.trust(), cracked.trust())
        self.assertGreaterEqual(scarred.trust(), 0.6)

    def test_visible_loss_costs_more_than_restoration(self):
        restored = make_record()
        restored.corrupt("balance", 999999)
        repair_kintsugi(restored, {"balance": 100}, tick=1)

        lost = make_record()
        lost.corrupt("balance", 999999)
        repair_kintsugi(lost, {}, tick=1)

        self.assertLess(lost.trust(), restored.trust())
        cracked = make_record()
        cracked.corrupt("balance", 999999)
        self.assertGreater(lost.trust(), cracked.trust())

    def test_more_cracks_lower_trust_further(self):
        one = make_record()
        one.corrupt("balance", 999999)
        two = make_record()
        two.corrupt("balance", 999999)
        two.corrupt("name", "mallory")
        self.assertLess(two.trust(), one.trust())
        self.assertGreaterEqual(two.trust(), 0.0)


class SerialisationTest(unittest.TestCase):
    def test_round_trip_preserves_everything(self):
        record = make_record()
        record.corrupt("balance", 999999)
        repair_kintsugi(record, {"balance": 100}, tick=3, cause="bitrot")
        record.corrupt("name", "mallory")
        repair_kintsugi(record, {}, tick=4)  # visible loss
        record.corrupt("status", "pwned")  # left cracked

        blob = json.dumps(record.to_dict())
        clone = Record.from_dict(json.loads(blob))
        self.assertEqual(clone.to_dict(), record.to_dict())
        self.assertEqual(clone.cracks(), ["status"])
        self.assertTrue(clone.verify_seams())
        self.assertEqual(clone.trust(), record.trust())

    def test_overhead_grows_with_seams(self):
        record = make_record()
        empty = record.overhead_bytes()
        record.corrupt("balance", 999999)
        repair_kintsugi(record, {"balance": 100}, tick=1)
        one = record.overhead_bytes()
        record.corrupt("balance", 888888)
        repair_kintsugi(record, {"balance": 100}, tick=2)
        self.assertGreater(one, empty)
        self.assertGreater(record.overhead_bytes(), one)


class AuditTest(unittest.TestCase):
    def test_audit_reports_visible_state(self):
        clean = make_record()
        scarred = make_record()
        scarred.corrupt("balance", 999999)
        repair_kintsugi(scarred, {"balance": 100}, tick=1)
        cracked = make_record()
        cracked.corrupt("balance", 999999)
        lost = make_record()
        lost.corrupt("name", "mallory")
        repair_kintsugi(lost, {}, tick=1)

        result = audit([clean, scarred, cracked, lost])
        self.assertEqual(result["records"], 4)
        self.assertEqual(result["cracked_records"], 1)
        self.assertEqual(result["scarred_records"], 2)
        self.assertEqual(result["total_seams"], 2)
        self.assertEqual(result["unrecoverable_seams"], 1)
        self.assertTrue(result["seams_valid"])
        # Not knowable from records alone; audit must not fabricate it.
        self.assertIsNone(result["provenance_coverage"])
        self.assertGreater(result["overhead_bytes_per_record"], 0)

    def test_audit_detects_broken_chain(self):
        record = make_record()
        record.corrupt("balance", 999999)
        repair_kintsugi(record, {"balance": 100}, tick=1)
        record.seams[0] = dataclasses.replace(record.seams[0], tick=999)
        self.assertFalse(audit([record])["seams_valid"])

    def test_audit_empty(self):
        result = audit([])
        self.assertEqual(result["records"], 0)
        self.assertTrue(result["seams_valid"])
        self.assertEqual(result["mean_trust"], 0.0)


if __name__ == "__main__":
    unittest.main()
