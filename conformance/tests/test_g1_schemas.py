"""G1 — schema validation (priority 1 in GPT-5.6's ordering)."""

import copy
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from schemas import validate as V  # noqa: E402
from tests.helpers import add_artifact, make_library  # noqa: E402

H = "a" * 64
EID = "20261204T000000Z-" + "b" * 32
ART = "art_0123456789abcdef"
PRJ = "prj_0123456789abcdef"

PAYLOADS = {
    "initialize": {"home": "/x/lib", "managed_zone_proposed": "/x/zone"},
    "policy_approve": {"policy_sha256": H, "managed_zone": "/x/zone",
                       "approved_by": "user"},
    "create": {"path": "/x/zone/a", "size": 3, "sha256": H,
               "hash_status": "baseline_recorded", "summary": "s",
               "summary_evidence": "content_read", "refs": [],
               "legacy": False},
    "update": {"path": "/x/zone/a", "new_path": None, "size": 3,
               "sha256": H, "hash_status": "matched"},
    "access": {"reason": "user_read", "sha256_at_read": H},
    "checksum_backfill": {"sha256": H, "size": 3, "result": "matched"},
    "refs_update": {"add": [ART], "remove": []},
    "project_register": {
        "name": "p", "root": "/x/proj", "git_protected": True,
        "scan_permission": "ask_each_time",
        "stack": [{"name": "python", "version": "3.12",
                   "evidence": "content_read"}],
        "features": [{"capability": "pay", "pattern": "gw",
                      "evidence": "content_read",
                      "files": [{"rel_path": "a.py", "sha256": H}]}]},
    "project_feature_upsert": {
        "features": [{"capability": "pay", "pattern": "gw",
                      "evidence": "user_stated", "files": []}]},
    "project_card_update": {"name": None, "scan_permission": "allowed"},
    "project_close": {"inspected_scope": {"paths": ["/x/proj"],
                                          "files_checked": 4}},
    "transition_prepare": {
        "dry_run_id": "DR-1", "temp_archive_path": "/x/lib/warm/t.zip",
        "final_archive_path": "/x/lib/warm/f.zip", "manifest_sha256": H,
        "tool": {"name": "zipfile", "version": "stdlib", "args": []},
        "items": [{"entity_id": ART, "source_path": "/x/zone/a",
                   "source_sha256": H, "archive_member": "a.bin"}]},
    "transition_commit": {
        "dry_run_id": "DR-1", "from_tier": "Hot", "to_tier": "Warm",
        "archive_path": "/x/lib/warm/f.zip", "archive_sha256": H,
        "items": [{"entity_id": ART, "source_sha256": H,
                   "original_path": "/x/zone/a"}]},
    "transition_source_removed": {
        "archive_path": "/x/lib/warm/f.zip", "removed_paths": ["/x/zone/a"],
        "items": [{"entity_id": ART, "original_path": "/x/zone/a"}]},
    "transition_fail": {
        "dry_run_id": "DR-1", "phase": "recovery", "reason": "boom",
        "items": [{"entity_id": ART, "phase": "recovery", "reason": "boom"}]},
    "remote_verify": {"archive_path": "/x/lib/cold/f.tar.xz",
                      "remote_uri": "file:///remote/f.tar.xz",
                      "remote_sha256": H, "verified": True},
    "reheat": {"from_tier": "Warm", "archive_path": "/x/lib/warm/f.zip",
               "restored_path": "/x/zone/a", "sha256": H,
               "destination_overridden": False},
    "pin": {"reason": "keep"},
    "unpin": {"reason": "release"},
    "audit_suspect": {"reason": "checksum_mismatch", "observed_sha256": H,
                      "report_path": None},
    "suspect_clear": {"resolution_reason": "verified", "verified_sha256": H,
                      "new_size": 3, "new_hash_status": "baseline_recorded",
                      "approved_by": "user"},
    "supersede": {"supersedes_event_id": EID,
                  "corrected_payload": {"reason": "fixed"}},
    "intake_backlog": {"root": "/x/zone", "unprocessed_count": 7,
                       "reason": "cap"},
    "tombstone": {"reason": "approved", "dry_run_id": "DR-1",
                  "removed_path": "/x/zone/a"},
    "operation_fail": {"operation": "streaming_checksum",
                       "reason": "timeout"},
    "checkpoint": {"snapshot_path": "backups/snapshot-3.json",
                   "catalog_sha256": H, "up_to_event_id": EID,
                   "up_to_line_number": 3},
}

ENTITY_FOR = {
    "initialize": "sys_journal", "policy_approve": "sys_policy",
    "project_register": PRJ, "project_feature_upsert": PRJ,
    "project_card_update": PRJ, "project_close": PRJ,
    "checkpoint": "sys_journal",
}


def event(etype, payload, entity=None):
    return {
        "schema_version": 1, "event_id": EID,
        "ts": "2026-12-04T00:00:00Z", "event_type": etype,
        "entity_id": entity or ENTITY_FOR.get(etype, ART),
        "author": "test-agent", "evidence": "read", "payload": payload,
    }


class TestAllEventPayloads(unittest.TestCase):
    def test_taxonomy_is_26(self):
        self.assertEqual(len(PAYLOADS), 26)

    def test_valid_payloads_pass(self):
        for etype, payload in PAYLOADS.items():
            with self.subTest(event_type=etype):
                self.assertEqual(V.validate_event(event(etype, payload)), [])

    def test_missing_required_key_fails(self):
        for etype, payload in PAYLOADS.items():
            if not payload or etype == "project_card_update":
                continue  # project_card_update is all-optional by design
            key = sorted(payload)[0]
            bad = {k: v for k, v in payload.items() if k != key}
            with self.subTest(event_type=etype, dropped=key):
                self.assertNotEqual(V.validate_event(event(etype, bad)), [])

    def test_project_card_update_bad_enum_fails(self):
        ev = event("project_card_update", {"scan_permission": "sometimes"},
                   entity=PRJ)
        self.assertNotEqual(V.validate_event(ev), [])

    def test_wrong_type_fails(self):
        ev = event("create", {**PAYLOADS["create"], "size": "three"})
        self.assertNotEqual(V.validate_event(ev), [])

    def test_additional_property_fails(self):
        ev = event("pin", {"reason": "x", "bogus": 1})
        self.assertNotEqual(V.validate_event(ev), [])

    def test_unknown_event_type_fails(self):
        ev = event("future_op", {})
        self.assertNotEqual(V.validate_event(ev), [])

    def test_unknown_schema_version_fails(self):
        ev = event("pin", {"reason": "x"})
        ev["schema_version"] = 2
        self.assertNotEqual(V.validate_event(ev), [])


class TestRemoteVerifySuccessOnly(unittest.TestCase):
    def test_verified_false_fails(self):
        ev = event("remote_verify",
                   {**PAYLOADS["remote_verify"], "verified": False})
        self.assertNotEqual(V.validate_event(ev), [])

    def test_null_remote_sha256_fails(self):
        ev = event("remote_verify",
                   {**PAYLOADS["remote_verify"], "remote_sha256": None})
        self.assertNotEqual(V.validate_event(ev), [])

    def test_valid_remote_verify_passes(self):
        self.assertEqual(
            V.validate_event(event("remote_verify",
                                   PAYLOADS["remote_verify"])), [])


class TestEnvelopeRules(unittest.TestCase):
    def test_single_item_envelope_is_artifact(self):
        ev = event("transition_prepare", PAYLOADS["transition_prepare"],
                   entity=ART)
        self.assertEqual(V.validate_event(ev), [])
        bad = event("transition_prepare", PAYLOADS["transition_prepare"],
                    entity="sys_journal")
        self.assertNotEqual(V.validate_event(bad), [])

    def test_multi_item_envelope_is_sys_journal(self):
        payload = copy.deepcopy(PAYLOADS["transition_prepare"])
        payload["items"].append({
            "entity_id": "art_fedcba9876543210", "source_path": "/x/zone/b",
            "source_sha256": H, "archive_member": "b.bin"})
        ok = event("transition_prepare", payload, entity="sys_journal")
        self.assertEqual(V.validate_event(ok), [])
        bad = event("transition_prepare", payload, entity=ART)
        self.assertNotEqual(V.validate_event(bad), [])


class TestOtherSchemas(unittest.TestCase):
    def test_policy_schema(self):
        from refimpl.core import DEFAULT_POLICY
        schema = V.load_schema("policy.schema.json")
        self.assertEqual(V.validate(DEFAULT_POLICY, schema), [])
        bad = dict(DEFAULT_POLICY)
        bad["status"] = "MAYBE"
        self.assertNotEqual(V.validate(bad, schema), [])
        bad2 = dict(DEFAULT_POLICY)
        del bad2["wave"]
        self.assertNotEqual(V.validate(bad2, schema), [])

    def test_dry_run_schema(self):
        schema = V.load_schema("dry-run.schema.json")
        doc = {"dry_run_id": "DR-1", "created_ts": "2026-12-04T00:00:00Z",
               "expires_ts": "2026-12-05T00:00:00Z", "policy_sha256": H,
               "consumed": False,
               "candidates": [{"entity_id": ART, "path": "/x/zone/a",
                               "evaluated_event_id": EID,
                               "expected_source_sha256": H,
                               "expected_size": 3, "current_tier": "Hot",
                               "proposed_action": "Warm", "bytes": 3,
                               "blockers": []}]}
        self.assertEqual(V.validate(doc, schema), [])
        doc["candidates"][0]["current_tier"] = "Lukewarm"
        self.assertNotEqual(V.validate(doc, schema), [])

    def test_manifest_and_sidecar_schemas(self):
        manifest = {"schema_version": 1, "archive_id": "a.zip",
                    "tier": "Warm", "created_ts": "2026-12-04T00:00:00Z",
                    "dry_run_id": "DR-1",
                    "tool": {"name": "zipfile", "version": "stdlib",
                             "args": []},
                    "entries": [{"entity_id": ART, "archive_member": "a.bin",
                                 "original_path": "/x/zone/a", "size": 3,
                                 "sha256": H}]}
        self.assertEqual(
            V.validate(manifest, V.load_schema("manifest.schema.json")), [])
        ref = {"rel_path": f"sidecars/{EID}.json", "sha256": H}
        self.assertEqual(
            V.validate(ref, V.load_schema("sidecar.schema.json")), [])
        ref_bad = {"rel_path": "elsewhere/x.json", "sha256": H}
        self.assertNotEqual(
            V.validate(ref_bad, V.load_schema("sidecar.schema.json")), [])


class TestSidecarSubstitutionRoundTrip(unittest.TestCase):
    def test_oversized_payload_goes_to_sidecar_and_resolves(self):
        lib, zone, _tmp = make_library(self, seed=7)
        policy = lib.policy()
        policy["max_event_bytes"] = 400
        import json
        with open(lib.policy_path, "w") as fh:
            json.dump(policy, fh, indent=1, sort_keys=True)
        # policy changed after approval; appends do not check approval
        # identity, only size -- this exercises the sidecar path.
        path = add_artifact(lib, zone, "big.txt", b"x" * 10,
                            "art_00000000000000aa")
        long_summary = "s" * 190
        ev = lib.append_event("update", "art_00000000000000aa", {
            "path": path, "new_path": None, "size": 10,
            "sha256": "c" * 64, "hash_status": "baseline_recorded",
            "summary": long_summary, "summary_evidence": "content_read"})
        self.assertIn("sidecar", ev["payload"])
        ref = ev["payload"]["sidecar"]
        self.assertTrue(os.path.exists(os.path.join(lib.home,
                                                    ref["rel_path"])))
        ref_errors = V.validate(ref, V.load_schema("sidecar.schema.json"))
        self.assertEqual(ref_errors, [])
        state = lib.rebuild()
        rec = state["records"]["art_00000000000000aa"]
        self.assertEqual(rec["summary"], long_summary)
        self.assertEqual(state["malformed"], [])


if __name__ == "__main__":
    unittest.main()
