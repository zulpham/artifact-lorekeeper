"""G2 — replay determinism and fail-closed replay (priority 2)."""

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from refimpl.core import BlockedError, dump_compact, sha256_bytes  # noqa: E402
from tests.helpers import (  # noqa: E402
    FIXED_NOW, add_artifact, journal_events, make_library)

ART1 = "art_0000000000000001"
ART2 = "art_0000000000000002"
PRJ1 = "prj_0000000000000001"


def _read(path):
    with open(path, "rb") as fh:
        return fh.read()


def _append_raw(lib, line_bytes):
    with open(lib.journal_path, "ab") as fh:
        fh.write(line_bytes + b"\n")


def _raw_event(**kw):
    base = {"schema_version": 1, "event_id": "20261204T010000Z-" + "c" * 32,
            "ts": "2026-12-04T01:00:00Z", "event_type": "pin",
            "entity_id": ART1, "author": "test-agent", "evidence": "read",
            "payload": {"reason": "x"}}
    base.update(kw)
    return dump_compact(base).encode("utf-8")


def build_rich_library(test):
    lib, zone, _tmp = make_library(test, seed=99)
    add_artifact(lib, zone, "a.txt", b"alpha", ART1)
    add_artifact(lib, zone, "b.txt", b"beta-content", ART2)
    lib.append_event("access", ART1, {"reason": "user_read",
                                      "sha256_at_read": None})
    lib.append_event("pin", ART2, {"reason": "keep"})
    lib.append_event("refs_update", ART1, {"add": [ART2], "remove": []})
    lib.append_event("project_register", PRJ1, {
        "name": "proj", "root": os.path.join(_tmp, "proj"),
        "git_protected": False, "scan_permission": "ask_each_time",
        "stack": [{"name": "python", "version": None,
                   "evidence": "filename_inferred"}],
        "features": [{"capability": "pay", "pattern": "gw",
                      "evidence": "filename_inferred",
                      "files": [{"rel_path": "a.py", "sha256": None}]}]})
    os.makedirs(os.path.join(_tmp, "proj"), exist_ok=True)
    lib.rebuild(now=FIXED_NOW)
    return lib


class TestDeterminism(unittest.TestCase):
    def test_repeated_rebuilds_byte_identical(self):
        lib = build_rich_library(self)
        snapshots = []
        for _ in range(3):
            lib.rebuild(now=FIXED_NOW)
            snapshots.append((_read(lib.catalog_path),
                              _read(lib.malformed_path)))
        self.assertEqual(snapshots[0], snapshots[1])
        self.assertEqual(snapshots[1], snapshots[2])

    def test_card_json_byte_identical(self):
        lib = build_rich_library(self)
        records = lib.read_catalog_records()
        card_path = os.path.join(records[PRJ1]["path_or_root"],
                                 ".artifact-lorekeeper", "card.json")
        first = _read(card_path)
        lib.rebuild(now=FIXED_NOW)
        self.assertEqual(first, _read(card_path))

    def test_checkpoint_replay_matches_full_replay(self):
        lib = build_rich_library(self)
        lib.write_checkpoint()
        add_artifact(lib, lib.policy()["managed_zone"], "c.txt", b"gamma",
                     "art_0000000000000003")
        state_cp = lib.rebuild(now=FIXED_NOW)
        self.assertTrue(state_cp["checkpoint_used"])
        via_checkpoint = _read(lib.catalog_path)
        # Force the full-replay path: remove the snapshot file.
        snap = [e for e in journal_events(lib)
                if e["event_type"] == "checkpoint"][-1]
        os.remove(os.path.join(lib.home, snap["payload"]["snapshot_path"]))
        state_full = lib.rebuild(now=FIXED_NOW)
        self.assertFalse(state_full["checkpoint_used"])
        self.assertEqual(via_checkpoint, _read(lib.catalog_path))


class TestFailClosed(unittest.TestCase):
    def test_unknown_event_type_before_checkpoint_fails_closed(self):
        lib = build_rich_library(self)
        _append_raw(lib, _raw_event(event_type="future_op", payload={}))
        lib.write_checkpoint()  # checkpoint sits AFTER the unknown line
        state = lib.rebuild(now=FIXED_NOW)
        self.assertTrue(state["incomplete"])
        self.assertEqual(state["unsupported_at"], 9)  # the raw line's index
        meta = json.loads(_read(lib.catalog_path).splitlines()[0])
        self.assertEqual(meta["catalog_status"],
                         "incomplete_unsupported_schema")
        # ...and the unknown line is NOT in the malformed report.
        self.assertNotIn(b"future_op", _read(lib.malformed_path))
        with self.assertRaises(BlockedError):
            lib.append_event("pin", ART1, {"reason": "x"})

    def test_unknown_event_type_after_checkpoint_fails_closed(self):
        lib = build_rich_library(self)
        lib.write_checkpoint()
        _append_raw(lib, _raw_event(event_type="future_op", payload={}))
        state = lib.rebuild(now=FIXED_NOW)
        self.assertTrue(state["incomplete"])
        self.assertEqual(state["unsupported_at"], 10)

    def test_unknown_schema_version_fails_closed_not_malformed(self):
        lib = build_rich_library(self)
        _append_raw(lib, _raw_event(schema_version=2))
        state = lib.rebuild(now=FIXED_NOW)
        self.assertTrue(state["incomplete"])
        self.assertEqual(_read(lib.malformed_path), b"")

    def test_malformed_line_reported_once_and_stable(self):
        lib = build_rich_library(self)
        _append_raw(lib, b"{not json at all")
        lib.rebuild(now=FIXED_NOW)
        first = _read(lib.malformed_path)
        lib.rebuild(now=FIXED_NOW)
        self.assertEqual(first, _read(lib.malformed_path))
        records = [json.loads(l) for l in first.splitlines() if l]
        self.assertEqual(len(records), 1)
        rec = records[0]
        self.assertEqual(rec["reason"], "unparseable")
        self.assertEqual(rec["raw_sha256"],
                         sha256_bytes(b"{not json at all"))
        self.assertEqual(rec["journal_line_number"], 9)


class TestSidecarFailures(unittest.TestCase):
    def _library_with_sidecar_event(self):
        lib, zone, _tmp = make_library(self, seed=5)
        policy = lib.policy()
        policy["max_event_bytes"] = 400
        with open(lib.policy_path, "w") as fh:
            json.dump(policy, fh, indent=1, sort_keys=True)
        path = add_artifact(lib, zone, "big.txt", b"x" * 10,
                            "art_00000000000000aa")
        ev = lib.append_event("update", "art_00000000000000aa", {
            "path": path, "new_path": None, "size": 10,
            "sha256": "c" * 64, "hash_status": "baseline_recorded",
            "summary": "s" * 190, "summary_evidence": "content_read"})
        return lib, ev["payload"]["sidecar"]

    def test_missing_sidecar_marks_entity_suspect(self):
        lib, ref = self._library_with_sidecar_event()
        os.remove(os.path.join(lib.home, ref["rel_path"]))
        state = lib.rebuild(now=FIXED_NOW)
        rec = state["records"]["art_00000000000000aa"]
        self.assertEqual(rec["trust_state"], "suspect")
        reasons = [m["reason"] for m in state["malformed"]]
        self.assertIn("sidecar_missing", reasons)

    def test_corrupt_sidecar_marks_entity_suspect(self):
        lib, ref = self._library_with_sidecar_event()
        with open(os.path.join(lib.home, ref["rel_path"]), "ab") as fh:
            fh.write(b"tamper")
        state = lib.rebuild(now=FIXED_NOW)
        rec = state["records"]["art_00000000000000aa"]
        self.assertEqual(rec["trust_state"], "suspect")
        reasons = [m["reason"] for m in state["malformed"]]
        self.assertIn("sidecar_checksum_mismatch", reasons)


class TestSupersedeDerivations(unittest.TestCase):
    def test_supersede_corrects_payload(self):
        lib, zone, _tmp = make_library(self, seed=3)
        path = add_artifact(lib, zone, "a.txt", b"alpha", ART1)
        create_ev = [e for e in journal_events(lib)
                     if e["event_type"] == "create"][0]
        lib.append_event("supersede", ART1, {
            "supersedes_event_id": create_ev["event_id"],
            "corrected_payload": {
                "path": path, "size": 5,
                "sha256": create_ev["payload"]["sha256"],
                "hash_status": "baseline_recorded",
                "summary": "corrected summary",
                "summary_evidence": "content_read", "refs": [],
                "legacy": False}})
        state = lib.rebuild(now=FIXED_NOW)
        self.assertEqual(state["records"][ART1]["summary"],
                         "corrected summary")
        self.assertEqual(state["records"][ART1]["trust_state"], "ok")

    def test_supersede_fork_derives_suspect(self):
        lib, zone, _tmp = make_library(self, seed=3)
        path = add_artifact(lib, zone, "a.txt", b"alpha", ART1)
        create_ev = [e for e in journal_events(lib)
                     if e["event_type"] == "create"][0]
        payload = {"path": path, "size": 5,
                   "sha256": create_ev["payload"]["sha256"],
                   "hash_status": "baseline_recorded", "summary": "v2",
                   "summary_evidence": "content_read", "refs": [],
                   "legacy": False}
        for _ in range(2):
            lib.append_event("supersede", ART1, {
                "supersedes_event_id": create_ev["event_id"],
                "corrected_payload": payload})
        state = lib.rebuild(now=FIXED_NOW)
        self.assertEqual(state["records"][ART1]["trust_state"], "suspect")

    def test_dangling_supersede_derives_suspect(self):
        lib, zone, _tmp = make_library(self, seed=3)
        add_artifact(lib, zone, "a.txt", b"alpha", ART1)
        lib.append_event("supersede", ART1, {
            "supersedes_event_id": "20260101T000000Z-" + "d" * 32,
            "corrected_payload": {"reason": "nothing"}})
        state = lib.rebuild(now=FIXED_NOW)
        self.assertEqual(state["records"][ART1]["trust_state"], "suspect")


if __name__ == "__main__":
    unittest.main()
