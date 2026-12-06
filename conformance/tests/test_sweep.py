"""Sweep tests: pk-000413 section 5.7 (five mandatory scenarios) plus the
origin schema sync (Task A).

Style follows the existing groups: deterministic fixtures (seeded RNG
via make_library), a small fixed stability interval so the suite stays
fast, and journal/catalog assertions rather than wall-clock timing.
The staged-write test grows the file through the ``on_first_size_read``
seam instead of racing a thread, so it is deterministic.
"""

import json
import os
import shutil
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from refimpl import sweep as S  # noqa: E402
from refimpl.core import Library, sha256_file  # noqa: E402
from schemas import validate as V  # noqa: E402
from tests.helpers import (  # noqa: E402
    FIXED_NOW, add_artifact, journal_events, make_library,
    resolved_events)

H = "a" * 64
ART = "art_0123456789abcdef"
INTERVAL = 0.02


def _create_payload(origin=None, legacy=False):
    payload = {"path": "/x/zone/a", "size": 3, "sha256": H,
               "hash_status": "baseline_recorded", "summary": "s",
               "summary_evidence": "content_read", "refs": [],
               "legacy": legacy}
    if origin is not None:
        payload["origin"] = origin
    return payload


def _event(payload):
    return {"schema_version": 1,
            "event_id": "20261204T000000Z-" + "b" * 32,
            "ts": "2026-12-04T00:00:00Z", "event_type": "create",
            "entity_id": ART, "author": "test-agent", "evidence": "read",
            "payload": payload}


def _creates_for(lib, path):
    return [e for e in resolved_events(lib)
            if e["event_type"] == "create"
            and (e.get("payload") or {}).get("path") == path]


def _run_threads(fns):
    barrier = threading.Barrier(len(fns))
    results = [None] * len(fns)

    def wrap(i, fn):
        barrier.wait()
        try:
            results[i] = ("ok", fn())
        except Exception as exc:  # noqa: BLE001 - recorded for assertions
            results[i] = ("err", exc)

    threads = [threading.Thread(target=wrap, args=(i, fn))
               for i, fn in enumerate(fns)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)
    return results


class TestOriginSchemaSync(unittest.TestCase):
    """Task A: `origin` accepted with enum born|swept|legacy.

    Semantics decided from SKILL.md: `origin` is OPTIONAL on `create`
    (the replay-precedence rule states the default for an absent
    origin: absent -> born, legacy:true -> legacy). Requiring it would
    contradict that rule and invalidate every pre-existing create
    event, which omits it. The fail-closed rule is therefore about an
    INVALID origin value, never about an omitted one.
    """

    def test_origin_enum_accepted(self):
        for origin in ("born", "swept", "legacy"):
            with self.subTest(origin=origin):
                self.assertEqual(
                    V.validate_event(_event(_create_payload(origin))), [])

    def test_origin_invalid_value_rejected(self):
        ev = _event(_create_payload("teleported"))
        self.assertNotEqual(V.validate_event(ev), [])

    def test_origin_absent_still_valid(self):
        # The default rule (absent -> born) only makes sense if an
        # absent origin validates.
        self.assertEqual(V.validate_event(_event(_create_payload())), [])

    def test_replay_origin_defaults(self):
        lib, zone, _tmp = make_library(self, seed=21)
        p_born = add_artifact(lib, zone, "born.txt", b"b",
                              "art_00000000000000b1")
        p_leg = add_artifact(lib, zone, "legacy.txt", b"l",
                            "art_00000000000000b2", legacy=True)
        p_swept = os.path.join(zone, "swept.txt")
        with open(p_swept, "wb") as fh:
            fh.write(b"s")
        lib.append_event("create", "art_00000000000000b3", {
            "path": p_swept, "size": 1, "sha256": sha256_file(p_swept),
            "hash_status": "baseline_recorded", "summary": "swept.txt",
            "summary_evidence": "filename_inferred", "refs": [],
            "legacy": False, "origin": "swept"})
        lib.rebuild()
        records = lib.read_catalog_records()
        self.assertEqual(records["art_00000000000000b1"]["origin"], "born")
        self.assertEqual(records["art_00000000000000b2"]["origin"], "legacy")
        self.assertEqual(records["art_00000000000000b3"]["origin"], "swept")

    def test_catalog_record_with_origin_validates(self):
        lib, zone, _tmp = make_library(self, seed=22)
        add_artifact(lib, zone, "a.txt", b"a", "art_00000000000000c1")
        S.run_sweep(lib, now=FIXED_NOW, stability_interval=INTERVAL)
        schema = V.load_schema("catalog.schema.json")
        for rec in lib.read_catalog_records().values():
            with self.subTest(entity_id=rec["entity_id"]):
                self.assertEqual(V.validate(rec, schema), [])

    def test_invalid_origin_append_fails_closed(self):
        lib, zone, _tmp = make_library(self, seed=23)
        path = os.path.join(zone, "bad-origin.txt")
        with open(path, "wb") as fh:
            fh.write(b"data")
        with self.assertRaises(ValueError):
            lib.append_event("create", "art_00000000000000d1", {
                "path": path, "size": 4, "sha256": sha256_file(path),
                "hash_status": "baseline_recorded", "summary": "bad",
                "summary_evidence": "content_read", "refs": [],
                "legacy": False, "origin": "teleported"})
        # Nothing was journaled for the rejected append ...
        self.assertEqual(_creates_for(lib, path), [])
        # ... and the sweep repairs it only with an explicit origin,
        # never by retrying with origin omitted.
        report = S.run_sweep(lib, now=FIXED_NOW, stability_interval=INTERVAL)
        self.assertEqual(len(report["created"]), 1)
        creates = _creates_for(lib, path)
        self.assertEqual(len(creates), 1)
        self.assertEqual(creates[0]["payload"]["origin"], "swept")

    def test_supersede_of_swept_create_keeps_origin(self):
        # F1 (Libero round 2): a supersede whose corrected_payload
        # omits origin must not drop a swept create back to "born"
        # (SKILL.md:75 -- the corrected_payload carries the target's
        # origin verbatim whenever the target carries one; the
        # replay default applies only when origin is absent from
        # every version of the create).
        lib, zone, _tmp = make_library(self, seed=24)
        path = os.path.join(zone, "swept-note.txt")
        with open(path, "wb") as fh:
            fh.write(b"swept note")
        S.run_sweep(lib, now=FIXED_NOW, stability_interval=INTERVAL)
        creates = _creates_for(lib, path)
        self.assertEqual(len(creates), 1)
        create_ev = creates[0]
        self.assertEqual(create_ev["payload"]["origin"], "swept")
        entity_id = create_ev["entity_id"]
        corrected = dict(create_ev["payload"])
        corrected.pop("origin")
        corrected["summary"] = "corrected summary"
        lib.append_event("supersede", entity_id, {
            "supersedes_event_id": create_ev["event_id"],
            "corrected_payload": corrected})
        lib.rebuild(now=FIXED_NOW)
        rec = lib.read_catalog_records()[entity_id]
        self.assertEqual(rec["origin"], "swept")
        # The sweep's effective-event mirror carries it too, so a
        # later sweep still sees a swept entry.
        effective = [e for e in S._effective_events(lib)
                     if e["event_id"] == create_ev["event_id"]]
        self.assertEqual(len(effective), 1)
        self.assertEqual(effective[0]["payload"]["origin"], "swept")
        S.run_sweep(lib, now=FIXED_NOW, stability_interval=INTERVAL)
        self.assertEqual(
            lib.read_catalog_records()[entity_id]["origin"], "swept")


class TestSweepScenarios(unittest.TestCase):
    """pk-000413 section 5.7, scenarios (i)-(v)."""

    def test_session_start_sweep_catches_orphan(self):
        # (i) File born while the skill was not invoked.
        lib, zone, _tmp = make_library(self, seed=31)
        path = os.path.join(zone, "orphan-note.txt")
        content = b"the quick brown fox jumps over the lazy dog"
        with open(path, "wb") as fh:
            fh.write(content)
        report = S.session_start(lib, now=FIXED_NOW, stability_interval=INTERVAL)
        self.assertTrue(report["ran"])
        self.assertEqual(report["trigger_orphans"], 1)
        self.assertEqual(report["unswept_orphan_backlog"], 0)
        creates = _creates_for(lib, path)
        self.assertEqual(len(creates), 1)
        pay = creates[0]["payload"]
        self.assertEqual(pay["origin"], "swept")
        self.assertFalse(pay["legacy"])
        self.assertEqual(pay["sha256"], sha256_file(path))
        self.assertEqual(pay["hash_status"], "baseline_recorded")
        # Summary comes from the filename, never from reading content.
        self.assertEqual(pay["summary"], "orphan-note.txt")
        self.assertEqual(pay["summary_evidence"], "filename_inferred")
        rec = lib.read_catalog_records()[creates[0]["entity_id"]]
        self.assertEqual(rec["origin"], "swept")
        self.assertEqual(rec["trust_state"], "ok")

    def test_presearch_sweep_prevents_false_not_present(self):
        # (ii) Discovery over an unregistered file must not answer
        # "not present": the pre-search sweep runs first.
        lib, zone, _tmp = make_library(self, seed=32)
        path = os.path.join(zone, "needle-report.txt")
        with open(path, "wb") as fh:
            fh.write(b"needle")
        self.assertEqual(_creates_for(lib, path), [])
        result = S.discover(lib, "needle-report",
                            now=FIXED_NOW, stability_interval=INTERVAL)
        self.assertTrue(result["coverage"].startswith("Coverage:"))
        self.assertEqual(len(result["sweep"]["created"]), 1)
        found = [r for r in result["matches"]
                 if r["path_or_root"] == path]
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["origin"], "swept")

    def test_staged_write_then_drift_refresh(self):
        # (iii) Staged write with pauses: never registered half-written;
        # growth after sweeping refreshes the entry (exactly one
        # update, hash_status baseline_recorded) without ever flagging
        # the entry suspect or corrupt.
        lib, zone, _tmp = make_library(self, seed=33)
        path = os.path.join(zone, "growing.txt")
        with open(path, "wb") as fh:
            fh.write(b"part-one-")
        grown = []

        def grow_mid_interval(_p, _size):
            if not grown:
                grown.append(True)
                with open(path, "ab") as fh:
                    fh.write(b"part-two-")

        report1 = S.run_sweep(lib, now=FIXED_NOW, stability_interval=INTERVAL,
                              on_first_size_read=grow_mid_interval)
        self.assertIn(path, report1["skipped_unstable"])
        self.assertEqual(_creates_for(lib, path), [])
        self.assertEqual(lib.read_catalog_records(), {})
        # Finish the file, then sweep: now stable, registered whole.
        with open(path, "ab") as fh:
            fh.write(b"part-three")
        report2 = S.run_sweep(lib, now=FIXED_NOW, stability_interval=INTERVAL)
        self.assertEqual(len(report2["created"]), 1)
        creates = _creates_for(lib, path)
        self.assertEqual(len(creates), 1)
        entity_id = creates[0]["entity_id"]
        self.assertEqual(creates[0]["payload"]["sha256"],
                         sha256_file(path))
        # Growth after sweeping: drift refresh, exactly one update.
        with open(path, "ab") as fh:
            fh.write(b"-tail")
        final_sha = sha256_file(path)
        final_size = os.path.getsize(path)
        report3 = S.run_sweep(lib, now=FIXED_NOW, stability_interval=INTERVAL)
        self.assertEqual(len(report3["updated"]), 1)
        self.assertEqual(report3["suspect"], [])
        updates = [e for e in resolved_events(lib)
                   if e["event_type"] == "update"
                   and e["entity_id"] == entity_id]
        self.assertEqual(len(updates), 1)
        pay = updates[0]["payload"]
        self.assertEqual(pay["path"], path)
        self.assertEqual(pay["size"], final_size)
        self.assertEqual(pay["sha256"], final_sha)
        self.assertEqual(pay["hash_status"], "baseline_recorded")
        self.assertIsNone(pay["new_path"])  # schema-required, spec silent
        self.assertEqual(
            [e for e in journal_events(lib)
             if e["event_type"] == "audit_suspect"], [])
        rec = lib.read_catalog_records()[entity_id]
        self.assertEqual(rec["trust_state"], "ok")
        self.assertEqual(rec["hash_status"], "baseline_recorded")
        self.assertEqual(rec["sha256"], final_sha)

    def test_overlapping_sweeps_no_duplicates(self):
        # (iv) Two sweeps overlapping under the library lock: zero
        # duplicate journal entries.
        lib, zone, _tmp = make_library(self, seed=34)
        path = os.path.join(zone, "raced.txt")
        with open(path, "wb") as fh:
            fh.write(b"race")
        results = _run_threads([
            lambda: S.run_sweep(lib, now=FIXED_NOW, stability_interval=INTERVAL),
            lambda: S.run_sweep(lib, now=FIXED_NOW, stability_interval=INTERVAL),
        ])
        for tag, _val in results:
            self.assertEqual(tag, "ok")
        self.assertEqual(len(_creates_for(lib, path)), 1)
        records = [r for r in lib.read_catalog_records().values()
                   if r["path_or_root"] == path]
        self.assertEqual(len(records), 1)
        event_ids = [e["event_id"] for e in journal_events(lib)]
        self.assertEqual(len(event_ids), len(set(event_ids)))

    def test_deleted_file_leaves_no_ghost(self):
        # (v) File deleted between two sweeps: no ghost entry -- the
        # existing missing-file path flags it suspect (excluded from
        # answers); the sweep never tombstones or deletes it.
        lib, zone, _tmp = make_library(self, seed=35)
        path = add_artifact(lib, zone, "victim.txt", b"victim",
                            "art_00000000000000e1")
        self.assertEqual(len(S.discover(
            lib, "victim", now=FIXED_NOW,
            stability_interval=INTERVAL)["matches"]), 1)
        os.remove(path)
        report = S.run_sweep(lib, now=FIXED_NOW, stability_interval=INTERVAL)
        self.assertEqual(len(report["suspect"]), 1)
        self.assertEqual(
            [e for e in journal_events(lib)
             if e["event_type"] == "tombstone"], [])
        suspects = [e for e in resolved_events(lib)
                    if e["event_type"] == "audit_suspect"]
        self.assertEqual(len(suspects), 1)
        self.assertEqual(suspects[0]["payload"]["reason"], "missing_file")
        self.assertEqual(suspects[0]["entity_id"],
                         "art_00000000000000e1")
        rec = lib.read_catalog_records()["art_00000000000000e1"]
        self.assertEqual(rec["trust_state"], "suspect")
        self.assertEqual(
            S.discover(lib, "victim",
                       now=FIXED_NOW, stability_interval=INTERVAL)["matches"], [])


class TestSweepEdges(unittest.TestCase):
    def test_second_sweep_is_idempotent(self):
        lib, zone, _tmp = make_library(self, seed=41)
        path = os.path.join(zone, "once.txt")
        with open(path, "wb") as fh:
            fh.write(b"once")
        first = S.run_sweep(lib, now=FIXED_NOW, stability_interval=INTERVAL)
        second = S.run_sweep(lib, now=FIXED_NOW, stability_interval=INTERVAL)
        self.assertEqual(len(first["created"]), 1)
        self.assertEqual(second["created"], [])
        self.assertEqual(second["updated"], [])
        self.assertEqual(len(_creates_for(lib, path)), 1)

    def test_sweep_requires_active_policy(self):
        tmp = tempfile.mkdtemp(prefix="sweep-inactive-")
        self.addCleanup(shutil.rmtree, tmp, True)
        home = os.path.join(tmp, "lib")
        zone = os.path.join(tmp, "zone")
        os.makedirs(zone)
        lib = Library(home, seed=42)
        lib.initialize(zone)  # policy stays INACTIVE: no approval
        with open(os.path.join(zone, "x.txt"), "wb") as fh:
            fh.write(b"x")
        report = S.run_sweep(lib, now=FIXED_NOW, stability_interval=INTERVAL)
        self.assertFalse(report["ran"])
        self.assertEqual(report["reason"], "policy_not_active")
        self.assertEqual(
            [e for e in journal_events(lib)
             if e["event_type"] == "create"], [])

    def test_oversized_orphan_recorded_without_hash(self):
        lib, zone, _tmp = make_library(self, seed=43)
        policy = lib.policy()
        policy["hash_cap_bytes"] = 10
        with open(lib.policy_path, "w") as fh:
            json.dump(policy, fh, indent=1, sort_keys=True)
        path = os.path.join(zone, "big.bin")
        with open(path, "wb") as fh:
            fh.write(b"x" * 20)
        S.run_sweep(lib, now=FIXED_NOW, stability_interval=INTERVAL)
        creates = _creates_for(lib, path)
        self.assertEqual(len(creates), 1)
        self.assertIsNone(creates[0]["payload"]["sha256"])
        self.assertEqual(creates[0]["payload"]["hash_status"], "oversized")
        self.assertEqual(creates[0]["payload"]["origin"], "swept")

    def test_staging_directory_never_cataloged(self):
        lib, zone, _tmp = make_library(self, seed=44)
        staging = os.path.join(
            zone, ".artifact-lorekeeper-staging-deadbeef")
        os.makedirs(staging)
        inner = os.path.join(staging, "inner.txt")
        with open(inner, "wb") as fh:
            fh.write(b"staging")
        normal = os.path.join(zone, "normal.txt")
        with open(normal, "wb") as fh:
            fh.write(b"normal")
        report = S.run_sweep(lib, now=FIXED_NOW, stability_interval=INTERVAL)
        self.assertEqual(len(report["created"]), 1)
        self.assertEqual(_creates_for(lib, inner), [])
        self.assertEqual(len(_creates_for(lib, normal)), 1)

    def test_intake_backlog_files_are_not_swept(self):
        lib, zone, _tmp = make_library(self, seed=45)
        lib.append_event("intake_backlog", "sys_journal", {
            "root": zone, "unprocessed_count": 3, "reason": "wave cap"})
        lib.rebuild()
        path = os.path.join(zone, "backlogged.txt")
        with open(path, "wb") as fh:
            fh.write(b"wait")
        report = S.run_sweep(lib, now=FIXED_NOW, stability_interval=INTERVAL)
        self.assertIn(path, report["intake_deferred"])
        self.assertEqual(_creates_for(lib, path), [])
        self.assertEqual(report["created"], [])
        self.assertGreaterEqual(report["unswept_orphan_backlog"], 1)

    def test_time_budget_truncation_reports_partial(self):
        # F2 (Libero round 2): a scan cut short by max_seconds must
        # report partial coverage even when the unscanned tail is
        # empty -- directories never visited are in neither `found`
        # nor the tail, so `partial` must not rest on the tail alone
        # (spec item 1: hitting scan_limits makes coverage partial
        # and partial coverage is reported).
        lib, zone, _tmp = make_library(self, seed=46)
        for name in ("a.txt", "b.txt", "c.txt", "d.txt", "e.txt"):
            with open(os.path.join(zone, name), "wb") as fh:
                fh.write(b"x")
        policy = lib.policy()
        policy["scan_limits"]["max_seconds"] = 0
        with open(lib.policy_path, "w") as fh:
            json.dump(policy, fh, indent=1, sort_keys=True)
        report = S.run_sweep(lib, now=FIXED_NOW,
                             stability_interval=INTERVAL)
        self.assertTrue(report["partial"])
        self.assertEqual(report["unscanned_tail"], [])
        # Only the first file was reached before the budget expired.
        self.assertEqual(report["scanned"], 1)
        self.assertEqual(len(report["created"]), 1)


if __name__ == "__main__":
    unittest.main()
