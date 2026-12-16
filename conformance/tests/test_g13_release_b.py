"""G13 — Release B audit and repair (pk-000415 rows B1-B5).

Drives the CLI as a real subprocess, exactly as an agent host
would. Transition fixtures (prepare/commit) are planted with the
in-process core because the transition commands themselves are
Release C; the recovery command under test is always the CLI.
Crash fixtures follow the G8 pattern: test-build gate, pipe
announcement, SIGKILL, then classification against the matrix's
five-class taxonomy and a recovery re-run with no manual journal
editing.
"""

import hashlib
import json
import os
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from refimpl import Library  # noqa: E402
from refimpl.core import sha256_file  # noqa: E402
from tests.helpers import add_artifact, journal_events, make_library  # noqa: E402

REPO_ROOT = os.path.dirname(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))))
LAUNCHER = os.path.join(REPO_ROOT, "scripts", "artifact-lorekeeper")
ART1 = "art_0000000000000001"
ART2 = "art_0000000000000002"
PRJ1 = "prj_0000000000000001"
PRJ2 = "prj_0000000000000002"


def _sha(data):
    return hashlib.sha256(data).hexdigest()


class ReleaseBCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="lorekeeper-g13-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.home = os.path.join(self.tmp, "lib")
        self.zone = os.path.join(self.tmp, "zone")
        os.makedirs(self.zone)

    def run_cli(self, *argv, home=None):
        proc = subprocess.run(
            [sys.executable, LAUNCHER, "--home", home or self.home,
             *argv], capture_output=True, text=True)
        try:
            env = json.loads(proc.stdout)
        except ValueError:
            self.fail(f"CLI did not emit a JSON envelope: rc="
                      f"{proc.returncode} stdout={proc.stdout!r} "
                      f"stderr={proc.stderr!r}")
        return proc.returncode, env

    def init_active(self):
        rc, env = self.run_cli("init", "--zone", self.zone)
        self.assertEqual(env["result"], "completed", env)
        rc, env = self.run_cli("policy", "approve")
        self.assertEqual(env["result"], "completed", env)

    def write_zone(self, name, data):
        path = os.path.join(self.zone, name)
        with open(path, "wb") as fh:
            fh.write(data)
        return path

    def register(self, name, data, entity):
        path = self.write_zone(name, data)
        rc, env = self.run_cli(
            "artifact", "register", path, "--summary", name,
            "--summary-evidence", "content_read",
            "--entity-id", entity)
        self.assertEqual(env["result"], "completed", env)
        return path

    def catalog_records(self, home=None):
        records = {}
        with open(os.path.join(home or self.home, "catalog.jsonl"),
                  encoding="utf-8") as fh:
            for line in fh:
                obj = json.loads(line)
                if "entity_id" in obj:
                    records[obj["entity_id"]] = obj
        return records

    def events(self, home=None):
        out = []
        with open(os.path.join(home or self.home, "journal.jsonl"),
                  encoding="utf-8") as fh:
            for line in fh:
                try:
                    out.append(json.loads(line))
                except ValueError:
                    continue
        return out

    def start_kill(self, argv, failpoint, timeout=60):
        r, w = os.pipe()
        os.set_inheritable(w, True)
        env = dict(os.environ)
        env["ARTIFACT_LOREKEEPER_TEST_BUILD"] = "1"
        env["LOREKEEPER_FAILPOINT"] = failpoint
        env["LOREKEEPER_FAILPOINT_FD"] = str(w)
        proc = subprocess.Popen(
            [sys.executable, LAUNCHER, "--home", self.home, *argv],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=env, pass_fds=(w,))
        os.close(w)
        try:
            ready, _, _ = select.select([r], [], [], timeout)
            if not ready:
                proc.kill()
                out, err = proc.communicate()
                raise AssertionError(
                    f"failpoint {failpoint} never announced; "
                    f"stdout={out!r} stderr={err!r}")
            buf = b""
            while not buf.endswith(b"\n"):
                chunk = os.read(r, 4096)
                if not chunk:
                    break
                buf += chunk
            announced = buf.decode("utf-8", "replace").strip()
            self.assertEqual(announced, failpoint)
            proc.send_signal(signal.SIGKILL)
            proc.wait()
            proc.stdout.close()
            proc.stderr.close()
        finally:
            os.close(r)


class TestAudit(ReleaseBCase):
    def test_audit_clean_library(self):
        self.init_active()
        self.register("a.txt", b"alpha", ART1)
        self.register("b.txt", b"beta", ART2)
        before = len(self.events())
        rc, env = self.run_cli("audit")
        self.assertEqual(rc, 0)
        self.assertEqual(env["result"], "completed", env)
        self.assertEqual(env["checked"], 2)
        self.assertEqual(env["verified"], 2)
        self.assertEqual(env["mismatched"], 0)
        self.assertEqual(env["newly_suspect"], [])
        self.assertEqual(env["unverified_percent"], 0.0)
        self.assertEqual(env["events"], [])
        self.assertEqual(len(self.events()), before)
        with open(env["report_path"], encoding="utf-8") as fh:
            report = json.load(fh)
        self.assertEqual(
            [f["outcome"] for f in report["findings"]],
            ["verified", "verified"])

    def test_audit_tampered_file(self):
        self.init_active()
        path = self.register("a.txt", b"alpha", ART1)
        self.register("b.txt", b"beta", ART2)
        with open(path, "wb") as fh:
            fh.write(b"tampered")
        rc, env = self.run_cli("audit")
        self.assertEqual(env["result"], "completed", env)
        self.assertEqual(env["checked"], 2)
        self.assertEqual(env["verified"], 1)
        self.assertEqual(env["mismatched"], 1)
        self.assertEqual(env["newly_suspect"], [ART1])
        self.assertEqual(env["unverified_percent"], 50.0)
        kinds = [ev["event_type"] for ev in self.events()
                 if ev["event_id"] in env["events"]]
        self.assertEqual(kinds, ["checksum_backfill", "audit_suspect"])
        rec = self.catalog_records()[ART1]
        self.assertEqual(rec["trust_state"], "suspect")
        self.assertEqual(rec["hash_status"], "mismatched")
        with open(env["report_path"], encoding="utf-8") as fh:
            report = json.load(fh)
        outcomes = {f["entity_id"]: f["outcome"]
                    for f in report["findings"]}
        self.assertEqual(outcomes[ART1], "mismatched")
        self.assertEqual(outcomes[ART2], "verified")

    def test_audit_missing_file(self):
        self.init_active()
        path = self.register("a.txt", b"alpha", ART1)
        os.remove(path)
        rc, env = self.run_cli("audit")
        self.assertEqual(env["result"], "completed", env)
        self.assertEqual(env["newly_suspect"], [ART1])
        # Missing is distinguished from mismatched in the envelope.
        self.assertEqual(env["missing"], 1)
        self.assertEqual(env["mismatched"], 0)
        suspect = [ev for ev in self.events()
                   if ev["event_type"] == "audit_suspect"]
        self.assertEqual(len(suspect), 1)
        self.assertEqual(suspect[0]["payload"]["reason"],
                         "missing_file")
        self.assertIsNone(suspect[0]["payload"]["observed_sha256"])
        rec = self.catalog_records()[ART1]
        self.assertEqual(rec["trust_state"], "suspect")
        self.assertEqual(rec["hash_status"], "mismatched")

    def test_audit_idempotent_rerun(self):
        self.init_active()
        path = self.register("a.txt", b"alpha", ART1)
        with open(path, "wb") as fh:
            fh.write(b"tampered")
        rc, env = self.run_cli("audit")
        self.assertEqual(env["newly_suspect"], [ART1])
        before = len(self.events())
        rc, env = self.run_cli("audit")
        self.assertEqual(env["result"], "completed", env)
        self.assertEqual(env["newly_suspect"], [])
        self.assertEqual(env["already_suspect"], [ART1])
        self.assertEqual(env["events"], [])
        self.assertEqual(len(self.events()), before)

    def test_audit_no_access_events_no_file_modification(self):
        self.init_active()
        path1 = self.register("a.txt", b"alpha", ART1)
        path2 = self.register("b.txt", b"beta", ART2)
        with open(path1, "wb") as fh:
            fh.write(b"tampered")
        stamps = {p: (os.stat(p).st_mtime_ns, sha256_file(p))
                  for p in (path1, path2)}
        rc, env = self.run_cli("audit")
        self.assertEqual(env["newly_suspect"], [ART1])
        for p, (mtime, sha) in stamps.items():
            self.assertEqual(os.stat(p).st_mtime_ns, mtime)
            self.assertEqual(sha256_file(p), sha)
        self.assertNotIn(
            "access", [ev["event_type"] for ev in self.events()])


class TestSuspectClear(ReleaseBCase):
    def setUp(self):
        super().setUp()
        self.init_active()
        self.path = self.register("a.txt", b"alpha", ART1)
        with open(self.path, "wb") as fh:
            fh.write(b"tampered")
        rc, env = self.run_cli("audit")
        self.assertEqual(env["newly_suspect"], [ART1])

    def clear(self, expected, *extra):
        return self.run_cli(
            "suspect", "clear", ART1,
            "--resolution-reason", "file restored from backup",
            "--approved-by", "operator",
            "--expected-sha256", expected, *extra)

    def test_clear_after_restoring_file(self):
        with open(self.path, "wb") as fh:
            fh.write(b"alpha")
        rc, env = self.clear(_sha(b"alpha"))
        self.assertEqual(rc, 0)
        self.assertEqual(env["result"], "completed", env)
        self.assertEqual(env["new_hash_status"], "baseline_recorded")
        # Restoring the original hash needs no flag and raises no
        # new-baseline risk; the pre-suspect baseline is surfaced.
        self.assertEqual(env["previous_baseline_sha256"],
                         _sha(b"alpha"))
        self.assertEqual(env["risks"], [])
        rec = self.catalog_records()[ART1]
        self.assertEqual(rec["trust_state"], "ok")
        self.assertEqual(rec["hash_status"], "baseline_recorded")
        self.assertEqual(rec["sha256"], _sha(b"alpha"))

    def test_clear_refused_without_confirmation_flags(self):
        rc, env = self.run_cli("suspect", "clear", ART1)
        self.assertEqual(rc, 2)
        self.assertEqual(env["result"], "blocked")
        self.assertEqual(
            self.catalog_records()[ART1]["trust_state"], "suspect")

    def test_clear_new_baseline_requires_explicit_flag(self):
        # Libero probe 4: blessing the tampered bytes as the new
        # baseline must not be silent. The catalog sha is already
        # the tampered hash (B1 backfill); the comparison baseline
        # comes from journal history.
        self.assertEqual(self.catalog_records()[ART1]["sha256"],
                         _sha(b"tampered"))
        before = len(self.events())
        rc, env = self.clear(_sha(b"tampered"))
        self.assertEqual(rc, 2)
        self.assertEqual(env["result"], "blocked")
        self.assertEqual(env["previous_baseline_sha256"],
                         _sha(b"alpha"))
        self.assertTrue(any("new_baseline" in r
                            for r in env["risks"]), env)
        self.assertEqual(len(self.events()), before)
        self.assertEqual(
            self.catalog_records()[ART1]["trust_state"], "suspect")
        # With the explicit flag it completes, and the envelope
        # still names the previous baseline and the risk.
        rc, env = self.clear(_sha(b"tampered"),
                             "--accept-new-baseline")
        self.assertEqual(rc, 0)
        self.assertEqual(env["result"], "completed", env)
        self.assertEqual(env["previous_baseline_sha256"],
                         _sha(b"alpha"))
        self.assertTrue(any("new_baseline_accepted" in r
                            for r in env["risks"]), env)
        rec = self.catalog_records()[ART1]
        self.assertEqual(rec["trust_state"], "ok")
        self.assertEqual(rec["sha256"], _sha(b"tampered"))

    def test_clear_still_mismatched_not_cleared(self):
        before = len(self.events())
        rc, env = self.clear(_sha(b"alpha"))
        self.assertEqual(rc, 2)
        self.assertEqual(env["result"], "blocked")
        self.assertEqual(env["observed_sha256"], _sha(b"tampered"))
        self.assertEqual(env["expected_sha256"], _sha(b"alpha"))
        self.assertEqual(len(self.events()), before)
        self.assertEqual(
            self.catalog_records()[ART1]["trust_state"], "suspect")


class TestRepairSupersede(ReleaseBCase):
    def setUp(self):
        super().setUp()
        self.init_active()
        self.register("a.txt", b"alpha", ART1)
        self.register("b.txt", b"beta", ART2)
        self.create_ev = next(
            ev for ev in self.events()
            if ev["event_type"] == "create"
            and ev["entity_id"] == ART1)

    def test_supersede_corrected_payload_wins(self):
        corrected = dict(self.create_ev["payload"])
        corrected["summary"] = "corrected summary"
        rc, env = self.run_cli(
            "repair", "supersede", ART1,
            "--supersedes-event-id", self.create_ev["event_id"],
            "--corrected-payload", json.dumps(corrected))
        self.assertEqual(rc, 0)
        self.assertEqual(env["result"], "completed", env)
        self.assertEqual(env["supersedes_event_id"],
                         self.create_ev["event_id"])
        rec = self.catalog_records()[ART1]
        self.assertEqual(rec["summary"], "corrected summary")
        self.assertEqual(rec["origin"], "born")

    def test_supersede_bad_payload_message_has_no_schema_noise(self):
        rc, env = self.run_cli(
            "repair", "supersede", ART1,
            "--supersedes-event-id", self.create_ev["event_id"],
            "--corrected-payload", json.dumps({"bogus": 1}))
        self.assertEqual(rc, 2)
        self.assertEqual(env["result"], "blocked")
        self.assertNotIn("oneOf", " ".join(env["risks"]))
        self.assertIn("not a valid create payload",
                      " ".join(env["risks"]))

    def test_supersede_unknown_target_refused(self):
        rc, env = self.run_cli(
            "repair", "supersede", ART1,
            "--supersedes-event-id",
            "20260101T000000Z-" + "0" * 32,
            "--corrected-payload", json.dumps(
                self.create_ev["payload"]))
        self.assertEqual(rc, 2)
        self.assertEqual(env["result"], "blocked")

    def test_supersede_wrong_entity_refused(self):
        rc, env = self.run_cli(
            "repair", "supersede", ART2,
            "--supersedes-event-id", self.create_ev["event_id"],
            "--corrected-payload", json.dumps(
                self.create_ev["payload"]))
        self.assertEqual(rc, 2)
        self.assertEqual(env["result"], "blocked")

    def test_supersede_fork_refused(self):
        corrected = dict(self.create_ev["payload"])
        corrected["summary"] = "first correction"
        rc, env = self.run_cli(
            "repair", "supersede", ART1,
            "--supersedes-event-id", self.create_ev["event_id"],
            "--corrected-payload", json.dumps(corrected))
        self.assertEqual(env["result"], "completed", env)
        corrected["summary"] = "second correction"
        rc, env = self.run_cli(
            "repair", "supersede", ART1,
            "--supersedes-event-id", self.create_ev["event_id"],
            "--corrected-payload", json.dumps(corrected))
        self.assertEqual(rc, 2)
        self.assertEqual(env["result"], "blocked")
        self.assertEqual(self.catalog_records()[ART1]["summary"],
                         "first correction")


class TestRecoverTransitions(ReleaseBCase):
    """Fixtures planted via the core; recovery always via the CLI."""

    def make_lib(self):
        lib, zone, tmp = make_library(self, seed=4242)
        self.home = lib.home
        return lib, zone, tmp

    def plant_prepare(self, lib, drid, entity, source_path,
                      temp_path, final_path):
        lib.append_event("transition_prepare", entity, {
            "dry_run_id": drid,
            "items": [{"entity_id": entity,
                       "source_path": source_path,
                       "source_sha256": sha256_file(source_path),
                       "archive_member": f"{entity}.bin"}],
            "temp_archive_path": temp_path,
            "final_archive_path": final_path,
            "manifest_sha256": _sha(b"manifest"),
            "tool": {"name": "tar+xz", "version": "1",
                     "args": []}})
        lib.rebuild()

    def plant_commit(self, lib, drid, entity, source_path,
                     archive_path, source_sha=None,
                     from_tier="Hot", to_tier="Warm"):
        lib.append_event("transition_commit", entity, {
            "dry_run_id": drid, "from_tier": from_tier,
            "to_tier": to_tier, "archive_path": archive_path,
            "archive_sha256": sha256_file(archive_path)
            if os.path.exists(archive_path) else _sha(b"archive"),
            "items": [{"entity_id": entity,
                       "source_sha256": source_sha
                       or sha256_file(source_path),
                       "original_path": source_path}]})
        lib.rebuild()

    def test_unpaired_prepare_orphan_archive_deleted(self):
        lib, zone, tmp = self.make_lib()
        path = add_artifact(lib, zone, "a.txt", b"alpha", ART1)
        temp_path = os.path.join(tmp, "temp.tar")
        final_path = os.path.join(tmp, "final.tar")
        for p in (temp_path, final_path):
            with open(p, "wb") as fh:
                fh.write(b"archive-bytes")
        self.plant_prepare(lib, "DR-1", ART1, path,
                           temp_path, final_path)
        rc, env = self.run_cli("recover", "transitions")
        self.assertEqual(rc, 0)
        self.assertEqual(env["result"], "completed", env)
        self.assertFalse(os.path.exists(temp_path))
        self.assertFalse(os.path.exists(final_path))
        self.assertTrue(os.path.exists(path))
        fails = [ev for ev in journal_events(lib)
                 if ev["event_type"] == "transition_fail"]
        self.assertEqual(len(fails), 1)
        self.assertEqual(fails[0]["payload"]["phase"], "recovery")
        self.assertEqual(env["recovered"], [{
            "entity_id": ART1,
            "intermediate_state": "prepare_without_commit",
            "classification": "RECOVERABLE_AUTOMATICALLY"}])
        self.assertEqual(env["conflicts"], [])
        # Idempotent: a second run appends nothing.
        before = len(journal_events(lib))
        rc, env = self.run_cli("recover", "transitions")
        self.assertEqual(env["recovered"], [])
        self.assertEqual(len(journal_events(lib)), before)

    def test_prepare_archive_referenced_by_commit_kept(self):
        lib, zone, tmp = self.make_lib()
        path1 = add_artifact(lib, zone, "a.txt", b"alpha", ART1)
        path2 = add_artifact(lib, zone, "b.txt", b"beta", ART2)
        shared = os.path.join(tmp, "shared.tar")
        with open(shared, "wb") as fh:
            fh.write(b"committed-archive")
        # DR-2 committed an archive at the very path DR-1's unpaired
        # prepare names as its final path: not an orphan.
        self.plant_commit(lib, "DR-2", ART2, path2, shared)
        self.plant_prepare(lib, "DR-1", ART1, path1,
                           os.path.join(tmp, "temp.tar"), shared)
        rc, env = self.run_cli("recover", "transitions")
        self.assertEqual(env["result"], "completed", env)
        self.assertTrue(os.path.exists(shared))
        fails = [ev for ev in journal_events(lib)
                 if ev["event_type"] == "transition_fail"
                 and ev["payload"]["dry_run_id"] == "DR-1"]
        self.assertEqual(len(fails), 1)

    def test_commit_without_source_removed_matching(self):
        lib, zone, tmp = self.make_lib()
        path = add_artifact(lib, zone, "a.txt", b"alpha", ART1)
        archive = os.path.join(tmp, "warm.tar")
        with open(archive, "wb") as fh:
            fh.write(b"archive-bytes")
        self.plant_commit(lib, "DR-1", ART1, path, archive)
        rc, env = self.run_cli("recover", "transitions")
        self.assertEqual(rc, 0)
        self.assertEqual(env["result"], "completed", env)
        self.assertFalse(os.path.exists(path))
        self.assertTrue(os.path.exists(archive))
        removed = [ev for ev in journal_events(lib)
                   if ev["event_type"] == "transition_source_removed"]
        self.assertEqual(len(removed), 1)
        self.assertEqual(removed[0]["payload"]["removed_paths"],
                         [path])
        self.assertEqual(env["recovered"], [{
            "entity_id": ART1,
            "intermediate_state": "commit_without_source_removed",
            "classification": "RECOVERABLE_AUTOMATICALLY"}])
        rec = self.catalog_records()[ART1]
        self.assertTrue(rec["source_removed"])
        # Idempotent: matched by archive+items, never re-appended.
        before = len(journal_events(lib))
        rc, env = self.run_cli("recover", "transitions")
        self.assertEqual(env["recovered"], [])
        self.assertEqual(len(journal_events(lib)), before)

    def test_commit_changed_source_not_deleted_conflict(self):
        lib, zone, tmp = self.make_lib()
        path = add_artifact(lib, zone, "a.txt", b"alpha", ART1)
        archive = os.path.join(tmp, "warm.tar")
        with open(archive, "wb") as fh:
            fh.write(b"archive-bytes")
        self.plant_commit(lib, "DR-1", ART1, path, archive)
        with open(path, "wb") as fh:
            fh.write(b"changed-after-commit")
        rc, env = self.run_cli("recover", "transitions")
        self.assertEqual(env["result"], "partial", env)
        self.assertTrue(os.path.exists(path))
        self.assertEqual(len(env["conflicts"]), 1)
        self.assertEqual(env["conflicts"][0]["entity_id"], ART1)
        self.assertEqual(env["conflicts"][0]["classification"],
                         "BLOCKED_REQUIRES_OPERATOR")
        kinds = [ev["event_type"] for ev in journal_events(lib)]
        self.assertIn("audit_suspect", kinds)
        self.assertIn("transition_fail", kinds)
        self.assertNotIn("transition_source_removed", kinds)
        rec = self.catalog_records()[ART1]
        self.assertEqual(rec["trust_state"], "suspect")
        self.assertFalse(rec["source_removed"])
        # Re-run: conflict reported again, nothing new appended.
        before = len(journal_events(lib))
        rc, env = self.run_cli("recover", "transitions")
        self.assertEqual(env["result"], "partial", env)
        self.assertEqual(len(env["conflicts"]), 1)
        self.assertEqual(len(journal_events(lib)), before)
        # Operator restores the committed bytes: removal completes.
        with open(path, "wb") as fh:
            fh.write(b"alpha")
        rc, env = self.run_cli("recover", "transitions")
        self.assertEqual(env["result"], "completed", env)
        self.assertFalse(os.path.exists(path))

    def test_prepare_temp_path_equals_source_conflict_intact(self):
        # Libero probe 1: a prepare naming the artifact's own
        # source file as its temp archive must not delete it.
        lib, zone, tmp = self.make_lib()
        path = add_artifact(lib, zone, "a.txt", b"alpha", ART1)
        final_path = os.path.join(tmp, "final.tar")
        with open(final_path, "wb") as fh:
            fh.write(b"archive-bytes")
        self.plant_prepare(lib, "DR-1", ART1, path,
                           path, final_path)
        rc, env = self.run_cli("recover", "transitions")
        self.assertEqual(env["result"], "partial", env)
        self.assertEqual(len(env["conflicts"]), 1)
        self.assertEqual(env["conflicts"][0]["entity_id"], ART1)
        self.assertEqual(env["conflicts"][0]["classification"],
                         "BLOCKED_REQUIRES_OPERATOR")
        # Nothing deleted for that prepare: source and final both
        # intact, and no transition_fail closes the prepare.
        self.assertTrue(os.path.exists(path))
        with open(path, "rb") as fh:
            self.assertEqual(fh.read(), b"alpha")
        self.assertTrue(os.path.exists(final_path))
        self.assertNotIn(
            "transition_fail",
            [ev["event_type"] for ev in journal_events(lib)])
        # Re-run reports the same conflict, appends nothing.
        before = len(journal_events(lib))
        rc, env = self.run_cli("recover", "transitions")
        self.assertEqual(env["result"], "partial", env)
        self.assertEqual(len(env["conflicts"]), 1)
        self.assertEqual(len(journal_events(lib)), before)
        self.assertTrue(os.path.exists(path))

    def test_commit_original_path_equals_archive_conflict(self):
        # Same guard on the commit side: original_path naming the
        # destination archive itself is never deleted.
        lib, zone, tmp = self.make_lib()
        path = add_artifact(lib, zone, "a.txt", b"alpha", ART1)
        self.plant_commit(lib, "DR-1", ART1, path, path)
        rc, env = self.run_cli("recover", "transitions")
        self.assertEqual(env["result"], "partial", env)
        self.assertEqual(len(env["conflicts"]), 1)
        self.assertEqual(env["conflicts"][0]["classification"],
                         "BLOCKED_REQUIRES_OPERATOR")
        self.assertTrue(os.path.exists(path))
        self.assertNotIn(
            "transition_source_removed",
            [ev["event_type"] for ev in journal_events(lib)])

    def plant_warm_to_cold(self, lib, zone, tmp):
        path = add_artifact(lib, zone, "a.txt", b"alpha", ART1)
        warm = os.path.join(tmp, "warm.zip")
        cold = os.path.join(tmp, "cold.tar.xz")
        with open(warm, "wb") as fh:
            fh.write(b"warm-archive-bytes")
        with open(cold, "wb") as fh:
            fh.write(b"cold-archive-bytes")
        # Prepare names the warm archive as the source; commit
        # carries the artifact's original path and content hash.
        self.plant_prepare(lib, "DR-WC", ART1, warm,
                           cold + ".tmp", cold)
        self.plant_commit(lib, "DR-WC", ART1, path, cold,
                          source_sha=_sha(b"alpha"),
                          from_tier="Warm", to_tier="Cold")
        os.remove(path)  # source file went in the Hot->Warm step
        return path, warm, cold

    def test_warm_to_cold_source_archive_verified_and_deleted(self):
        # Libero probe 2: Warm->Cold commit without source_removed
        # must verify and delete the warm source archive, never
        # append a false removed_paths: [].
        lib, zone, tmp = self.make_lib()
        path, warm, cold = self.plant_warm_to_cold(lib, zone, tmp)
        rc, env = self.run_cli("recover", "transitions")
        self.assertEqual(rc, 0)
        self.assertEqual(env["result"], "completed", env)
        self.assertFalse(os.path.exists(warm))
        self.assertTrue(os.path.exists(cold))
        removed = [ev for ev in journal_events(lib)
                   if ev["event_type"] == "transition_source_removed"]
        self.assertEqual(len(removed), 1)
        self.assertEqual(removed[0]["payload"]["removed_paths"],
                         [warm])
        rec = self.catalog_records()[ART1]
        self.assertTrue(rec["source_removed"])
        # Idempotent.
        before = len(journal_events(lib))
        rc, env = self.run_cli("recover", "transitions")
        self.assertEqual(env["recovered"], [])
        self.assertEqual(len(journal_events(lib)), before)

    def test_warm_to_cold_changed_source_archive_conflict(self):
        lib, zone, tmp = self.make_lib()
        path, warm, cold = self.plant_warm_to_cold(lib, zone, tmp)
        with open(warm, "wb") as fh:
            fh.write(b"warm-archive-TAMPERED")
        rc, env = self.run_cli("recover", "transitions")
        self.assertEqual(env["result"], "partial", env)
        self.assertEqual(len(env["conflicts"]), 1)
        self.assertEqual(env["conflicts"][0]["entity_id"], ART1)
        self.assertEqual(env["conflicts"][0]["classification"],
                         "BLOCKED_REQUIRES_OPERATOR")
        # Nothing deleted, no source_removed, no audit_suspect:
        # the committed cold archive is not impeached.
        self.assertTrue(os.path.exists(warm))
        self.assertTrue(os.path.exists(cold))
        kinds = [ev["event_type"] for ev in journal_events(lib)]
        self.assertNotIn("transition_source_removed", kinds)
        self.assertNotIn("audit_suspect", kinds)
        self.assertFalse(self.catalog_records()[ART1]
                         ["source_removed"])
        # Re-run: same conflict, nothing new appended; restoring
        # the prepared bytes completes the removal.
        before = len(journal_events(lib))
        rc, env = self.run_cli("recover", "transitions")
        self.assertEqual(env["result"], "partial", env)
        self.assertEqual(len(journal_events(lib)), before)
        with open(warm, "wb") as fh:
            fh.write(b"warm-archive-bytes")
        rc, env = self.run_cli("recover", "transitions")
        self.assertEqual(env["result"], "completed", env)
        self.assertFalse(os.path.exists(warm))

    def test_suspect_dead_end_exit_via_archive_basis(self):
        # Libero probe 5: changed committed source -> conflict +
        # suspect; operator restores -> recovery completes and
        # deletes the source; trust must still have an exit.
        lib, zone, tmp = self.make_lib()
        path = add_artifact(lib, zone, "a.txt", b"alpha", ART1)
        archive = os.path.join(tmp, "warm.tar")
        with open(archive, "wb") as fh:
            fh.write(b"archive-bytes")
        self.plant_commit(lib, "DR-1", ART1, path, archive)
        with open(path, "wb") as fh:
            fh.write(b"changed-after-commit")
        rc, env = self.run_cli("recover", "transitions")
        self.assertEqual(env["result"], "partial", env)
        self.assertEqual(self.catalog_records()[ART1]
                         ["trust_state"], "suspect")
        with open(path, "wb") as fh:
            fh.write(b"alpha")
        rc, env = self.run_cli("recover", "transitions")
        self.assertEqual(env["result"], "completed", env)
        self.assertFalse(os.path.exists(path))
        rec = self.catalog_records()[ART1]
        self.assertTrue(rec["source_removed"])
        self.assertEqual(rec["trust_state"], "suspect")
        # The exit: clear against the commit's source_sha256 with
        # the archive present. No --accept-new-baseline needed:
        # the verified hash IS the pre-suspect baseline.
        rc, env = self.run_cli(
            "suspect", "clear", ART1,
            "--resolution-reason", "restored committed bytes; "
                                   "recovery completed",
            "--approved-by", "operator",
            "--expected-sha256", _sha(b"alpha"))
        self.assertEqual(rc, 0)
        self.assertEqual(env["result"], "completed", env)
        self.assertEqual(env["verification_basis"],
                         "transition_archive")
        self.assertEqual(env["previous_baseline_sha256"],
                         _sha(b"alpha"))
        rec = self.catalog_records()[ART1]
        self.assertEqual(rec["trust_state"], "ok")
        self.assertEqual(rec["sha256"], _sha(b"alpha"))
        clear_ev = [ev for ev in journal_events(lib)
                    if ev["event_type"] == "suspect_clear"][-1]
        self.assertIn("verification basis",
                      clear_ev["payload"]["resolution_reason"])
        self.assertIsNone(clear_ev["payload"]["new_size"])


class TestProjectReproject(ReleaseBCase):
    def register_project(self, name, entity, git=False):
        root = os.path.join(self.tmp, name)
        os.makedirs(root)
        if git:
            subprocess.run(["git", "init", "-q", root], check=True)
        argv = ["project", "register", root, "--entity-id", entity]
        if not git:
            argv.append("--non-git-acknowledged")
        rc, env = self.run_cli(*argv)
        self.assertEqual(env["result"], "completed", env)
        return root

    def card_path(self, root):
        return os.path.join(root, ".artifact-lorekeeper", "card.json")

    def test_reproject_refreshes_deleted_and_stale_cards(self):
        self.init_active()
        root1 = self.register_project("proj1", PRJ1)
        root2 = self.register_project("proj2", PRJ2)
        os.remove(self.card_path(root1))
        with open(self.card_path(root2), "w", encoding="utf-8") as fh:
            json.dump({"entity_id": PRJ2, "name": "stale"}, fh)
        rc, env = self.run_cli("project", "reproject")
        self.assertEqual(rc, 0)
        self.assertEqual(env["result"], "completed", env)
        self.assertEqual(sorted(env["refreshed"]), [PRJ1, PRJ2])
        self.assertEqual(env["projection_debt"], [])
        for root, entity in ((root1, PRJ1), (root2, PRJ2)):
            with open(self.card_path(root), encoding="utf-8") as fh:
                card = json.load(fh)
            self.assertEqual(card["entity_id"], entity)
            self.assertNotEqual(card.get("name"), "stale")
        # Second run: everything up to date, nothing refreshed.
        rc, env = self.run_cli("project", "reproject")
        self.assertEqual(env["refreshed"], [])
        self.assertEqual(sorted(env["up_to_date"]), [PRJ1, PRJ2])

    def test_reproject_debt_for_unreachable_project(self):
        self.init_active()
        root1 = self.register_project("proj1", PRJ1)
        root2 = self.register_project("proj2", PRJ2)
        os.remove(self.card_path(root1))
        shutil.rmtree(root2)
        rc, env = self.run_cli("project", "reproject")
        self.assertEqual(rc, 0)
        self.assertEqual(env["result"], "completed", env)
        self.assertEqual(env["refreshed"], [PRJ1])
        self.assertEqual(env["projection_debt"],
                         [{"project": PRJ2,
                           "reason": "root_unavailable"}])
        self.assertTrue(os.path.exists(self.card_path(root1)))

    def test_reproject_git_appears_after_non_git_registration(self):
        # Libero probe 3: registered non-Git (git_protected false),
        # then .git appears. The recorded flag must not waive the
        # exclusion re-verification.
        self.init_active()
        root = self.register_project("proj1", PRJ1)
        rec = self.catalog_records()[PRJ1]
        self.assertFalse(rec["git_protected"])
        os.remove(self.card_path(root))
        subprocess.run(["git", "init", "-q", root], check=True)
        rc, env = self.run_cli("project", "reproject")
        self.assertEqual(env["result"], "completed", env)
        self.assertEqual(env["refreshed"], [])
        self.assertEqual(env["projection_debt"],
                         [{"project": PRJ1,
                           "reason": "protection_unverifiable"}])
        self.assertFalse(os.path.exists(self.card_path(root)))

    def test_reproject_refuses_unprotected_git_shard(self):
        self.init_active()
        root = self.register_project("proj1", PRJ1, git=True)
        os.remove(self.card_path(root))
        exclude = os.path.join(root, ".git", "info", "exclude")
        with open(exclude, "w", encoding="utf-8") as fh:
            fh.write("# exclusion removed by the operator\n")
        rc, env = self.run_cli("project", "reproject")
        self.assertEqual(env["result"], "completed", env)
        self.assertEqual(env["refreshed"], [])
        self.assertEqual(env["projection_debt"],
                         [{"project": PRJ1,
                           "reason": "protection_unverifiable"}])
        self.assertFalse(os.path.exists(self.card_path(root)))


class TestCapabilityGates(ReleaseBCase):
    def test_audit_on_later_releases_still_refused(self):
        self.init_active()
        rc, env = self.run_cli("status")
        caps = env["capabilities"]
        self.assertTrue(caps["audit"])
        self.assertTrue(caps["catalog"])
        self.assertTrue(caps["project_index"])
        # Release C turned warm/cold on; Release D turned
        # frozen/deletion on, completing the D6 ladder
        # (policy preconditions still apply per operation).
        self.assertTrue(caps["warm_transition"])
        self.assertTrue(caps["cold_transition"])
        self.assertTrue(caps["frozen_transition"])
        self.assertTrue(caps["deletion"])
        rc, env = self.run_cli("audit")
        self.assertEqual(env["result"], "completed", env)


class TestReleaseBCrashFixtures(ReleaseBCase):
    def test_audit_between_entities_recoverable(self):
        self.init_active()
        path1 = self.register("a.txt", b"alpha", ART1)
        self.register("b.txt", b"beta", ART2)
        with open(path1, "wb") as fh:
            fh.write(b"tampered")
        self.start_kill(["audit"], "audit.between_entities")
        # First entity's findings are durable; no report, no rebuild
        # yet -- RECOVERABLE_AUTOMATICALLY per pk-000415 B1.
        kinds = [ev["event_type"] for ev in self.events()]
        self.assertIn("audit_suspect", kinds)
        reports = os.listdir(os.path.join(self.home, "reports"))
        self.assertEqual(
            [n for n in reports if n.startswith("audit-")], [])
        rc, env = self.run_cli("audit")
        self.assertEqual(env["result"], "completed", env)
        self.assertEqual(env["already_suspect"], [ART1])
        self.assertEqual(env["newly_suspect"], [])
        self.assertEqual(env["verified"], 1)
        rec = self.catalog_records()[ART1]
        self.assertEqual(rec["trust_state"], "suspect")

    def test_recover_during_orphan_archive_delete_recoverable(self):
        lib, zone, tmp = make_library(self, seed=777)
        self.home = lib.home
        path = add_artifact(lib, zone, "a.txt", b"alpha", ART1)
        final_path = os.path.join(tmp, "final.tar")
        with open(final_path, "wb") as fh:
            fh.write(b"archive-bytes")
        lib.append_event("transition_prepare", ART1, {
            "dry_run_id": "DR-1",
            "items": [{"entity_id": ART1, "source_path": path,
                       "source_sha256": sha256_file(path),
                       "archive_member": f"{ART1}.bin"}],
            "temp_archive_path": os.path.join(tmp, "temp.tar"),
            "final_archive_path": final_path,
            "manifest_sha256": _sha(b"manifest"),
            "tool": {"name": "tar+xz", "version": "1",
                     "args": []}})
        lib.rebuild()
        self.start_kill(["recover", "transitions"],
                        "recover.during_orphan_archive_delete")
        # Archive deletion is durable, the closing transition_fail
        # is not -- RECOVERABLE_AUTOMATICALLY per pk-000415 B4:
        # deletion is idempotent against the commit-reference check.
        self.assertFalse(os.path.exists(final_path))
        self.assertNotIn(
            "transition_fail",
            [ev["event_type"] for ev in journal_events(lib)])
        rc, env = self.run_cli("recover", "transitions")
        self.assertEqual(env["result"], "completed", env)
        self.assertEqual(env["recovered"][0]["classification"],
                         "RECOVERABLE_AUTOMATICALLY")
        fails = [ev for ev in journal_events(lib)
                 if ev["event_type"] == "transition_fail"]
        self.assertEqual(len(fails), 1)

    def test_reproject_between_projects_recoverable(self):
        self.init_active()
        roots = {}
        for name, entity in (("proj1", PRJ1), ("proj2", PRJ2)):
            root = os.path.join(self.tmp, name)
            os.makedirs(root)
            rc, env = self.run_cli(
                "project", "register", root, "--entity-id", entity,
                "--non-git-acknowledged")
            self.assertEqual(env["result"], "completed", env)
            os.remove(os.path.join(
                root, ".artifact-lorekeeper", "card.json"))
            roots[entity] = root
        self.start_kill(["project", "reproject"],
                        "reproject.between_projects")
        # First card healed, second still lagging; the catalog is
        # authoritative throughout -- RECOVERABLE_AUTOMATICALLY.
        self.assertTrue(os.path.exists(os.path.join(
            roots[PRJ1], ".artifact-lorekeeper", "card.json")))
        self.assertFalse(os.path.exists(os.path.join(
            roots[PRJ2], ".artifact-lorekeeper", "card.json")))
        rc, env = self.run_cli("project", "reproject")
        self.assertEqual(env["result"], "completed", env)
        self.assertEqual(env["refreshed"], [PRJ2])
        self.assertEqual(env["up_to_date"], [PRJ1])


if __name__ == "__main__":
    unittest.main()
