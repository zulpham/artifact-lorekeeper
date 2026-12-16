"""G16 -- deferred rows A21-A23 (pk-000415): intake survey,
intake wave, checkpoint write.

Drives the CLI as a real subprocess, plus in-process replay
checks for checkpoint consumption equivalence. Covers survey
counts/trees/report atomicity with no journal append, the wave
floor in both branches and under the cap, legacy record shape,
exactly-one intake_backlog honesty, sweep precedence and its
clearing, crash fixtures at intake.between_waves and
checkpoint.after_snapshot_before_append, and hardened checkpoint
rejection (checksum, support scan, newer schema, missing
origin, supersede crossing the boundary), partial-wave backlog
honesty, ancestor clearing of descendant backlogs, nested-root
survey dedupe, checkpoint-write refusal of unusable checkpoints,
and doctor checkpoint usability/orphan reporting.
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
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))

from refimpl import Library  # noqa: E402
from refimpl.core import sha256_file  # noqa: E402

REPO_ROOT = os.path.dirname(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))))
LAUNCHER = os.path.join(REPO_ROOT, "scripts", "artifact-lorekeeper")
ART1 = "art_0000000000000001"
DAY = 86400


class IntakeCheckpointCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="lorekeeper-g16-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.home = os.path.join(self.tmp, "lib")
        self.zone = os.path.join(self.tmp, "zone")
        os.makedirs(self.zone)

    def init_library(self, wave=None, scan_limits=None,
                     approve=True):
        rc, env = self.run_cli("init", "--zone", self.zone)
        self.assertEqual(env["result"], "completed", env)
        if wave is not None or scan_limits is not None:
            policy_path = os.path.join(self.home, "policy.json")
            with open(policy_path, encoding="utf-8") as fh:
                policy = json.load(fh)
            if wave is not None:
                policy["wave"] = wave
            if scan_limits is not None:
                policy["scan_limits"].update(scan_limits)
            with open(policy_path, "w", encoding="utf-8") as fh:
                fh.write(json.dumps(policy, indent=1,
                                    sort_keys=True) + "\n")
        if approve:
            rc, env = self.run_cli("policy", "approve")
            self.assertEqual(env["result"], "completed", env)

    def run_cli(self, *argv, env_extra=None):
        env = dict(os.environ)
        if env_extra:
            env.update(env_extra)
        proc = subprocess.run(
            [sys.executable, LAUNCHER, "--home", self.home, *argv],
            capture_output=True, text=True, env=env)
        try:
            parsed = json.loads(proc.stdout)
        except ValueError:
            self.fail(f"CLI did not emit a JSON envelope: rc="
                      f"{proc.returncode} stdout={proc.stdout!r} "
                      f"stderr={proc.stderr!r}")
        return proc.returncode, parsed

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
            self.assertIn(failpoint.encode(), buf)
            proc.send_signal(signal.SIGKILL)
            proc.communicate()
        finally:
            os.close(r)

    def write_file(self, rel, data=b"x", age_days=0):
        path = os.path.join(self.zone, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(data)
        if age_days:
            when = time.time() - age_days * DAY
            os.utime(path, (when, when))
        return path

    def register(self, name, entity=ART1):
        path = self.write_file(name, b"registered")
        rc, env = self.run_cli(
            "artifact", "register", path, "--summary", name,
            "--summary-evidence", "content_read",
            "--entity-id", entity)
        self.assertEqual(env["result"], "completed", env)
        return path

    def events(self):
        out = []
        with open(os.path.join(self.home, "journal.jsonl"),
                  encoding="utf-8") as fh:
            for line in fh:
                try:
                    out.append(json.loads(line))
                except ValueError:
                    continue
        return out

    def journal_bytes(self):
        with open(os.path.join(self.home, "journal.jsonl"),
                  "rb") as fh:
            return fh.read()

    def catalog(self):
        records = {}
        with open(os.path.join(self.home, "catalog.jsonl"),
                  encoding="utf-8") as fh:
            for line in fh:
                obj = json.loads(line)
                if "entity_id" in obj:
                    records[obj["entity_id"]] = obj
        return records

    def creates(self):
        return [ev for ev in self.events()
                if ev["event_type"] == "create"]

    def backlogs(self):
        return [ev for ev in self.events()
                if ev["event_type"] == "intake_backlog"]

    def append_raw(self, obj):
        with open(os.path.join(self.home, "journal.jsonl"),
                  "ab") as fh:
            fh.write((json.dumps(obj) + "\n").encode("utf-8"))

    def doctor_checks(self):
        rc, env = self.run_cli("doctor")
        return {c["invariant"]: c for c in env["checks"]}


class TestSurvey(IntakeCheckpointCase):
    def test_survey_counts_trees_report_no_journal_append(self):
        self.init_library()
        self.write_file("hot.txt", b"aa", age_days=1)
        self.write_file("warm.md", b"bbb", age_days=40)
        self.write_file("sub/cold.txt", b"c", age_days=100)
        self.write_file("sub/frozen.bin", b"dddd", age_days=400)
        self.write_file("node_modules/pkg.js", b"x")
        proj = os.path.join(self.zone, "proj")
        os.makedirs(os.path.join(proj, ".git"))
        self.write_file("proj/code.py", b"print(1)")
        outside = os.path.join(self.tmp, "outside")
        os.makedirs(outside)
        os.symlink(outside, os.path.join(self.zone, "linkdir"))
        os.symlink(os.path.join(self.zone, "hot.txt"),
                   os.path.join(self.zone, "linkfile.txt"))
        before = self.journal_bytes()
        rc, env = self.run_cli("intake", "survey")
        self.assertEqual(rc, 0, env)
        self.assertEqual(env["result"], "read-only", env)
        counts = env["counts"]
        self.assertEqual(counts["total_files"], 5)
        self.assertEqual(counts["uncataloged_files"], 5)
        self.assertEqual(counts["per_age_band"],
                         {"hot": 2, "warm": 1, "cold": 1,
                          "frozen": 1})
        self.assertEqual(counts["per_type"][".txt"]["files"], 2)
        self.assertEqual(
            counts["per_folder"][os.path.join(self.zone, "sub")]
            ["files"], 2)
        reasons = {(os.path.basename(t["path"]), t["reason"])
                   for t in env["trees_not_entered"]}
        self.assertIn(("node_modules", "scan_exclusion"), reasons)
        self.assertIn(("linkdir", "symlink_not_followed"), reasons)
        self.assertIn(("linkfile.txt", "symlink_not_followed"),
                      reasons)
        project_like = {p["path"]: p
                        for p in env["project_like_trees"]}
        self.assertIn(proj, project_like)
        self.assertFalse(project_like[proj]["registered"])
        # Report written atomically, counts agree.
        with open(env["report_path"], encoding="utf-8") as fh:
            report = json.load(fh)
        self.assertEqual(report["counts"], counts)
        # No journal append, no access events, no registration.
        self.assertEqual(self.journal_bytes(), before)
        self.assertNotIn("access",
                         [ev["event_type"] for ev in self.events()])
        self.assertNotIn("project_register",
                         [ev["event_type"] for ev in self.events()])

    def test_survey_blocked_without_active_policy(self):
        self.init_library(approve=False)
        self.write_file("a.txt")
        rc, env = self.run_cli("intake", "survey")
        self.assertEqual(rc, 2, env)
        self.assertEqual(env["result"], "blocked", env)
        reports = os.path.join(self.home, "reports")
        self.assertEqual(os.listdir(reports), [])

    def test_survey_scan_limit_partial(self):
        self.init_library(scan_limits={"max_files": 2})
        for name in ("a.txt", "b.txt", "c.txt", "d.txt"):
            self.write_file(name)
        rc, env = self.run_cli("intake", "survey")
        self.assertEqual(env["result"], "partial", env)
        self.assertTrue(env["partial"])
        self.assertEqual(env["limit_hit"], "max_files")
        self.assertEqual(env["counts"]["total_files"], 2)
        self.assertTrue(any(
            t["reason"] == "scan_limit_max_files"
            for t in env["trees_not_entered"]))

    def test_survey_blocked_on_unsupported_journal(self):
        self.init_library()
        self.write_file("a.txt")
        self.append_raw({
            "schema_version": 1,
            "event_id": "20261216T000000Z-" + "0" * 32,
            "ts": "2026-12-16T00:00:00Z",
            "event_type": "future_op", "entity_id": "sys_journal",
            "author": "test", "evidence": "read", "payload": {}})
        rc, env = self.run_cli("intake", "survey")
        self.assertEqual(rc, 2, env)
        self.assertEqual(env["result"], "blocked", env)
        self.assertEqual(
            os.listdir(os.path.join(self.home, "reports")), [])

    def test_survey_nested_roots_child_first_counted_once(self):
        self.init_library()
        self.write_file("a.txt")
        self.write_file("sub/b.txt")
        sub = os.path.join(self.zone, "sub")
        rc, env = self.run_cli("intake", "survey", sub, self.zone)
        self.assertEqual(rc, 0, env)
        self.assertEqual(env["roots"],
                         [os.path.realpath(self.zone)])
        self.assertEqual(env["counts"]["total_files"], 2)
        self.assertEqual(env["counts"]["uncataloged_files"], 2)


class TestWave(IntakeCheckpointCase):
    def test_floor_recent_days_branch_and_legacy_shape(self):
        self.init_library(wave={"min_recent_days": 30,
                                "min_recent_count": 1,
                                "max_per_wave": 200})
        for name in ("r1.txt", "r2.txt", "r3.txt"):
            self.write_file(name, age_days=2)
        self.write_file("old1.txt", age_days=90)
        self.write_file("old2.txt", age_days=120)
        rc, env = self.run_cli("intake", "wave")
        self.assertEqual(env["result"], "partial", env)
        self.assertEqual(env["cataloged_count"], 3)
        self.assertEqual(env["backlog_count"], 2)
        self.assertEqual(env["floor"], 3)
        self.assertEqual(env["wave"], 1)
        backlogs = self.backlogs()
        self.assertEqual(len(backlogs), 1)
        self.assertEqual(backlogs[0]["payload"]
                         ["unprocessed_count"], 2)
        self.assertEqual(backlogs[0]["payload"]["root"],
                         os.path.realpath(self.zone))
        for ev in self.creates():
            pay = ev["payload"]
            self.assertEqual(
                set(pay),
                {"path", "size", "sha256", "hash_status",
                 "summary", "summary_evidence", "refs", "legacy",
                 "origin"})
            self.assertIsNone(pay["sha256"])
            self.assertEqual(pay["hash_status"],
                             "legacy_unverified")
            self.assertEqual(pay["summary_evidence"],
                             "filename_inferred")
            self.assertTrue(pay["legacy"])
            self.assertEqual(pay["origin"], "legacy")
            self.assertEqual(ev["evidence"], "inferred")
        records = self.catalog()
        self.assertEqual(len(records), 3)
        for rec in records.values():
            self.assertEqual(rec["origin"], "legacy")
            self.assertTrue(rec["temperature_inferred"])
            self.assertEqual(rec["tier"], "Hot")

    def test_floor_recent_count_branch(self):
        self.init_library(wave={"min_recent_days": 30,
                                "min_recent_count": 2,
                                "max_per_wave": 200})
        self.write_file("a.txt", age_days=100)
        self.write_file("b.txt", age_days=90)
        self.write_file("c.txt", age_days=80)
        rc, env = self.run_cli("intake", "wave")
        self.assertEqual(env["cataloged_count"], 2)
        self.assertEqual(env["backlog_count"], 1)
        created = {os.path.basename(ev["payload"]["path"])
                   for ev in self.creates()}
        self.assertEqual(created, {"b.txt", "c.txt"})

    def test_cap_binding(self):
        self.init_library(wave={"min_recent_days": 30,
                                "min_recent_count": 50,
                                "max_per_wave": 2})
        for i in range(5):
            self.write_file(f"f{i}.txt", age_days=i)
        rc, env = self.run_cli("intake", "wave")
        self.assertEqual(env["result"], "partial", env)
        self.assertEqual(env["cataloged_count"], 2)
        self.assertEqual(env["backlog_count"], 3)
        self.assertEqual(len(self.backlogs()), 1)

    def test_second_wave_continues_sweep_precedence_clearing(self):
        self.init_library(wave={"min_recent_days": 30,
                                "min_recent_count": 50,
                                "max_per_wave": 2})
        paths = [self.write_file(f"f{i}.txt", age_days=i)
                 for i in range(3)]
        rc, env = self.run_cli("intake", "wave")
        self.assertEqual(env["backlog_count"], 1)
        # Sweep yields on the outstanding backlog population.
        rc, env = self.run_cli("sweep", "--stability-interval", "0")
        self.assertEqual(env["created"], [], env)
        self.assertEqual(len(env["intake_deferred"]), 1)
        # Second wave drains, no duplicates, backlog cleared.
        rc, env = self.run_cli("intake", "wave")
        self.assertEqual(env["result"], "completed", env)
        self.assertEqual(env["cataloged_count"], 1)
        self.assertEqual(env["backlog_count"], 0)
        self.assertEqual(env["wave"], 2)
        created_paths = [ev["payload"]["path"]
                         for ev in self.creates()]
        self.assertEqual(sorted(created_paths), sorted(paths))
        self.assertEqual(
            [b["payload"]["unprocessed_count"]
             for b in self.backlogs()], [1, 0])
        # Root returned to the sweep: a new orphan is swept.
        self.write_file("new.txt")
        rc, env = self.run_cli("sweep", "--stability-interval", "0")
        self.assertEqual(len(env["created"]), 1, env)

    def test_partial_wave_never_clears_backlog(self):
        self.init_library(
            wave={"min_recent_days": 30,
                  "min_recent_count": 50,
                  "max_per_wave": 1},
            scan_limits={"max_depth": 1})
        self.write_file("a.txt", age_days=1)
        self.write_file("b.txt", age_days=2)
        self.write_file("d1/d2/deep.txt", age_days=3)
        rc, env = self.run_cli("intake", "wave")
        self.assertEqual(env["result"], "partial", env)
        self.assertTrue(env["partial"])
        self.assertEqual(env["cataloged_count"], 1)
        self.assertEqual(env["backlog_count"], 1)
        # Wave 2 catalogs the remaining ENUMERATED file, but its
        # enumeration is still partial (deep.txt uncounted): it
        # must not journal a clearing count 0.
        rc, env = self.run_cli("intake", "wave")
        self.assertEqual(env["result"], "partial", env)
        self.assertTrue(env["partial"])
        self.assertEqual(env["cataloged_count"], 1)
        self.assertEqual(env["backlog_count"], 1)
        self.assertEqual(env["next_action"], "intake wave")
        backlogs = self.backlogs()
        self.assertEqual(
            [b["payload"]["unprocessed_count"] for b in backlogs],
            [1, 1])
        self.assertIn("NOT cleared", backlogs[-1]["payload"]
                      ["reason"])
        checks = self.doctor_checks()
        self.assertEqual(checks["intake_backlog"]["status"],
                         "violation")
        self.assertIn(os.path.realpath(self.zone),
                      checks["intake_backlog"]["detail"])
        # The root is still intake's: sweep defers a new orphan.
        self.write_file("c.txt")
        rc, env = self.run_cli("sweep", "--stability-interval", "0")
        self.assertEqual(env["created"], [], env)
        self.assertEqual(len(env["intake_deferred"]), 1)

    def test_ancestor_wave_clears_descendant_backlog(self):
        self.init_library(wave={"min_recent_days": 30,
                                "min_recent_count": 50,
                                "max_per_wave": 1})
        self.write_file("sub/a.txt", age_days=1)
        self.write_file("sub/b.txt", age_days=2)
        sub = os.path.join(self.zone, "sub")
        rc, env = self.run_cli("intake", "wave", "--root", sub)
        self.assertEqual(env["backlog_count"], 1)
        self.assertEqual(self.backlogs()[-1]["payload"]["root"],
                         os.path.realpath(sub))
        # The ancestor wave catalogs the last file on a complete
        # enumeration; its count-0 event clears the descendant
        # backlog it covered.
        rc, env = self.run_cli("intake", "wave")
        self.assertEqual(env["result"], "completed", env)
        self.assertEqual(env["cataloged_count"], 1)
        self.assertEqual(env["backlog_count"], 0)
        self.assertEqual(
            [(b["payload"]["root"],
              b["payload"]["unprocessed_count"])
             for b in self.backlogs()],
            [(os.path.realpath(sub), 1),
             (os.path.realpath(self.zone), 0)])
        checks = self.doctor_checks()
        self.assertEqual(checks["intake_backlog"]["status"], "ok")
        # Sub returns to the sweep.
        self.write_file("sub/new.txt")
        rc, env = self.run_cli("sweep", "--stability-interval", "0")
        self.assertEqual(len(env["created"]), 1, env)
        self.assertEqual(env["intake_deferred"], [])

    def test_project_like_tree_excluded_not_registered(self):
        self.init_library()
        os.makedirs(os.path.join(self.zone, "proj", ".git"))
        self.write_file("proj/code.py")
        self.write_file("loose.txt")
        rc, env = self.run_cli("intake", "wave")
        self.assertEqual(env["result"], "completed", env)
        self.assertEqual(env["cataloged_count"], 1)
        self.assertEqual(env["backlog_count"], 0)
        self.assertTrue(any(
            p["path"] == os.path.join(self.zone, "proj")
            for p in env["project_like_trees"]))
        self.assertNotIn("project_register",
                         [ev["event_type"] for ev in self.events()])
        self.assertEqual(
            [os.path.basename(ev["payload"]["path"])
             for ev in self.creates()], ["loose.txt"])

    def test_wave_root_outside_zone_blocked(self):
        self.init_library()
        outside = os.path.join(self.tmp, "elsewhere")
        os.makedirs(outside)
        rc, env = self.run_cli("intake", "wave", "--root", outside)
        self.assertEqual(rc, 2, env)
        self.assertEqual(env["result"], "blocked", env)
        self.assertEqual(self.creates(), [])

    def test_wave_invalid_policy_blocked(self):
        self.init_library(wave={"min_recent_days": 30,
                                "min_recent_count": 50,
                                "max_per_wave": 0})
        self.write_file("a.txt")
        rc, env = self.run_cli("intake", "wave")
        self.assertEqual(rc, 2, env)
        self.assertEqual(env["result"], "blocked", env)
        self.assertEqual(self.creates(), [])

    def test_legacy_temperature_from_mtime(self):
        self.init_library()
        self.write_file("ancient.txt", age_days=400)
        rc, env = self.run_cli("intake", "wave")
        self.assertEqual(env["cataloged_count"], 1)
        rec = list(self.catalog().values())[0]
        self.assertTrue(rec["temperature_inferred"])
        self.assertEqual(rec["tier"], "Frozen")

    def test_crash_between_waves(self):
        self.init_library(wave={"min_recent_days": 30,
                                "min_recent_count": 50,
                                "max_per_wave": 1})
        self.write_file("a.txt", age_days=1)
        self.write_file("b.txt", age_days=2)
        self.start_kill(["intake", "wave"], "intake.between_waves")
        # Wave appends durable; rebuild never ran.
        self.assertEqual(len(self.creates()), 1)
        self.assertEqual(
            [b["payload"]["unprocessed_count"]
             for b in self.backlogs()], [1])
        rc, env = self.run_cli("intake", "wave")
        self.assertEqual(env["result"], "completed", env)
        self.assertEqual(env["cataloged_count"], 1)
        created_paths = [ev["payload"]["path"]
                         for ev in self.creates()]
        self.assertEqual(len(created_paths), 2)
        self.assertEqual(len(set(created_paths)), 2)
        self.assertEqual(
            [b["payload"]["unprocessed_count"]
             for b in self.backlogs()], [1, 0])


class TestCheckpoint(IntakeCheckpointCase):
    def checkpoint(self):
        rc, env = self.run_cli("checkpoint", "write")
        self.assertEqual(env["result"], "completed", env)
        return env

    def test_write_and_replay_equivalence(self):
        self.init_library()
        self.register("a.txt")
        env = self.checkpoint()
        snap_path = os.path.join(self.home, env["snapshot_path"])
        self.assertTrue(os.path.isfile(snap_path))
        self.assertEqual(sha256_file(snap_path),
                         env["catalog_sha256"])
        cp = [ev for ev in self.events()
              if ev["event_type"] == "checkpoint"][-1]
        self.assertEqual(cp["payload"]["up_to_line_number"],
                         env["up_to_line_number"])
        self.register("b.txt", entity="art_0000000000000002")
        lib = Library(self.home)
        state = lib.rebuild()
        self.assertTrue(state["checkpoint_used"])
        with open(lib.catalog_path, "rb") as fh:
            via_checkpoint = fh.read()
        with open(lib.malformed_path, "rb") as fh:
            malformed_cp = fh.read()
        os.remove(snap_path)
        state = lib.rebuild()
        self.assertFalse(state["checkpoint_used"])
        with open(lib.catalog_path, "rb") as fh:
            self.assertEqual(via_checkpoint, fh.read())
        with open(lib.malformed_path, "rb") as fh:
            self.assertEqual(malformed_cp, fh.read())

    def test_checksum_mismatch_rejected(self):
        self.init_library()
        self.register("a.txt")
        env = self.checkpoint()
        snap_path = os.path.join(self.home, env["snapshot_path"])
        with open(snap_path, "ab") as fh:
            fh.write(b" ")
        lib = Library(self.home)
        state = lib.rebuild()
        self.assertFalse(state["checkpoint_used"])
        self.assertIn(ART1, lib.read_catalog_records())

    def test_unknown_event_in_support_scan_rejected(self):
        self.init_library()
        self.register("a.txt")
        self.checkpoint()
        lines = self.journal_bytes().splitlines(keepends=True)
        unknown = json.dumps({
            "schema_version": 1,
            "event_id": "20261216T000000Z-" + "1" * 32,
            "ts": "2026-12-16T00:00:00Z",
            "event_type": "future_op", "entity_id": "sys_journal",
            "author": "test", "evidence": "read",
            "payload": {}}) + "\n"
        # Insert the unknown line BEFORE the checkpoint event,
        # inside the range the checkpoint claims to cover.
        lines.insert(-1, unknown.encode("utf-8"))
        with open(os.path.join(self.home, "journal.jsonl"),
                  "wb") as fh:
            fh.writelines(lines)
        lib = Library(self.home)
        state = lib.rebuild()
        self.assertTrue(state["incomplete"])
        self.assertFalse(state["checkpoint_used"])

    def test_newer_schema_checkpoint_rejected(self):
        self.init_library()
        self.register("a.txt")
        self.checkpoint()
        lines = []
        for raw in self.journal_bytes().splitlines():
            obj = json.loads(raw)
            if obj["event_type"] == "checkpoint":
                obj["schema_version"] = 2
            lines.append(json.dumps(obj))
        with open(os.path.join(self.home, "journal.jsonl"),
                  "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        lib = Library(self.home)
        state = lib.rebuild()
        self.assertTrue(state["incomplete"])
        self.assertFalse(state["checkpoint_used"])

    def test_snapshot_lacking_origin_rejected(self):
        self.init_library()
        self.register("a.txt")
        env = self.checkpoint()
        snap_path = os.path.join(self.home, env["snapshot_path"])
        with open(snap_path, encoding="utf-8") as fh:
            snap = json.load(fh)
        del snap["records"][ART1]["origin"]
        data = json.dumps(snap, sort_keys=True,
                          separators=(",", ":")).encode("utf-8")
        with open(snap_path, "wb") as fh:
            fh.write(data)
        # Rebind the checkpoint checksum so ONLY the missing
        # origin can refuse it.
        lines = []
        for raw in self.journal_bytes().splitlines():
            obj = json.loads(raw)
            if obj["event_type"] == "checkpoint":
                obj["payload"]["catalog_sha256"] = \
                    hashlib.sha256(data).hexdigest()
            lines.append(json.dumps(obj))
        with open(os.path.join(self.home, "journal.jsonl"),
                  "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        lib = Library(self.home)
        state = lib.rebuild()
        self.assertFalse(state["checkpoint_used"])
        self.assertEqual(lib.read_catalog_records()[ART1]
                         ["origin"], "born")

    def test_supersede_crossing_checkpoint_rejected(self):
        self.init_library()
        path = self.register("a.txt")
        self.checkpoint()
        create_ev = self.creates()[-1]
        corrected = dict(create_ev["payload"])
        corrected["summary"] = "corrected summary"
        rc, env = self.run_cli(
            "repair", "supersede", ART1,
            "--supersedes-event-id", create_ev["event_id"],
            "--corrected-payload", json.dumps(corrected))
        self.assertEqual(env["result"], "completed", env)
        lib = Library(self.home)
        state = lib.rebuild()
        self.assertFalse(state["checkpoint_used"])
        self.assertEqual(lib.read_catalog_records()[ART1]
                         ["summary"], "corrected summary")
        self.assertTrue(os.path.isfile(path))

    def test_write_refused_on_malformed_final_line(self):
        self.init_library()
        self.register("a.txt")
        with open(os.path.join(self.home, "journal.jsonl"),
                  "ab") as fh:
            fh.write(b"{not json\n")
        rc, env = self.run_cli("checkpoint", "write")
        self.assertEqual(rc, 2, env)
        self.assertEqual(env["result"], "blocked", env)
        self.assertTrue(any("malformed" in risk
                            for risk in env["risks"]), env)
        self.assertNotIn("checkpoint",
                         [ev["event_type"] for ev in self.events()])
        backups = os.listdir(os.path.join(self.home, "backups"))
        self.assertEqual(
            [b for b in backups if b.startswith("checkpoint-")],
            [])

    def test_doctor_names_checkpoint_pointing_at_malformed_line(self):
        self.init_library()
        self.register("a.txt")
        self.checkpoint()
        lines = self.journal_bytes().splitlines(keepends=True)
        cp = [ev for ev in self.events()
              if ev["event_type"] == "checkpoint"][-1]
        # Insert a malformed line at the exact position the
        # checkpoint claims to cover, so up_to_line_number points
        # at it and up_to_event_id cannot match.
        lines.insert(cp["payload"]["up_to_line_number"] - 1,
                     b"{not json\n")
        with open(os.path.join(self.home, "journal.jsonl"),
                  "wb") as fh:
            fh.writelines(lines)
        checks = self.doctor_checks()
        self.assertEqual(checks["checkpoint"]["status"],
                         "violation")
        self.assertIn("malformed", checks["checkpoint"]["detail"])
        lib = Library(self.home)
        self.assertFalse(lib.rebuild()["checkpoint_used"])

    def test_write_refused_on_dangling_supersede_origin(self):
        self.init_library()
        self.register("a.txt")
        self.append_raw({
            "schema_version": 1,
            "event_id": "20261216T000000Z-" + "2" * 32,
            "ts": "2026-12-16T00:00:00Z",
            "event_type": "supersede",
            "entity_id": "art_0000000000000002",
            "author": "test", "evidence": "read",
            "payload": {
                "supersedes_event_id":
                    "20261216T000000Z-" + "3" * 32,
                "corrected_payload": {}}})
        rc, env = self.run_cli("checkpoint", "write")
        self.assertEqual(rc, 2, env)
        self.assertEqual(env["result"], "blocked", env)
        self.assertTrue(any("origin" in risk
                            for risk in env["risks"]), env)
        self.assertNotIn("checkpoint",
                         [ev["event_type"] for ev in self.events()])
        backups = os.listdir(os.path.join(self.home, "backups"))
        self.assertEqual(
            [b for b in backups if b.startswith("checkpoint-")],
            [])

    def test_doctor_names_snapshot_missing_origin(self):
        self.init_library()
        self.register("a.txt")
        env = self.checkpoint()
        snap_path = os.path.join(self.home, env["snapshot_path"])
        with open(snap_path, encoding="utf-8") as fh:
            snap = json.load(fh)
        del snap["records"][ART1]["origin"]
        data = json.dumps(snap, sort_keys=True,
                          separators=(",", ":")).encode("utf-8")
        with open(snap_path, "wb") as fh:
            fh.write(data)
        lines = []
        for raw in self.journal_bytes().splitlines():
            obj = json.loads(raw)
            if obj["event_type"] == "checkpoint":
                obj["payload"]["catalog_sha256"] = \
                    hashlib.sha256(data).hexdigest()
            lines.append(json.dumps(obj))
        with open(os.path.join(self.home, "journal.jsonl"),
                  "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        checks = self.doctor_checks()
        self.assertEqual(checks["checkpoint"]["status"],
                         "violation")
        self.assertIn("origin", checks["checkpoint"]["detail"])

    def test_crash_after_snapshot_before_append(self):
        self.init_library()
        self.register("a.txt")
        self.start_kill(["checkpoint", "write"],
                        "checkpoint.after_snapshot_before_append")
        backups = os.listdir(os.path.join(self.home, "backups"))
        self.assertEqual(len(backups), 1)  # orphan snapshot
        self.assertNotIn("checkpoint",
                         [ev["event_type"] for ev in self.events()])
        lib = Library(self.home)
        state = lib.rebuild()
        self.assertFalse(state["checkpoint_used"])
        self.assertFalse(state["incomplete"])
        checks = self.doctor_checks()
        self.assertEqual(checks["checkpoint"]["status"],
                         "violation")
        self.assertIn("orphan checkpoint snapshot",
                      checks["checkpoint"]["detail"])
        self.assertIn(backups[0], checks["checkpoint"]["detail"])


class TestDoctorAndStatus(IntakeCheckpointCase):
    def test_doctor_backlog_and_checkpoint_checks(self):
        self.init_library(wave={"min_recent_days": 30,
                                "min_recent_count": 50,
                                "max_per_wave": 1})
        self.write_file("a.txt", age_days=1)
        self.write_file("b.txt", age_days=2)
        rc, env = self.run_cli("intake", "wave")
        self.assertEqual(env["backlog_count"], 1)
        rc, env = self.run_cli("checkpoint", "write")
        self.assertEqual(env["result"], "completed", env)
        rc, env = self.run_cli("doctor")
        checks = {c["invariant"]: c for c in env["checks"]}
        self.assertEqual(checks["intake_backlog"]["status"],
                         "violation")
        self.assertEqual(checks["intake_backlog"]
                         ["recovery_command"], "intake wave")
        self.assertEqual(checks["checkpoint"]["status"], "ok")
        # Tamper the snapshot: doctor names it, replay falls back.
        snap = [ev for ev in self.events()
                if ev["event_type"] == "checkpoint"][-1]
        with open(os.path.join(
                self.home, snap["payload"]["snapshot_path"]),
                "ab") as fh:
            fh.write(b"x")
        rc, env = self.run_cli("doctor")
        checks = {c["invariant"]: c for c in env["checks"]}
        self.assertEqual(checks["checkpoint"]["status"],
                         "violation")
        self.assertEqual(checks["checkpoint"]["recovery_command"],
                         "checkpoint write")

    def test_status_capabilities_and_failpoint_reporting(self):
        self.init_library()
        rc, env = self.run_cli("status")
        self.assertEqual(env["result"], "read-only", env)
        self.assertTrue(all(env["capabilities"].values()), env)
        # Foreign failpoint env in a non-test build: finding.
        rc, env = self.run_cli(
            "doctor",
            env_extra={"LOREKEEPER_FAILPOINT":
                       "intake.between_waves"})
        checks = {c["invariant"]: c for c in env["checks"]}
        self.assertEqual(checks["failpoints"]["status"],
                         "violation")
        # Armed under a test build: announced ACTIVE.
        rc, env = self.run_cli(
            "doctor",
            env_extra={"ARTIFACT_LOREKEEPER_TEST_BUILD": "1",
                       "LOREKEEPER_FAILPOINT":
                       "checkpoint.after_snapshot_before_append"})
        checks = {c["invariant"]: c for c in env["checks"]}
        self.assertEqual(checks["failpoints"]["status"],
                         "violation")
        self.assertIn("ACTIVE", checks["failpoints"]["detail"])


if __name__ == "__main__":
    unittest.main()
