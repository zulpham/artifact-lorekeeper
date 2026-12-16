"""G14 — Release C lifecycle (pk-000415 rows C1-C7).

Drives the CLI as a real subprocess. Covers dry-run create with
blockers, execute warm/cold happy paths, consumption rules,
revalidation skips, leased entities, hostile archives, reheat,
capability gates, and crash fixtures composing with B4 recovery.
"""

import hashlib
import io
import json
import os
import select
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))

from refimpl import Library  # noqa: E402
from refimpl.core import sha256_file  # noqa: E402

REPO_ROOT = os.path.dirname(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))))
LAUNCHER = os.path.join(REPO_ROOT, "scripts", "artifact-lorekeeper")
ART1 = "art_0000000000000001"
ART2 = "art_0000000000000002"
ART3 = "art_0000000000000003"


def _sha(data):
    return hashlib.sha256(data).hexdigest()


class ReleaseCCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="lorekeeper-g14-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.home = os.path.join(self.tmp, "lib")
        self.zone = os.path.join(self.tmp, "zone")
        os.makedirs(self.zone)
        rc, env = self.run_cli("init", "--zone", self.zone)
        self.assertEqual(env["result"], "completed", env)
        rc, env = self.run_cli("policy", "approve")
        self.assertEqual(env["result"], "completed", env)

    def run_cli(self, *argv):
        proc = subprocess.run(
            [sys.executable, LAUNCHER, "--home", self.home, *argv],
            capture_output=True, text=True)
        try:
            env = json.loads(proc.stdout)
        except ValueError:
            self.fail(f"CLI did not emit a JSON envelope: rc="
                      f"{proc.returncode} stdout={proc.stdout!r} "
                      f"stderr={proc.stderr!r}")
        return proc.returncode, env

    def register(self, name, data, entity):
        path = os.path.join(self.zone, name)
        with open(path, "wb") as fh:
            fh.write(data)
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

    def event_types(self):
        return [ev["event_type"] for ev in self.events()]

    def catalog(self):
        records = {}
        with open(os.path.join(self.home, "catalog.jsonl"),
                  encoding="utf-8") as fh:
            for line in fh:
                obj = json.loads(line)
                if "entity_id" in obj:
                    records[obj["entity_id"]] = obj
        return records

    def dry_run(self, action, *entities):
        rc, env = self.run_cli("dry-run", "create", "--action",
                               action, *entities)
        self.assertEqual(env["result"], "completed", env)
        return env["dry_run_id"], env

    def execute(self, dry_run_id):
        return self.run_cli("execute", "--dry-run", dry_run_id,
                            "--confirm-dry-run", dry_run_id,
                            "--approved-by", "gaffer")

    def warm(self, entity=ART1):
        dr, _env = self.dry_run("warm", entity)
        rc, env = self.execute(dr)
        self.assertEqual(env["result"], "completed", env)
        return env

    def dry_run_doc(self, dry_run_id):
        with open(os.path.join(self.home, "dry-runs",
                               dry_run_id + ".json"),
                  encoding="utf-8") as fh:
            return json.load(fh)

    def rewrite_dry_run(self, dry_run_id, **changes):
        path = os.path.join(self.home, "dry-runs",
                            dry_run_id + ".json")
        doc = self.dry_run_doc(dry_run_id)
        doc.update(changes)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(doc, fh)
        return doc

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

    def execute_kill(self, dry_run_id, failpoint):
        self.start_kill(
            ["execute", "--dry-run", dry_run_id,
             "--confirm-dry-run", dry_run_id,
             "--approved-by", "gaffer"], failpoint)


class TestDryRunCreate(ReleaseCCase):
    def test_lists_candidate_and_appends_no_journal_event(self):
        path = self.register("a.txt", b"alpha", ART1)
        before = len(self.events())
        dr, env = self.dry_run("warm", ART1)
        self.assertEqual(len(self.events()), before)
        cand = env["candidates"][0]
        self.assertEqual(cand["entity_id"], ART1)
        self.assertEqual(cand["path"], path)
        self.assertEqual(cand["expected_source_sha256"],
                         _sha(b"alpha"))
        self.assertEqual(cand["expected_size"], 5)
        self.assertEqual(cand["current_tier"], "Hot")
        self.assertEqual(cand["proposed_action"], "Warm")
        self.assertEqual(cand["blockers"], [])
        doc = self.dry_run_doc(dr)
        self.assertFalse(doc["consumed"])
        self.assertIn("policy_sha256", doc)
        self.assertEqual(env["expires_ts"], doc["expires_ts"])

    def test_pinned_and_suspect_candidates_carry_blockers(self):
        self.register("a.txt", b"alpha", ART1)
        path2 = self.register("b.txt", b"beta", ART2)
        rc, env = self.run_cli("artifact", "pin", ART1)
        self.assertEqual(env["result"], "completed", env)
        with open(path2, "wb") as fh:
            fh.write(b"tampered")
        rc, env = self.run_cli("audit")
        self.assertIn("audit_suspect", self.event_types())
        dr, env = self.dry_run("warm", ART1, ART2)
        by_id = {c["entity_id"]: c for c in env["candidates"]}
        self.assertIn("pinned", by_id[ART1]["blockers"])
        self.assertIn("suspect", by_id[ART2]["blockers"])

    def test_unknown_entity_blocks_create(self):
        self.register("a.txt", b"alpha", ART1)
        rc, env = self.run_cli("dry-run", "create", "--action",
                               "warm", ART1,
                               "art_0000000000000099")
        self.assertEqual(rc, 2)
        self.assertEqual(env["result"], "blocked")
        self.assertFalse(os.path.exists(
            os.path.join(self.home, "dry-runs")) and
            os.listdir(os.path.join(self.home, "dry-runs")))

    def test_delete_action_surface_gated_by_policy(self):
        # Release D: delete has a surface, but creation is
        # blocked named while deletion_enabled is false in the
        # ACTIVE policy (pk-000415 row D3).
        self.register("a.txt", b"alpha", ART1)
        rc, env = self.run_cli("dry-run", "create", "--action",
                               "delete", ART1)
        self.assertEqual(rc, 2)
        self.assertEqual(env["result"], "blocked")
        self.assertTrue(any("deletion_enabled" in r
                            for r in env["risks"]), env)


class TestExecute(ReleaseCCase):
    def test_warm_happy_path_and_reheat_byte_identical(self):
        path = self.register("a.txt", b"alpha-bytes", ART1)
        env = self.warm()
        group = env["groups"][0]
        self.assertEqual(group["result"], "completed")
        self.assertFalse(os.path.exists(path))
        self.assertTrue(os.path.isfile(group["archive_path"]))
        rec = self.catalog()[ART1]
        self.assertEqual(rec["tier"], "Warm")
        self.assertEqual(rec["archive_path"], group["archive_path"])
        for kind in ("transition_prepare", "transition_commit",
                     "transition_source_removed"):
            self.assertIn(kind, self.event_types())
        rc, env = self.run_cli(
            "reheat", ART1, "--confirm-entity", ART1,
            "--approved-by", "gaffer")
        self.assertEqual(env["result"], "completed", env)
        self.assertEqual(env["restored_path"], path)
        self.assertFalse(env["destination_overridden"])
        with open(path, "rb") as fh:
            self.assertEqual(fh.read(), b"alpha-bytes")
        self.assertEqual(self.catalog()[ART1]["tier"], "Hot")
        self.assertIn("reheat", self.event_types())

    def test_cold_happy_path_from_hot(self):
        path = self.register("a.txt", b"cold-bytes" * 50, ART1)
        dr, _env = self.dry_run("cold", ART1)
        rc, env = self.execute(dr)
        self.assertEqual(env["result"], "completed", env)
        group = env["groups"][0]
        self.assertTrue(group["archive_path"].endswith(".tar.xz"))
        self.assertFalse(os.path.exists(path))
        self.assertEqual(self.catalog()[ART1]["tier"], "Cold")
        rc, env = self.run_cli(
            "reheat", ART1, "--confirm-entity", ART1,
            "--approved-by", "gaffer")
        self.assertEqual(env["result"], "completed", env)
        with open(path, "rb") as fh:
            self.assertEqual(fh.read(), b"cold-bytes" * 50)

    def test_cold_hyper_compressible_fails_named_source_intact(self):
        data = b"\0" * (4 * 1024 * 1024)
        path = self.register("zeros.bin", data, ART1)
        dr, _env = self.dry_run("cold", ART1)
        rc, env = self.execute(dr)
        self.assertEqual(rc, 2)
        self.assertEqual(env["result"], "blocked", env)
        self.assertTrue(any("compression ratio" in r
                            for r in env["risks"]), env)
        self.assertTrue(os.path.isfile(path))
        with open(path, "rb") as fh:
            self.assertEqual(fh.read(), data)
        self.assertEqual(self.catalog()[ART1]["tier"], "Hot")
        self.assertNotIn("transition_commit", self.event_types())
        self.assertIn("transition_fail", self.event_types())

    def test_warm_then_cold_removes_source_archive(self):
        self.register("a.txt", b"alpha", ART1)
        warm_env = self.warm()
        warm_archive = warm_env["groups"][0]["archive_path"]
        dr, _env = self.dry_run("cold", ART1)
        rc, env = self.execute(dr)
        self.assertEqual(env["result"], "completed", env)
        self.assertFalse(os.path.exists(warm_archive))
        self.assertEqual(self.catalog()[ART1]["tier"], "Cold")

    def test_multi_entity_group(self):
        p1 = self.register("a.txt", b"alpha", ART1)
        p2 = self.register("b.txt", b"beta", ART2)
        dr, _env = self.dry_run("warm", ART1, ART2)
        rc, env = self.execute(dr)
        self.assertEqual(env["result"], "completed", env)
        self.assertEqual(len(env["groups"]), 1)
        self.assertFalse(os.path.exists(p1))
        self.assertFalse(os.path.exists(p2))
        self.assertEqual(sorted(env["groups"][0]["removed_paths"]),
                         sorted([p1, p2]))

    def test_execute_refused_without_confirmation(self):
        path = self.register("a.txt", b"alpha", ART1)
        dr, _env = self.dry_run("warm", ART1)
        rc, env = self.run_cli("execute", "--dry-run", dr)
        self.assertEqual(rc, 2)
        self.assertEqual(env["result"], "blocked")
        self.assertFalse(self.dry_run_doc(dr)["consumed"])
        self.assertTrue(os.path.exists(path))
        rc, env = self.run_cli(
            "execute", "--dry-run", dr, "--confirm-dry-run",
            "DR-something-else", "--approved-by", "gaffer")
        self.assertEqual(rc, 2)
        self.assertFalse(self.dry_run_doc(dr)["consumed"])

    def test_expired_dry_run_blocked_not_consumed(self):
        path = self.register("a.txt", b"alpha", ART1)
        dr, _env = self.dry_run("warm", ART1)
        self.rewrite_dry_run(dr, expires_ts="2020-01-01T00:00:00Z")
        rc, env = self.execute(dr)
        self.assertEqual(rc, 2)
        self.assertEqual(env["result"], "blocked")
        self.assertFalse(self.dry_run_doc(dr)["consumed"])
        self.assertTrue(os.path.exists(path))

    def test_consumed_dry_run_cannot_execute_twice(self):
        self.register("a.txt", b"alpha", ART1)
        dr, _env = self.dry_run("warm", ART1)
        rc, env = self.execute(dr)
        self.assertEqual(env["result"], "completed", env)
        rc, env = self.execute(dr)
        self.assertEqual(rc, 2)
        self.assertEqual(env["result"], "blocked")
        self.assertTrue(self.dry_run_doc(dr)["consumed"])

    def test_policy_change_blocks_execute(self):
        path = self.register("a.txt", b"alpha", ART1)
        dr, _env = self.dry_run("warm", ART1)
        policy_path = os.path.join(self.home, "policy.json")
        with open(policy_path, encoding="utf-8") as fh:
            policy = json.load(fh)
        policy["warm_after_days"] = 999
        with open(policy_path, "w", encoding="utf-8") as fh:
            json.dump(policy, fh)
        rc, env = self.execute(dr)
        self.assertEqual(rc, 2)
        self.assertEqual(env["result"], "blocked")
        self.assertFalse(self.dry_run_doc(dr)["consumed"])
        self.assertTrue(os.path.exists(path))

    def test_source_changed_after_dry_run_skips_with_fail(self):
        path = self.register("a.txt", b"alpha", ART1)
        dr, _env = self.dry_run("warm", ART1)
        with open(path, "wb") as fh:
            fh.write(b"tampered")
        rc, env = self.execute(dr)
        self.assertEqual(env["result"], "blocked", env)
        self.assertTrue(env["consumed"])
        self.assertIn("transition_fail", self.event_types())
        with open(path, "rb") as fh:
            self.assertEqual(fh.read(), b"tampered")
        self.assertEqual(self.catalog()[ART1]["tier"], "Hot")

    def test_pinned_candidate_skipped_others_transition(self):
        self.register("a.txt", b"alpha", ART1)
        self.register("b.txt", b"beta", ART2)
        rc, env = self.run_cli("artifact", "pin", ART1)
        self.assertEqual(env["result"], "completed", env)
        dr, _env = self.dry_run("warm", ART1, ART2)
        rc, env = self.execute(dr)
        self.assertEqual(env["result"], "partial", env)
        self.assertEqual(self.catalog()[ART1]["tier"], "Hot")
        self.assertEqual(self.catalog()[ART2]["tier"], "Warm")

    def test_leased_entity_blocks_prepare(self):
        path = self.register("a.txt", b"alpha", ART1)
        lib = Library(self.home)
        lib.append_event("transition_prepare", ART1, {
            "dry_run_id": "DR-planted",
            "items": [{"entity_id": ART1, "source_path": path,
                       "source_sha256": _sha(b"alpha"),
                       "archive_member": "art-0000000000000001.bin"}],
            "temp_archive_path": os.path.join(
                self.home, "warm", "planted.zip.tmp.1"),
            "final_archive_path": os.path.join(
                self.home, "warm", "planted.zip"),
            "manifest_sha256": "0" * 64,
            "tool": {"name": "zipfile", "version": "stdlib",
                     "args": []}})
        lib.rebuild()
        dr, env = self.dry_run("warm", ART1)
        self.assertIn("leased", env["candidates"][0]["blockers"])
        rc, env = self.execute(dr)
        self.assertEqual(env["result"], "blocked", env)
        self.assertTrue(os.path.exists(path))
        prepares = [ev for ev in self.events()
                    if ev["event_type"] == "transition_prepare"]
        self.assertEqual(len(prepares), 1)  # only the planted one

    def test_frozen_dry_run_refused_unconsumed(self):
        # Release D: Frozen executes only when the frozen_remote
        # preconditions hold; with the default policy the
        # planted Frozen dry-run is refused before consumption.
        self.register("a.txt", b"alpha", ART1)
        dr, _env = self.dry_run("warm", ART1)
        doc = self.dry_run_doc(dr)
        doc["candidates"][0]["proposed_action"] = "Frozen"
        with open(os.path.join(self.home, "dry-runs", dr + ".json"),
                  "w", encoding="utf-8") as fh:
            json.dump(doc, fh)
        rc, env = self.execute(dr)
        self.assertEqual(rc, 2)
        self.assertEqual(env["result"], "blocked")
        self.assertTrue(any("frozen_remote" in r
                            for r in env["risks"]), env)
        self.assertFalse(self.dry_run_doc(dr)["consumed"])

    def test_capability_gates(self):
        rc, env = self.run_cli("status")
        caps = env["capabilities"]
        self.assertTrue(caps["warm_transition"])
        self.assertTrue(caps["cold_transition"])
        # Release D completed the D6 ladder.
        self.assertTrue(caps["frozen_transition"])
        self.assertTrue(caps["deletion"])
        proc = subprocess.run(
            [sys.executable, LAUNCHER, "--home", self.home,
             "execute-deletion", "--dry-run", "DR-x"],
            capture_output=True, text=True)
        self.assertNotEqual(proc.returncode, 0)

    def test_hostile_member_rejected_before_extraction(self):
        # A Warm archive whose manifest is honest but which also
        # carries a traversal member: reheat must refuse the
        # whole bundle before extracting anything.
        path = self.register("a.txt", b"alpha", ART1)
        env = self.warm()
        archive = env["groups"][0]["archive_path"]
        with zipfile.ZipFile(archive, "a") as z:
            z.writestr("../escape.txt", b"pwned")
        # Bundle checksum no longer matches the commit either;
        # re-plant a commit naming the hostile bundle so the
        # hostile-member rule is what refuses.
        lib = Library(self.home)
        lib.append_event("transition_commit", ART1, {
            "dry_run_id": "DR-hostile", "from_tier": "Hot",
            "to_tier": "Warm", "archive_path": archive,
            "archive_sha256": sha256_file(archive),
            "items": [{"entity_id": ART1,
                       "source_sha256": _sha(b"alpha"),
                       "original_path": path}]})
        lib.rebuild()
        rc, env = self.run_cli(
            "reheat", ART1, "--confirm-entity", ART1,
            "--approved-by", "gaffer")
        self.assertEqual(rc, 2)
        self.assertEqual(env["result"], "blocked")
        self.assertTrue(any("traversal" in r for r in env["risks"]),
                        env)
        self.assertFalse(os.path.exists(
            os.path.join(self.tmp, "escape.txt")))
        self.assertFalse(os.path.exists(path))


class TestReheat(ReleaseCCase):
    def test_tar_xz_bomb_refused_at_header_validation(self):
        path = self.register("a.txt", b"alpha", ART1)
        dr, _env = self.dry_run("cold", ART1)
        rc, env = self.execute(dr)
        self.assertEqual(env["result"], "completed", env)
        archive = env["groups"][0]["archive_path"]

        manifest = json.dumps({"schema_version": 1, "entries": [{
            "entity_id": ART1,
            "archive_member": "art-0000000000000001.bin",
            "original_path": path,
            "size": 8 * 1024 * 1024,
            "sha256": _sha(b"\0" * (8 * 1024 * 1024)),
        }]}).encode("utf-8")
        with tarfile.open(archive, "w:xz") as bundle:
            info = tarfile.TarInfo("manifest.json")
            info.size = len(manifest)
            info.mode = 0o600
            bundle.addfile(info, io.BytesIO(manifest))
            info = tarfile.TarInfo("art-0000000000000001.bin")
            info.size = 8 * 1024 * 1024
            info.mode = 0o600
            bundle.addfile(
                info, io.BytesIO(b"\0" * (8 * 1024 * 1024)))

        # Name the planted bundle in a commit so the bundle
        # checksum passes and header ratio validation is the
        # rule that refuses, before staging extraction.
        lib = Library(self.home)
        lib.append_event("transition_commit", ART1, {
            "dry_run_id": "DR-tar-bomb", "from_tier": "Hot",
            "to_tier": "Cold", "archive_path": archive,
            "archive_sha256": sha256_file(archive),
            "items": [{"entity_id": ART1,
                       "source_sha256": _sha(b"alpha"),
                       "original_path": path}]})
        lib.rebuild()

        rc, env = self.run_cli(
            "reheat", ART1, "--confirm-entity", ART1,
            "--approved-by", "gaffer")
        self.assertEqual(rc, 2)
        self.assertEqual(env["result"], "blocked")
        self.assertTrue(any("compression ratio" in r
                            for r in env["risks"]), env)
        self.assertFalse(os.path.exists(path))
        leftovers = [n for n in os.listdir(self.zone)
                     if n.startswith(".artifact-lorekeeper-staging-")]
        self.assertEqual(leftovers, [])
        self.assertNotIn("reheat", self.event_types())

    def test_occupied_destination_refused_staging_cleaned(self):
        path = self.register("a.txt", b"alpha", ART1)
        self.warm()
        with open(path, "wb") as fh:
            fh.write(b"someone else")
        rc, env = self.run_cli(
            "reheat", ART1, "--confirm-entity", ART1,
            "--approved-by", "gaffer")
        self.assertEqual(rc, 2)
        self.assertEqual(env["result"], "blocked")
        with open(path, "rb") as fh:
            self.assertEqual(fh.read(), b"someone else")
        leftovers = [n for n in os.listdir(self.zone)
                     if n.startswith(".artifact-lorekeeper-staging-")]
        self.assertEqual(leftovers, [])
        self.assertNotIn("reheat", self.event_types())

    def test_destination_override_inside_zone(self):
        self.register("a.txt", b"alpha", ART1)
        self.warm()
        dest = os.path.join(self.zone, "restored.txt")
        rc, env = self.run_cli(
            "reheat", ART1, "--destination", dest,
            "--confirm-entity", ART1, "--approved-by", "gaffer")
        self.assertEqual(env["result"], "completed", env)
        self.assertTrue(env["destination_overridden"])
        with open(dest, "rb") as fh:
            self.assertEqual(fh.read(), b"alpha")

    def test_destination_outside_zone_refused(self):
        self.register("a.txt", b"alpha", ART1)
        self.warm()
        dest = os.path.join(self.tmp, "outside.txt")
        rc, env = self.run_cli(
            "reheat", ART1, "--destination", dest,
            "--confirm-entity", ART1, "--approved-by", "gaffer")
        self.assertEqual(rc, 2)
        self.assertFalse(os.path.exists(dest))

    def test_unknown_entity_refused(self):
        rc, env = self.run_cli(
            "reheat", "art_0000000000000099",
            "--confirm-entity", "art_0000000000000099",
            "--approved-by", "gaffer")
        self.assertEqual(rc, 2)
        self.assertEqual(env["result"], "blocked")

    def test_reheat_refused_without_confirmation(self):
        self.register("a.txt", b"alpha", ART1)
        self.warm()
        rc, env = self.run_cli("reheat", ART1)
        self.assertEqual(rc, 2)
        self.assertEqual(env["result"], "blocked")
        self.assertNotIn("reheat", self.event_types())


class TestCrashComposition(ReleaseCCase):
    def recover(self):
        rc, env = self.run_cli("recover", "transitions")
        return rc, env

    def test_kill_after_rename_before_readback_stays_consumed(self):
        path = self.register("a.txt", b"alpha", ART1)
        dr, _env = self.dry_run("warm", ART1)
        self.execute_kill(
            dr, "execute.after_rename_before_readback")
        self.assertTrue(self.dry_run_doc(dr)["consumed"])
        self.assertNotIn("transition_prepare", self.event_types())
        self.assertTrue(os.path.exists(path))
        rc, env = self.execute(dr)
        self.assertEqual(rc, 2)  # consumed stays consumed

    def test_kill_after_prepare_b4_recovers(self):
        path = self.register("a.txt", b"alpha", ART1)
        dr, _env = self.dry_run("warm", ART1)
        self.execute_kill(dr, "transition.after_prepare_durable")
        self.assertIn("transition_prepare", self.event_types())
        rc, env = self.recover()
        self.assertEqual(env["result"], "completed", env)
        self.assertIn("transition_fail", self.event_types())
        self.assertTrue(os.path.exists(path))
        # Lease released: a fresh dry-run executes cleanly.
        env2 = self.warm()
        self.assertEqual(env2["result"], "completed")

    def test_kill_after_publication_before_commit_b4_removes(self):
        path = self.register("a.txt", b"alpha", ART1)
        dr, _env = self.dry_run("warm", ART1)
        self.execute_kill(
            dr, "transition.after_publication_before_commit")
        warm_dir = os.path.join(self.home, "warm")
        published = [n for n in os.listdir(warm_dir)
                     if n.endswith(".zip")]
        self.assertEqual(len(published), 1)
        self.assertNotIn("transition_commit", self.event_types())
        rc, env = self.recover()
        self.assertEqual(env["result"], "completed", env)
        self.assertEqual([n for n in os.listdir(warm_dir)
                          if n.endswith(".zip")], [])
        self.assertTrue(os.path.exists(path))

    def test_kill_after_rebuild_before_removal_b4_completes(self):
        path = self.register("a.txt", b"alpha", ART1)
        dr, _env = self.dry_run("warm", ART1)
        self.execute_kill(
            dr, "transition.after_rebuild_before_source_removal")
        self.assertIn("transition_commit", self.event_types())
        self.assertTrue(os.path.exists(path))
        rc, env = self.recover()
        self.assertEqual(env["result"], "completed", env)
        self.assertFalse(os.path.exists(path))
        self.assertIn("transition_source_removed",
                      self.event_types())

    def test_kill_after_move_before_append_named_and_completed(self):
        path = self.register("a.txt", b"alpha", ART1)
        self.warm()
        self.start_kill(
            ["reheat", ART1, "--confirm-entity", ART1,
             "--approved-by", "gaffer"],
            "reheat.after_move_before_append")
        with open(path, "rb") as fh:
            self.assertEqual(fh.read(), b"alpha")
        self.assertNotIn("reheat", self.event_types())
        rc, env = self.run_cli("doctor")
        named = [c for c in env["checks"]
                 if c.get("status") == "violation"
                 and ART1 in json.dumps(c)]
        self.assertTrue(named, env["checks"])
        rc, env = self.run_cli(
            "reheat", ART1, "--confirm-entity", ART1,
            "--approved-by", "gaffer")
        self.assertEqual(env["result"], "completed", env)
        self.assertIn("reheat", self.event_types())
        self.assertEqual(self.catalog()[ART1]["tier"], "Hot")

    def test_kill_during_staging_extract_cleans_up_next_reheat(self):
        path = self.register("a.txt", b"alpha" * 1000, ART1)
        self.warm()
        self.start_kill(
            ["reheat", ART1, "--confirm-entity", ART1,
             "--approved-by", "gaffer"],
            "reheat.during_staging_extract")
        self.assertFalse(os.path.exists(path))
        rc, env = self.run_cli(
            "reheat", ART1, "--confirm-entity", ART1,
            "--approved-by", "gaffer")
        self.assertEqual(env["result"], "completed", env)
        leftovers = [n for n in os.listdir(self.zone)
                     if n.startswith(".artifact-lorekeeper-staging-")]
        self.assertEqual(leftovers, [])


if __name__ == "__main__":
    unittest.main()
