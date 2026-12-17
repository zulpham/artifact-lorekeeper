"""G15 — Release D frozen + deletion (pk-000415 rows D1-D4).

Drives the CLI as a real subprocess, plus two unit-level checks
where the refusal path is unreachable through the CLI by
construction (remote checksum mismatch inside D1, and the
Frozen commit guard). Covers remote upload/verify ordering,
backup snapshot debt and its explicit completion, the
shared-archive all-or-repackage rule, deletion blockers and
tombstones, reheat resetting deletion approval, capability
gates, and crash fixtures composing with B4 recovery.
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

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))

from refimpl import Library  # noqa: E402
from refimpl import cli as cli_mod  # noqa: E402
from refimpl.core import sha256_file  # noqa: E402

REPO_ROOT = os.path.dirname(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))))
LAUNCHER = os.path.join(REPO_ROOT, "scripts", "artifact-lorekeeper")
ART1 = "art_0000000000000001"
ART2 = "art_0000000000000002"
ART3 = "art_0000000000000003"


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _data(seed, size=2048):
    out = b""
    counter = 0
    while len(out) < size:
        out += hashlib.sha256(
            f"{seed}-{counter}".encode()).digest()
        counter += 1
    return out[:size]


class ReleaseDCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="lorekeeper-g15-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.home = os.path.join(self.tmp, "lib")
        self.zone = os.path.join(self.tmp, "zone")
        self.remote = os.path.join(self.tmp, "remote")
        os.makedirs(self.zone)
        os.makedirs(self.remote)

    def init_library(self, frozen_remote="default",
                     deletion_enabled=True):
        rc, env = self.run_cli("init", "--zone", self.zone)
        self.assertEqual(env["result"], "completed", env)
        policy_path = os.path.join(self.home, "policy.json")
        with open(policy_path, encoding="utf-8") as fh:
            policy = json.load(fh)
        if frozen_remote == "default":
            policy["frozen_remote"] = {
                "enabled": True, "target": self.remote,
                "supports_checksum_verify": True}
        elif frozen_remote is not None:
            policy["frozen_remote"] = frozen_remote
        policy["deletion_enabled"] = deletion_enabled
        with open(policy_path, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(policy, indent=1,
                                sort_keys=True) + "\n")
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

    def register(self, name, data, entity, refs=None):
        path = os.path.join(self.zone, name)
        with open(path, "wb") as fh:
            fh.write(data)
        argv = ["artifact", "register", path, "--summary", name,
                "--summary-evidence", "content_read",
                "--entity-id", entity]
        for ref in refs or []:
            argv += ["--refs", ref]
        rc, env = self.run_cli(*argv)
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

    def execute(self, dry_run_id, *extra):
        return self.run_cli("execute", "--dry-run", dry_run_id,
                            "--confirm-dry-run", dry_run_id,
                            "--approved-by", "gaffer", *extra)

    def transition(self, action, *entities):
        dr, _env = self.dry_run(action, *entities)
        rc, env = self.execute(dr)
        self.assertEqual(env["result"], "completed", env)
        return env

    def cold(self, *entities):
        return self.transition("cold", *entities)

    def dry_run_doc(self, dry_run_id):
        with open(os.path.join(self.home, "dry-runs",
                               dry_run_id + ".json"),
                  encoding="utf-8") as fh:
            return json.load(fh)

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


class TestFrozen(ReleaseDCase):
    def test_frozen_happy_path(self):
        self.init_library()
        self.register("a.bin", _data("a"), ART1)
        env = self.cold(ART1)
        cold_archive = env["groups"][0]["archive_path"]
        dr, _env = self.dry_run("frozen", ART1)
        rc, env = self.execute(dr)
        self.assertEqual(env["result"], "completed", env)
        group = env["groups"][0]
        # Remote copy exists and checksum-verifies.
        remote_object = os.path.join(
            self.remote, os.path.basename(group["archive_path"]))
        self.assertTrue(os.path.isfile(remote_object))
        self.assertEqual(sha256_file(remote_object),
                         group["remote_sha256"])
        self.assertEqual(group["remote_sha256"],
                         group["archive_sha256"])
        self.assertTrue(group["remote_uri"].startswith("file://"))
        # remote_verify precedes the Frozen commit in the journal.
        types = self.event_types()
        self.assertLess(types.index("remote_verify"),
                        len(types) - 1 - types[::-1].index(
                            "transition_commit"))
        rv = [ev for ev in self.events()
              if ev["event_type"] == "remote_verify"][0]
        self.assertEqual(rv["payload"]["verified"], True)
        self.assertEqual(rv["payload"]["remote_sha256"],
                         group["remote_sha256"])
        self.assertEqual(group["remote_verify_event_id"],
                         rv["event_id"])
        # Backup snapshot covers the commit, taken before source
        # removal was journaled, newer than the archive publish.
        journal_snap, catalog_snap = group["backup_paths"]
        with open(journal_snap, encoding="utf-8") as fh:
            snap = fh.read()
        self.assertIn(group["commit_event_id"], snap)
        self.assertNotIn(group["source_removed_event_id"], snap)
        self.assertGreater(
            os.stat(journal_snap).st_mtime_ns,
            os.stat(group["archive_path"]).st_mtime_ns)
        self.assertTrue(os.path.isfile(catalog_snap))
        # Cold source removed, catalog tier Frozen, local archive
        # retained under frozen/.
        self.assertFalse(os.path.exists(cold_archive))
        self.assertEqual(group["removed_paths"], [cold_archive])
        self.assertTrue(os.path.isfile(group["archive_path"]))
        self.assertEqual(self.catalog()[ART1]["tier"], "Frozen")

    def test_frozen_file_uri_target(self):
        self.init_library(frozen_remote={
            "enabled": True, "target": "file://" + self.remote,
            "supports_checksum_verify": True})
        self.register("a.bin", _data("a"), ART1)
        self.cold(ART1)
        env = self.transition("frozen", ART1)
        self.assertEqual(env["groups"][0]["result"], "completed")

    def test_frozen_blocked_preconditions(self):
        cases = [
            ({"enabled": False, "target": self.remote,
              "supports_checksum_verify": True},
             "frozen_remote.enabled"),
            ({"enabled": True, "target": None,
              "supports_checksum_verify": True},
             "frozen_remote.target"),
            ({"enabled": True, "target": self.remote,
              "supports_checksum_verify": False},
             "supports_checksum_verify"),
            # S3 targets are implemented since the
            # S3-compatible remote workstream; with no
            # credentials in the environment the refusal
            # names the missing credential variables.
            ({"enabled": True, "target": "s3://bucket/prefix",
              "supports_checksum_verify": True},
             "AWS_ACCESS_KEY_ID"),
            ({"enabled": True, "target": "relative/path",
              "supports_checksum_verify": True},
             "absolute"),
        ]
        for remote_cfg, needle in cases:
            with self.subTest(needle=needle):
                self.setUp()
                self.init_library(frozen_remote=remote_cfg)
                self.register("a.bin", _data("a"), ART1)
                self.cold(ART1)
                rc, env = self.run_cli(
                    "dry-run", "create", "--action", "frozen",
                    ART1,
                    env_extra={
                        "AWS_ACCESS_KEY_ID": "",
                        "AWS_SECRET_ACCESS_KEY": "",
                        "AWS_SESSION_TOKEN": "",
                        "ARTIFACT_LOREKEEPER_S3_ENDPOINT": "",
                        "ARTIFACT_LOREKEEPER_S3_REGION": "",
                        "AWS_REGION": "",
                        "AWS_DEFAULT_REGION": ""})
                self.assertEqual(rc, 2)
                self.assertEqual(env["result"], "blocked")
                self.assertTrue(
                    any(needle in r for r in env["risks"]), env)

    def test_frozen_candidate_must_be_cold(self):
        self.init_library()
        path = self.register("a.bin", _data("a"), ART1)
        dr, env = self.dry_run("frozen", ART1)
        self.assertIn("not_cold_archived",
                      env["candidates"][0]["blockers"])
        rc, env = self.execute(dr)
        self.assertEqual(env["result"], "blocked", env)
        self.assertTrue(os.path.exists(path))
        self.assertNotIn("remote_verify", self.event_types())

    def test_remote_object_collision_refused(self):
        self.init_library()
        self.register("a.bin", _data("a"), ART1)
        env = self.cold(ART1)
        cold_archive = env["groups"][0]["archive_path"]
        dr, _env = self.dry_run("frozen", ART1)
        planted = os.path.join(
            self.remote, f"{dr}-cold-to-frozen.tar.xz")
        with open(planted, "wb") as fh:
            fh.write(b"someone else's object")
        rc, env = self.execute(dr)
        self.assertEqual(env["result"], "blocked", env)
        self.assertIn("transition_fail", self.event_types())
        self.assertNotIn("remote_verify", self.event_types())
        self.assertTrue(os.path.exists(cold_archive))
        with open(planted, "rb") as fh:
            self.assertEqual(fh.read(), b"someone else's object")

    def test_remote_checksum_mismatch_unit(self):
        # Unit-level: the mismatch branch inside D1 is
        # unreachable through the CLI without a racing writer,
        # so drive _upload_frozen with a lying hash for the
        # uploaded temp object.
        self.init_library()
        self.register("a.bin", _data("a"), ART1)
        self.cold(ART1)
        lib = Library(self.home)
        temp_archive = os.path.join(self.tmp, "built.tar.xz")
        with open(temp_archive, "wb") as fh:
            fh.write(_data("archive"))
        plan = {"temp_path": temp_archive,
                "final_path": os.path.join(
                    self.home, "frozen", "DR-x-cold-to-frozen"
                    ".tar.xz")}
        real_hash = cli_mod._streaming_hash

        def lying_hash(path, budget):
            if ".tmp." in path:
                return "0" * 64, True
            return real_hash(path, budget)

        cli_mod._streaming_hash = lying_hash
        try:
            with self.assertRaises(ValueError) as ctx:
                cli_mod._upload_frozen(lib, plan)
        finally:
            cli_mod._streaming_hash = real_hash
        self.assertIn("remote checksum mismatch",
                      str(ctx.exception))
        self.assertEqual(os.listdir(self.remote), [])

    def test_commit_without_remote_verify_refused_unit(self):
        # Unit-level guard: a planted prepare with no following
        # remote_verify cannot commit Frozen.
        self.init_library()
        lib = Library(self.home)
        final = os.path.join(self.home, "frozen",
                             "DR-planted-cold-to-frozen.tar.xz")
        lib.append_event("transition_prepare", ART1, {
            "dry_run_id": "DR-planted",
            "items": [{"entity_id": ART1,
                       "source_path": "/x/cold.tar.xz",
                       "source_sha256": "0" * 64,
                       "archive_member": "art-1.bin"}],
            "temp_archive_path": final + ".tmp",
            "final_archive_path": final,
            "manifest_sha256": "0" * 64,
            "tool": {"name": "tarfile+lzma",
                     "version": "stdlib", "args": []}})
        guard = cli_mod._frozen_commit_guard(
            lib, "DR-planted", final, "1" * 64)
        self.assertIsNotNone(guard)
        self.assertIn("remote_verify", guard)
        lib.append_event("remote_verify", ART1, {
            "archive_path": final,
            "remote_uri": "file:///remote/x.tar.xz",
            "remote_sha256": "1" * 64, "verified": True})
        self.assertIsNone(cli_mod._frozen_commit_guard(
            lib, "DR-planted", final, "1" * 64))
        self.assertIsNotNone(cli_mod._frozen_commit_guard(
            lib, "DR-planted", final, "2" * 64))

    def test_shared_cold_frozen_all_sharers(self):
        self.init_library()
        self.register("a.bin", _data("a"), ART1)
        self.register("b.bin", _data("b"), ART2)
        env = self.cold(ART1, ART2)
        bundle = env["groups"][0]["archive_path"]
        env = self.transition("frozen", ART1, ART2)
        group = env["groups"][0]
        self.assertFalse(os.path.exists(bundle))
        self.assertEqual(group["removed_paths"], [bundle])
        self.assertEqual(group["retained_shared_archives"], [])
        catalog = self.catalog()
        self.assertEqual(catalog[ART1]["tier"], "Frozen")
        self.assertEqual(catalog[ART2]["tier"], "Frozen")

    def test_shared_cold_frozen_partial_repackage(self):
        self.init_library()
        self.register("a.bin", _data("a"), ART1)
        self.register("b.bin", _data("b"), ART2)
        env = self.cold(ART1, ART2)
        bundle = env["groups"][0]["archive_path"]
        dr, env = self.dry_run("frozen", ART1)
        self.assertEqual(env["candidates"][0]["blockers"], [])
        self.assertTrue(any("repackaged" in r
                            for r in env["risks"]), env)
        rc, env = self.execute(dr)
        self.assertEqual(env["result"], "completed", env)
        group = env["groups"][0]
        # Shared bundle intact; sibling untouched at Cold.
        self.assertTrue(os.path.isfile(bundle))
        self.assertEqual(group["removed_paths"], [])
        self.assertEqual(group["retained_shared_archives"],
                         [bundle])
        catalog = self.catalog()
        self.assertEqual(catalog[ART1]["tier"], "Frozen")
        self.assertEqual(catalog[ART2]["tier"], "Cold")
        self.assertEqual(catalog[ART2]["archive_path"], bundle)
        # Dedicated archive carries only the frozen member.
        remote_object = os.path.join(
            self.remote, os.path.basename(group["archive_path"]))
        self.assertTrue(os.path.isfile(remote_object))


class TestFrozenCrash(ReleaseDCase):
    def test_crash_after_remote_verify_before_commit(self):
        self.init_library()
        self.register("a.bin", _data("a"), ART1)
        env = self.cold(ART1)
        cold_archive = env["groups"][0]["archive_path"]
        dr, _env = self.dry_run("frozen", ART1)
        self.execute_kill(
            dr, "frozen.after_remote_verify_before_commit")
        types = self.event_types()
        self.assertIn("remote_verify", types)
        commits = [ev for ev in self.events()
                   if ev["event_type"] == "transition_commit"
                   and ev["payload"]["to_tier"] == "Frozen"]
        self.assertEqual(commits, [])
        self.assertTrue(os.path.exists(cold_archive))
        rc, env = self.run_cli("recover", "transitions")
        self.assertEqual(env["result"], "completed", env)
        self.assertTrue(any("orphan remote object" in r
                            for r in env["risks"]), env)
        self.assertIn("transition_fail", self.event_types())
        self.assertTrue(os.path.exists(cold_archive))
        self.assertEqual(self.catalog()[ART1]["tier"], "Cold")

    def test_crash_after_commit_before_backup(self):
        self.init_library()
        self.register("a.bin", _data("a"), ART1)
        self.register("b.bin", _data("b"), ART2)
        env = self.cold(ART1)
        cold_archive = env["groups"][0]["archive_path"]
        self.cold(ART2)
        dr, _env = self.dry_run("frozen", ART1)
        self.execute_kill(dr, "frozen.after_commit_before_backup")
        self.assertEqual(self.catalog()[ART1]["tier"], "Frozen")
        self.assertTrue(os.path.exists(cold_archive))
        journal_snap = os.path.join(
            self.home, "backups", f"{dr}-journal.jsonl")
        self.assertFalse(os.path.exists(journal_snap))
        # Doctor names the BLOCKED_REQUIRES_OPERATOR state.
        rc, env = self.run_cli("doctor")
        check = [c for c in env["checks"]
                 if c["invariant"] == "frozen_backup"][0]
        self.assertEqual(check["status"], "violation")
        self.assertEqual(check["classification"],
                         "BLOCKED_REQUIRES_OPERATOR")
        # New Frozen work is blocked.
        rc, env = self.run_cli("dry-run", "create", "--action",
                               "frozen", ART2)
        self.assertEqual(env["result"], "blocked", env)
        self.assertTrue(any("backup" in r for r in env["risks"]),
                        env)
        # Recovery does not complete source removal first.
        rc, env = self.run_cli("recover", "transitions")
        self.assertEqual(env["result"], "partial", env)
        self.assertTrue(os.path.exists(cold_archive))
        # Explicit operator completion, then recovery finishes.
        rc, env = self.run_cli(
            "backup", "complete", "--dry-run", dr,
            "--confirm-dry-run", dr, "--approved-by", "gaffer")
        self.assertEqual(env["result"], "completed", env)
        self.assertTrue(os.path.isfile(journal_snap))
        rc, env = self.run_cli("recover", "transitions")
        self.assertEqual(env["result"], "completed", env)
        self.assertFalse(os.path.exists(cold_archive))
        # Frozen work unblocked again.
        dr2, _env = self.dry_run("frozen", ART2)
        rc, env = self.execute(dr2)
        self.assertEqual(env["result"], "completed", env)



    def test_backup_journal_only_partial_coverage_completed(
            self):
        # Crash between the journal and catalog snapshot links
        # leaves journal-only partial coverage: doctor names
        # it, new Frozen work blocks, and backup complete
        # finishes the catalog half under explicit
        # confirmation. A non-covering catalog half is then
        # replaced the same way; the covering journal half is
        # never overwritten.
        self.init_library()
        self.register("a.bin", _data("a"), ART1)
        self.register("b.bin", _data("b"), ART2)
        self.cold(ART1)
        self.cold(ART2)
        dr, _env = self.dry_run("frozen", ART1)
        rc, env = self.execute(dr)
        self.assertEqual(env["result"], "completed", env)
        journal_snap, catalog_snap = \
            env["groups"][0]["backup_paths"]
        with open(journal_snap, "rb") as fh:
            journal_bytes = fh.read()
        os.remove(catalog_snap)
        rc, env = self.run_cli("doctor")
        check = [c for c in env["checks"]
                 if c["invariant"] == "frozen_backup"][0]
        self.assertEqual(check["status"], "violation")
        self.assertEqual(check["classification"],
                         "BLOCKED_REQUIRES_OPERATOR")
        self.assertIn("partial", check["detail"])
        self.assertIn("catalog", check["detail"])
        rc, env = self.run_cli("dry-run", "create", "--action",
                               "frozen", ART2)
        self.assertEqual(env["result"], "blocked", env)
        self.assertTrue(any("backup" in r for r in env["risks"]),
                        env)
        # No completion without explicit confirmation.
        rc, env = self.run_cli("backup", "complete",
                               "--dry-run", dr)
        self.assertEqual(env["result"], "blocked", env)
        self.assertFalse(os.path.exists(catalog_snap))
        rc, env = self.run_cli(
            "backup", "complete", "--dry-run", dr,
            "--confirm-dry-run", dr, "--approved-by", "gaffer")
        self.assertEqual(env["result"], "completed", env)
        self.assertTrue(any(
            "completed missing catalog" in r
            for r in env["risks"]), env)
        self.assertTrue(os.path.isfile(catalog_snap))
        with open(catalog_snap, encoding="utf-8") as fh:
            snap_records = [json.loads(line) for line in fh
                            if line.strip()]
        self.assertIn(ART1, [r.get("entity_id")
                             for r in snap_records])
        with open(journal_snap, "rb") as fh:
            self.assertEqual(fh.read(), journal_bytes)
        rc, env = self.run_cli("doctor")
        check = [c for c in env["checks"]
                 if c["invariant"] == "frozen_backup"][0]
        self.assertEqual(check["status"], "ok")
        # Non-covering catalog half: replaced under the same
        # explicit confirmation, journal half untouched.
        with open(catalog_snap, "wb") as fh:
            fh.write(b"not a catalog snapshot\n")
        rc, env = self.run_cli("doctor")
        check = [c for c in env["checks"]
                 if c["invariant"] == "frozen_backup"][0]
        self.assertEqual(check["status"], "violation")
        rc, env = self.run_cli(
            "backup", "complete", "--dry-run", dr,
            "--confirm-dry-run", dr, "--approved-by", "gaffer")
        self.assertEqual(env["result"], "completed", env)
        self.assertTrue(any(
            "replaced non-covering catalog" in r
            for r in env["risks"]), env)
        with open(journal_snap, "rb") as fh:
            self.assertEqual(fh.read(), journal_bytes)
        rc, env = self.run_cli("doctor")
        check = [c for c in env["checks"]
                 if c["invariant"] == "frozen_backup"][0]
        self.assertEqual(check["status"], "ok")
        # Frozen work unblocked again.
        env = self.transition("frozen", ART2)
        self.assertEqual(env["groups"][0]["result"], "completed")

    def test_backup_noncovering_snapshot_replaced(self):
        # A non-covering snapshot file planted at the journal
        # half path makes the Frozen transition stop at
        # BLOCKED_REQUIRES_OPERATOR; backup complete replaces
        # it under explicit confirmation instead of refusing
        # forever, writes the catalog half, and recovery then
        # finishes source removal. No permanent debt.
        self.init_library()
        self.register("a.bin", _data("a"), ART1)
        env = self.cold(ART1)
        cold_archive = env["groups"][0]["archive_path"]
        dr, _env = self.dry_run("frozen", ART1)
        backups = os.path.join(self.home, "backups")
        os.makedirs(backups, exist_ok=True)
        journal_snap = os.path.join(
            backups, f"{dr}-journal.jsonl")
        catalog_snap = os.path.join(
            backups, f"{dr}-catalog.jsonl")
        with open(journal_snap, "wb") as fh:
            fh.write(b"planted non-covering snapshot\n")
        rc, env = self.execute(dr)
        group = env["groups"][0]
        self.assertEqual(group["result"], "partial", env)
        self.assertEqual(group["classification"],
                         "BLOCKED_REQUIRES_OPERATOR")
        self.assertEqual(self.catalog()[ART1]["tier"], "Frozen")
        self.assertTrue(os.path.exists(cold_archive))
        self.assertFalse(os.path.exists(catalog_snap))
        rc, env = self.run_cli("doctor")
        check = [c for c in env["checks"]
                 if c["invariant"] == "frozen_backup"][0]
        self.assertEqual(check["status"], "violation")
        self.assertIn("journal", check["detail"])
        rc, env = self.run_cli(
            "backup", "complete", "--dry-run", dr,
            "--confirm-dry-run", dr, "--approved-by", "gaffer")
        self.assertEqual(env["result"], "completed", env)
        self.assertTrue(any(
            "replaced non-covering journal" in r
            for r in env["risks"]), env)
        self.assertTrue(any(
            "completed missing catalog" in r
            for r in env["risks"]), env)
        with open(journal_snap, encoding="utf-8") as fh:
            self.assertIn(group["commit_event_id"], fh.read())
        self.assertTrue(os.path.isfile(catalog_snap))
        rc, env = self.run_cli("doctor")
        check = [c for c in env["checks"]
                 if c["invariant"] == "frozen_backup"][0]
        self.assertEqual(check["status"], "ok")
        rc, env = self.run_cli("recover", "transitions")
        self.assertEqual(env["result"], "completed", env)
        self.assertFalse(os.path.exists(cold_archive))


class TestDeletion(ReleaseDCase):
    def test_delete_zone_file_happy_path(self):
        self.init_library()
        path = self.register("a.txt", b"alpha", ART1)
        dr, env = self.dry_run("delete", ART1)
        self.assertEqual(env["candidates"][0]["proposed_action"],
                         "delete")
        self.assertEqual(env["candidates"][0]["blockers"], [])
        rc, env = self.execute(dr, "--reason", "no longer needed")
        self.assertEqual(env["result"], "completed", env)
        self.assertFalse(os.path.exists(path))
        deletion = env["deletions"][0]
        self.assertEqual(deletion["removed_path"], path)
        tomb = [ev for ev in self.events()
                if ev["event_type"] == "tombstone"][0]
        self.assertEqual(tomb["event_id"],
                         deletion["tombstone_event_id"])
        self.assertEqual(tomb["payload"]["reason"],
                         "no longer needed")
        self.assertEqual(tomb["payload"]["dry_run_id"], dr)
        self.assertTrue(self.catalog()[ART1]["deleted"])

    def test_delete_archived_sole_member(self):
        self.init_library()
        self.register("a.bin", _data("a"), ART1)
        env = self.cold(ART1)
        archive = env["groups"][0]["archive_path"]
        dr, _env = self.dry_run("delete", ART1)
        rc, env = self.execute(dr)
        self.assertEqual(env["result"], "completed", env)
        self.assertFalse(os.path.exists(archive))
        self.assertEqual(env["deletions"][0]["removed_path"],
                         archive)
        self.assertTrue(self.catalog()[ART1]["deleted"])

    def test_delete_blocked_when_not_enabled(self):
        self.init_library(deletion_enabled=False)
        path = self.register("a.txt", b"alpha", ART1)
        rc, env = self.run_cli("dry-run", "create", "--action",
                               "delete", ART1)
        self.assertEqual(rc, 2)
        self.assertTrue(any("deletion_enabled" in r
                            for r in env["risks"]), env)
        # A hand-planted delete dry-run is refused at execute,
        # unconsumed.
        dr, _env = self.dry_run("warm", ART1)
        doc = self.dry_run_doc(dr)
        doc["candidates"][0]["proposed_action"] = "delete"
        with open(os.path.join(self.home, "dry-runs",
                               dr + ".json"), "w",
                  encoding="utf-8") as fh:
            json.dump(doc, fh)
        rc, env = self.execute(dr)
        self.assertEqual(env["result"], "blocked", env)
        self.assertFalse(self.dry_run_doc(dr)["consumed"])
        self.assertTrue(os.path.exists(path))

    def test_delete_blockers_pinned_suspect_unverified(self):
        self.init_library()
        self.register("a.txt", b"alpha", ART1)
        path2 = self.register("b.txt", b"beta", ART2)
        rc, env = self.run_cli("artifact", "pin", ART1)
        self.assertEqual(env["result"], "completed", env)
        with open(path2, "wb") as fh:
            fh.write(b"tampered")
        rc, env = self.run_cli("audit")
        self.assertIn("audit_suspect", self.event_types())
        lib = Library(self.home)
        path3 = os.path.join(self.zone, "c.txt")
        with open(path3, "wb") as fh:
            fh.write(b"gamma")
        lib.append_event("create", ART3, {
            "path": path3, "size": 5, "sha256": None,
            "hash_status": "legacy_unverified",
            "summary": "c", "summary_evidence": "content_read",
            "refs": [], "legacy": True})
        lib.rebuild()
        dr, env = self.dry_run("delete", ART1, ART2, ART3)
        by_id = {c["entity_id"]: c for c in env["candidates"]}
        self.assertIn("pinned", by_id[ART1]["blockers"])
        self.assertIn("suspect", by_id[ART2]["blockers"])
        self.assertTrue(any(b.startswith("hash_status:")
                            for b in by_id[ART3]["blockers"]),
                        by_id[ART3])
        rc, env = self.execute(dr)
        self.assertEqual(env["result"], "blocked", env)
        self.assertNotIn("tombstone", self.event_types())
        self.assertTrue(os.path.exists(path3))

    def test_delete_shared_archive_partial_and_all(self):
        self.init_library()
        self.register("a.bin", _data("a"), ART1)
        self.register("b.bin", _data("b"), ART2)
        env = self.cold(ART1, ART2)
        bundle = env["groups"][0]["archive_path"]
        dr, env = self.dry_run("delete", ART1)
        self.assertIn("shared_archive",
                      env["candidates"][0]["blockers"])
        rc, env = self.execute(dr)
        self.assertEqual(env["result"], "blocked", env)
        self.assertTrue(os.path.isfile(bundle))
        self.assertNotIn("tombstone", self.event_types())
        dr, _env = self.dry_run("delete", ART1, ART2)
        rc, env = self.execute(dr)
        self.assertEqual(env["result"], "completed", env)
        self.assertFalse(os.path.exists(bundle))
        self.assertEqual(len(env["deletions"]), 2)
        catalog = self.catalog()
        self.assertTrue(catalog[ART1]["deleted"])
        self.assertTrue(catalog[ART2]["deleted"])

    def test_reheat_resets_deletion_approval(self):
        self.init_library()
        path = self.register("a.bin", _data("a"), ART1)
        env = self.transition("warm", ART1)
        warm_archive = env["groups"][0]["archive_path"]
        dr, _env = self.dry_run("delete", ART1)
        rc, env = self.run_cli(
            "reheat", ART1, "--confirm-entity", ART1,
            "--approved-by", "gaffer")
        self.assertEqual(env["result"], "completed", env)
        self.assertTrue(os.path.exists(path))
        rc, env = self.execute(dr)
        self.assertEqual(env["result"], "blocked", env)
        self.assertTrue(any("reheat" in s["reason"]
                            for s in env["skipped"]), env)
        self.assertTrue(os.path.exists(path))
        self.assertNotIn("tombstone", self.event_types())
        # A new deletion dry-run from the reheated state is
        # blocked by the orphan Warm archive the reheat left
        # behind: its manifest still carries the member bytes.
        self.assertTrue(os.path.isfile(warm_archive))
        dr2, env = self.dry_run("delete", ART1)
        self.assertIn("orphan_archive_membership",
                      env["candidates"][0]["blockers"])
        rc, env = self.execute(dr2)
        self.assertEqual(env["result"], "blocked", env)
        self.assertTrue(any(
            "orphan_archive_membership" in item["reason"]
            for item in env["skipped"]), env)
        self.assertTrue(os.path.exists(path))
        self.assertNotIn("tombstone", self.event_types())
        # Operator removes the orphan archive; verified
        # absence unblocks deletion of the reheated file.
        os.remove(warm_archive)
        dr3, env = self.dry_run("delete", ART1)
        self.assertEqual(env["candidates"][0]["blockers"], [])
        rc, env = self.execute(dr3)
        self.assertEqual(env["result"], "completed", env)
        self.assertFalse(os.path.exists(path))

    def test_delete_execute_without_confirmation(self):
        self.init_library()
        path = self.register("a.txt", b"alpha", ART1)
        dr, _env = self.dry_run("delete", ART1)
        rc, env = self.run_cli("execute", "--dry-run", dr)
        self.assertEqual(rc, 2)
        self.assertEqual(env["result"], "blocked")
        self.assertFalse(self.dry_run_doc(dr)["consumed"])
        self.assertTrue(os.path.exists(path))

    def test_delete_relation_brake(self):
        self.init_library()
        self.register("b.txt", b"beta", ART2)
        self.register("a.txt", b"alpha", ART1, refs=[ART2])
        dr, env = self.dry_run("delete", ART2)
        self.assertIn("relation_brake",
                      env["candidates"][0]["blockers"])
        rc, env = self.execute(dr)
        self.assertEqual(env["result"], "blocked", env)
        self.assertNotIn("tombstone", self.event_types())

    def test_delete_frozen_blocked_while_remote_copy_present(self):
        self.init_library()
        self.register("a.bin", _data("a"), ART1)
        self.cold(ART1)
        env = self.transition("frozen", ART1)
        group = env["groups"][0]
        remote_object = os.path.join(
            self.remote, os.path.basename(group["archive_path"]))
        dr, env = self.dry_run("delete", ART1)
        self.assertIn("frozen_remote_copy_present",
                      env["candidates"][0]["blockers"])
        rc, env = self.execute(dr)
        self.assertEqual(env["result"], "blocked", env)
        self.assertTrue(os.path.isfile(group["archive_path"]))
        self.assertNotIn("tombstone", self.event_types())
        # Operator removes the remote copy; verified absence
        # unblocks local deletion under a new dry-run.
        os.remove(remote_object)
        dr, env = self.dry_run("delete", ART1)
        self.assertEqual(env["candidates"][0]["blockers"], [])
        rc, env = self.execute(dr)
        self.assertEqual(env["result"], "completed", env)
        self.assertFalse(os.path.exists(group["archive_path"]))
        self.assertTrue(self.catalog()[ART1]["deleted"])


    def test_delete_reheated_frozen_blocked_while_remote_present(
            self):
        # Libero circumvention (a): reheating orphans the
        # remote object; deleting the reheated zone file must
        # still block while that copy exists, at any tier.
        self.init_library()
        path = self.register("a.bin", _data("a"), ART1)
        self.cold(ART1)
        env = self.transition("frozen", ART1)
        group = env["groups"][0]
        remote_object = os.path.join(
            self.remote, os.path.basename(group["archive_path"]))
        rc, env = self.run_cli(
            "reheat", ART1, "--confirm-entity", ART1,
            "--approved-by", "gaffer")
        self.assertEqual(env["result"], "completed", env)
        self.assertTrue(os.path.isfile(path))
        self.assertTrue(os.path.isfile(remote_object))
        dr, env = self.dry_run("delete", ART1)
        self.assertIn("frozen_remote_copy_present",
                      env["candidates"][0]["blockers"])
        rc, env = self.execute(dr)
        self.assertEqual(env["result"], "blocked", env)
        self.assertTrue(any(
            "frozen_remote_copy_present" in item["reason"]
            for item in env["skipped"]), env)
        self.assertTrue(os.path.isfile(path))
        self.assertNotIn("tombstone", self.event_types())
        # Operator removes the remote copy; deletion still
        # blocks on the orphan local Frozen archive the
        # reheat left under frozen/ -- its manifest still
        # carries the member bytes inside the library home.
        os.remove(remote_object)
        self.assertTrue(os.path.isfile(group["archive_path"]))
        dr, env = self.dry_run("delete", ART1)
        blockers = env["candidates"][0]["blockers"]
        self.assertNotIn("frozen_remote_copy_present", blockers)
        self.assertIn("orphan_archive_membership", blockers)
        rc, env = self.execute(dr)
        self.assertEqual(env["result"], "blocked", env)
        self.assertTrue(any(
            "orphan_archive_membership" in item["reason"]
            for item in env["skipped"]), env)
        self.assertTrue(os.path.isfile(path))
        self.assertNotIn("tombstone", self.event_types())
        # Operator removes the orphan archive too; verified
        # absence of both copies unblocks deletion.
        os.remove(group["archive_path"])
        dr, env = self.dry_run("delete", ART1)
        self.assertEqual(env["candidates"][0]["blockers"], [])
        rc, env = self.execute(dr)
        self.assertEqual(env["result"], "completed", env)
        self.assertFalse(os.path.exists(path))
        self.assertTrue(self.catalog()[ART1]["deleted"])

    def test_delete_execute_revalidation_remote_copy_reappears(
            self):
        # The remote-copy check runs at execute revalidation,
        # not only at dry-run create.
        self.init_library()
        self.register("a.bin", _data("a"), ART1)
        self.cold(ART1)
        env = self.transition("frozen", ART1)
        group = env["groups"][0]
        remote_object = os.path.join(
            self.remote, os.path.basename(group["archive_path"]))
        os.remove(remote_object)
        dr, env = self.dry_run("delete", ART1)
        self.assertEqual(env["candidates"][0]["blockers"], [])
        shutil.copyfile(group["archive_path"], remote_object)
        rc, env = self.execute(dr)
        self.assertEqual(env["result"], "blocked", env)
        self.assertTrue(any(
            "frozen_remote_copy_present" in item["reason"]
            for item in env["skipped"]), env)
        self.assertTrue(os.path.isfile(group["archive_path"]))
        self.assertNotIn("tombstone", self.event_types())

    def test_delete_execute_revalidation_orphan_reappears(self):
        # The orphan-archive check runs at execute
        # revalidation, not only at dry-run create: an orphan
        # restored after a clean dry-run blocks execution.
        self.init_library()
        path = self.register("a.bin", _data("a"), ART1)
        env = self.transition("warm", ART1)
        warm_archive = env["groups"][0]["archive_path"]
        rc, env = self.run_cli(
            "reheat", ART1, "--confirm-entity", ART1,
            "--approved-by", "gaffer")
        self.assertEqual(env["result"], "completed", env)
        stash = os.path.join(self.tmp, "orphan-stash.zip")
        shutil.copyfile(warm_archive, stash)
        os.remove(warm_archive)
        dr, env = self.dry_run("delete", ART1)
        self.assertEqual(env["candidates"][0]["blockers"], [])
        shutil.copyfile(stash, warm_archive)
        rc, env = self.execute(dr)
        self.assertEqual(env["result"], "blocked", env)
        self.assertTrue(any(
            "orphan_archive_membership" in item["reason"]
            for item in env["skipped"]), env)
        self.assertTrue(os.path.isfile(path))
        self.assertNotIn("tombstone", self.event_types())

    def test_delete_unreadable_orphan_archive_unverifiable(self):
        # An orphan archive whose manifest cannot be read
        # blocks as unverifiable, mirroring the retained-
        # archive handling: absence of membership cannot be
        # proven from a refused archive.
        self.init_library()
        path = self.register("a.txt", b"alpha", ART1)
        corrupt = os.path.join(self.home, "warm",
                               "planted-corrupt.zip")
        with open(corrupt, "wb") as fh:
            fh.write(b"not a zip archive")
        dr, env = self.dry_run("delete", ART1)
        self.assertIn("orphan_archive_membership_unverifiable",
                      env["candidates"][0]["blockers"])
        rc, env = self.execute(dr)
        self.assertEqual(env["result"], "blocked", env)
        self.assertTrue(os.path.isfile(path))
        self.assertNotIn("tombstone", self.event_types())
        os.remove(corrupt)
        dr, env = self.dry_run("delete", ART1)
        self.assertEqual(env["candidates"][0]["blockers"], [])
        rc, env = self.execute(dr)
        self.assertEqual(env["result"], "completed", env)
        self.assertFalse(os.path.exists(path))

    def test_delete_partial_sharer_frozen_blocked_by_retained(
            self):
        # Libero circumvention (b): A repackaged out of a
        # shared Cold bundle to Frozen; the retained bundle
        # still carries A's member bytes, so deleting A blocks
        # even after the remote copy is removed.
        self.init_library()
        self.register("a.bin", _data("a"), ART1)
        self.register("b.bin", _data("b"), ART2)
        env = self.cold(ART1, ART2)
        bundle = env["groups"][0]["archive_path"]
        env = self.transition("frozen", ART1)
        group = env["groups"][0]
        remote_object = os.path.join(
            self.remote, os.path.basename(group["archive_path"]))
        self.assertTrue(os.path.isfile(bundle))
        dr, env = self.dry_run("delete", ART1)
        blockers = env["candidates"][0]["blockers"]
        self.assertIn("frozen_remote_copy_present", blockers)
        self.assertIn("retained_archive_membership", blockers)
        os.remove(remote_object)
        dr, env = self.dry_run("delete", ART1)
        blockers = env["candidates"][0]["blockers"]
        self.assertNotIn("frozen_remote_copy_present", blockers)
        self.assertIn("retained_archive_membership", blockers)
        rc, env = self.execute(dr)
        self.assertEqual(env["result"], "blocked", env)
        self.assertTrue(any(
            "retained_archive_membership" in item["reason"]
            for item in env["skipped"]), env)
        self.assertTrue(os.path.isfile(group["archive_path"]))
        self.assertTrue(os.path.isfile(bundle))
        self.assertNotIn("tombstone", self.event_types())

    def test_delete_last_sharer_of_retained_bundle_allowed(self):
        # Converse: B is the last catalog sharer of the
        # retained bundle after A repackaged out; deleting B
        # destroys the bundle (only a stale copy of A, which
        # retains Frozen + remote copies) and stays allowed.
        # A then becomes deletable once its remote copy goes.
        self.init_library()
        self.register("a.bin", _data("a"), ART1)
        self.register("b.bin", _data("b"), ART2)
        env = self.cold(ART1, ART2)
        bundle = env["groups"][0]["archive_path"]
        env = self.transition("frozen", ART1)
        group = env["groups"][0]
        remote_object = os.path.join(
            self.remote, os.path.basename(group["archive_path"]))
        dr, env = self.dry_run("delete", ART2)
        self.assertEqual(env["candidates"][0]["blockers"], [])
        rc, env = self.execute(dr)
        self.assertEqual(env["result"], "completed", env)
        self.assertFalse(os.path.exists(bundle))
        self.assertTrue(self.catalog()[ART2]["deleted"])
        self.assertEqual(self.catalog()[ART1]["tier"], "Frozen")
        self.assertTrue(os.path.isfile(group["archive_path"]))
        self.assertTrue(os.path.isfile(remote_object))
        os.remove(remote_object)
        dr, env = self.dry_run("delete", ART1)
        self.assertEqual(env["candidates"][0]["blockers"], [])
        rc, env = self.execute(dr)
        self.assertEqual(env["result"], "completed", env)
        self.assertTrue(self.catalog()[ART1]["deleted"])

    def test_mixed_action_dry_run_refused_unconsumed(self):
        self.init_library()
        self.register("a.txt", b"alpha", ART1)
        self.register("b.txt", b"beta", ART2)
        dr, _env = self.dry_run("warm", ART1, ART2)
        doc = self.dry_run_doc(dr)
        doc["candidates"][1]["proposed_action"] = "delete"
        with open(os.path.join(self.home, "dry-runs",
                               dr + ".json"), "w",
                  encoding="utf-8") as fh:
            json.dump(doc, fh)
        rc, env = self.execute(dr)
        self.assertEqual(env["result"], "blocked", env)
        self.assertFalse(self.dry_run_doc(dr)["consumed"])


class TestDeletionCrash(ReleaseDCase):
    def test_crash_after_removal_before_tombstone(self):
        self.init_library()
        path = self.register("a.txt", b"alpha", ART1)
        dr, _env = self.dry_run("delete", ART1)
        self.execute_kill(dr, "delete.after_removal_before_"
                              "tombstone")
        self.assertFalse(os.path.exists(path))
        self.assertNotIn("tombstone", self.event_types())
        rc, env = self.run_cli("doctor")
        check = [c for c in env["checks"]
                 if c["invariant"] == "deletion_recovery"][0]
        self.assertEqual(check["status"], "violation")
        self.assertEqual(check["classification"],
                         "RECOVERABLE_AUTOMATICALLY")
        rc, env = self.run_cli("recover", "transitions")
        self.assertEqual(env["result"], "completed", env)
        self.assertIn("tombstone", self.event_types())
        self.assertTrue(self.catalog()[ART1]["deleted"])
        # Idempotent: a second recovery appends nothing.
        before = len(self.events())
        rc, env = self.run_cli("recover", "transitions")
        self.assertEqual(env["result"], "completed", env)
        self.assertEqual(len(self.events()), before)


class TestGates(ReleaseDCase):
    def test_capabilities_on_and_doctor_failpoints(self):
        self.init_library()
        rc, env = self.run_cli("status")
        caps = env["capabilities"]
        self.assertTrue(caps["frozen_transition"])
        self.assertTrue(caps["deletion"])
        rc, env = self.run_cli(
            "doctor",
            env_extra={"LOREKEEPER_FAILPOINT":
                       "frozen.during_upload"})
        check = [c for c in env["checks"]
                 if c["invariant"] == "failpoints"][0]
        self.assertEqual(check["status"], "violation")
        self.assertIn("not a test build", check["detail"])
        rc, env = self.run_cli(
            "doctor",
            env_extra={"ARTIFACT_LOREKEEPER_TEST_BUILD": "1",
                       "LOREKEEPER_FAILPOINT":
                           "delete.after_removal_before_"
                           "tombstone"})
        check = [c for c in env["checks"]
                 if c["invariant"] == "failpoints"][0]
        self.assertEqual(check["status"], "violation")
        self.assertIn("ACTIVE", check["detail"])


if __name__ == "__main__":
    unittest.main()
