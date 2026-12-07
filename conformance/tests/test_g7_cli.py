"""G7 — the v2 CLI (Release A stage 1) exercised as a real subprocess.

Every test drives ``scripts/artifact-lorekeeper`` in a fresh process,
exactly as an agent host would: the CLI is one process per invocation,
so cross-process behaviour (persistent sweep cursor, seeded-RNG
regressions, envelope discipline) is only visible at this level.
In-process unit tests for the vocabulary resolver live here too.
"""

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from refimpl import Library  # noqa: E402
from refimpl import vocabulary as V  # noqa: E402

REPO_ROOT = os.path.dirname(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))))
LAUNCHER = os.path.join(REPO_ROOT, "scripts", "artifact-lorekeeper")
ART1 = "art_0000000000000001"
PRJ1 = "prj_0000000000000001"
PRJ2 = "prj_0000000000000002"


def _sha(data):
    return hashlib.sha256(data).hexdigest()


class CliCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="lorekeeper-cli-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.home = os.path.join(self.tmp, "lib")
        self.zone = os.path.join(self.tmp, "zone")
        os.makedirs(self.zone)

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

    def init_active(self):
        rc, env = self.run_cli("init", "--zone", self.zone)
        self.assertEqual(env["result"], "completed", env)
        rc, env = self.run_cli("policy", "approve")
        self.assertEqual(env["result"], "completed", env)
        return env

    def write_zone(self, name, data):
        path = os.path.join(self.zone, name)
        with open(path, "wb") as fh:
            fh.write(data)
        return path

    def catalog_records(self):
        records = {}
        with open(os.path.join(self.home, "catalog.jsonl"),
                  encoding="utf-8") as fh:
            for line in fh:
                obj = json.loads(line)
                if "entity_id" in obj:
                    records[obj["entity_id"]] = obj
        return records

    def make_project(self, name, features, files=None):
        root = os.path.join(self.tmp, name)
        os.makedirs(root, exist_ok=True)
        for rel, data in (files or {}).items():
            path = os.path.join(root, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as fh:
                fh.write(data)
        return root


class TestLifecycle(CliCase):
    def test_init_approve_register_readback(self):
        rc, env = self.run_cli("init", "--zone", self.zone)
        self.assertEqual(rc, 0)
        self.assertEqual(env["policy_status"], "INACTIVE")
        self.assertEqual(env["next_action"], "policy approve")
        # The activation gate refuses cataloging before approval.
        path = self.write_zone("note.txt", b"hello")
        rc, env = self.run_cli(
            "artifact", "register", path, "--summary", "a note",
            "--summary-evidence", "content_read", "--entity-id", ART1)
        self.assertEqual(env["result"], "blocked")
        self.assertEqual(rc, 2)
        rc, env = self.run_cli("policy", "approve")
        self.assertEqual(env["result"], "completed")
        rc, env = self.run_cli(
            "artifact", "register", path, "--summary", "a note",
            "--summary-evidence", "content_read", "--entity-id", ART1)
        self.assertEqual(env["result"], "completed", env)
        self.assertEqual(env["entity"]["hash_status"],
                         "baseline_recorded")
        records = self.catalog_records()
        self.assertIn(ART1, records)
        self.assertEqual(records[ART1]["origin"], "born")
        rc, env = self.run_cli("status")
        self.assertEqual(env["policy_status"], "ACTIVE")
        self.assertTrue(env["active"])
        self.assertEqual(env["catalog_status"], "ok")
        rc, env = self.run_cli("artifact", "access", ART1)
        self.assertEqual(env["result"], "completed", env)
        self.assertFalse(env["entity"] and env["tamper_detected"])

    def test_rapid_init_approve_distinct_event_ids(self):
        # Regression: the core's fixed RNG seed is a test feature; the
        # CLI seeds from OS entropy, so back-to-back processes in the
        # same second must not collide on event_id.
        self.init_active()
        ids = []
        with open(os.path.join(self.home, "journal.jsonl"),
                  encoding="utf-8") as fh:
            for line in fh:
                ids.append(json.loads(line)["event_id"])
        self.assertEqual(len(ids), len(set(ids)), ids)
        self.assertEqual(len(ids), 2)

    def test_checksum_backfill_matched(self):
        self.init_active()
        path = self.write_zone("checksummed.txt", b"stable bytes")
        rc, env = self.run_cli(
            "artifact", "register", path, "--summary", "checksummed",
            "--summary-evidence", "content_read", "--entity-id", ART1)
        self.assertEqual(env["result"], "completed", env)
        rc, env = self.run_cli("artifact", "checksum-backfill", ART1)
        self.assertEqual(rc, 0, env)
        self.assertEqual(env["result"], "completed", env)
        self.assertEqual(env["backfill_result"], "matched", env)
        self.assertEqual(self.catalog_records()[ART1]["sha256"],
                         _sha(b"stable bytes"))

    def test_checksum_backfill_baseline_recorded(self):
        rc, env = self.run_cli("init", "--zone", self.zone)
        self.assertEqual(env["result"], "completed", env)
        # Make registration oversized before approval binds the policy
        # checksum, leaving a null recorded sha for backfill to supply.
        policy_path = os.path.join(self.home, "policy.json")
        with open(policy_path, encoding="utf-8") as fh:
            policy = json.load(fh)
        policy["hash_cap_bytes"] = 3
        with open(policy_path, "w", encoding="utf-8") as fh:
            json.dump(policy, fh, indent=1, sort_keys=True)
        rc, env = self.run_cli("policy", "approve")
        self.assertEqual(env["result"], "completed", env)
        data = b"larger than the temporary hash cap"
        path = self.write_zone("oversized.txt", data)
        rc, env = self.run_cli(
            "artifact", "register", path, "--summary", "oversized",
            "--summary-evidence", "content_read", "--entity-id", ART1)
        self.assertEqual(env["result"], "completed", env)
        self.assertIsNone(self.catalog_records()[ART1]["sha256"])
        rc, env = self.run_cli("artifact", "checksum-backfill", ART1)
        self.assertEqual(rc, 0, env)
        self.assertEqual(env["result"], "completed", env)
        self.assertEqual(env["backfill_result"], "baseline_recorded",
                         env)
        self.assertEqual(self.catalog_records()[ART1]["sha256"],
                         _sha(data))

    def test_register_duplicate_path_refused(self):
        self.init_active()
        path = self.write_zone("dup.txt", b"data")
        rc, env = self.run_cli(
            "artifact", "register", path, "--summary", "first",
            "--summary-evidence", "content_read", "--entity-id", ART1)
        self.assertEqual(env["result"], "completed")
        rc, env = self.run_cli(
            "artifact", "register", path, "--summary", "second",
            "--summary-evidence", "content_read")
        self.assertEqual(env["result"], "blocked")
        self.assertIn("already cataloged", env["risks"][0])


class TestSweep(CliCase):
    def test_orphan_registered_swept_at_baseline(self):
        self.init_active()
        path = self.write_zone("orphan.bin", b"orphan bytes")
        rc, env = self.run_cli("sweep", "--stability-interval", "0.05")
        self.assertEqual(env["result"], "completed", env)
        self.assertEqual(len(env["created"]), 1)
        by_path = {rec["path_or_root"]: rec
                   for rec in self.catalog_records().values()}
        rec = by_path[path]
        self.assertEqual(rec["origin"], "swept")
        self.assertEqual(rec["hash_status"], "baseline_recorded")
        self.assertEqual(rec["summary_evidence"], "filename_inferred")
        rc, env = self.run_cli("sweep", "--stability-interval", "0.05")
        self.assertEqual(env["created"], [])

    def test_cursor_persists_across_processes(self):
        rc, env = self.run_cli("init", "--zone", self.zone)
        self.assertEqual(env["result"], "completed")
        # Bound the scan BEFORE approval binds the policy sha.
        policy_path = os.path.join(self.home, "policy.json")
        with open(policy_path, encoding="utf-8") as fh:
            policy = json.load(fh)
        policy["scan_limits"]["max_files"] = 1
        with open(policy_path, "w", encoding="utf-8") as fh:
            json.dump(policy, fh, indent=1, sort_keys=True)
        rc, env = self.run_cli("policy", "approve")
        self.assertEqual(env["result"], "completed", env)
        for name in ("a.txt", "b.txt", "c.txt"):
            self.write_zone(name, name.encode())
        created_total = 0
        cursors = []
        for _ in range(3):
            rc, env = self.run_cli("sweep", "--stability-interval",
                                   "0.05")
            self.assertEqual(env["result"], "partial", env)
            self.assertEqual(len(env["created"]), 1, env)
            created_total += len(env["created"])
            with open(os.path.join(self.home, "sweep-state.json"),
                      encoding="utf-8") as fh:
                cursors.append(json.load(fh)["cursor"])
        self.assertEqual(created_total, 3)
        # Each fresh process resumed AFTER the previous one's cursor
        # instead of restarting at the first path.
        self.assertEqual(len(set(cursors)), 3, cursors)
        rc, env = self.run_cli("sweep", "--stability-interval", "0.05")
        self.assertEqual(env["created"], [])


class TestSearch(CliCase):
    def _register_auth_project(self, entity_id=PRJ1, with_sha=True):
        data = b"def login():\n    pass\n"
        root = self.make_project("proj-auth", None,
                                 {"auth.py": data})
        feature = {"capability": "authentication",
                   "pattern": "session login",
                   "evidence": "content_read",
                   "files": [{"rel_path": "auth.py",
                              "sha256": _sha(data) if with_sha
                              else None}]}
        rc, env = self.run_cli(
            "project", "register", root, "--name", "proj-auth",
            "--non-git-acknowledged", "--entity-id", entity_id,
            "--features", json.dumps([feature]))
        self.assertEqual(env["result"], "completed", env)
        return root

    def test_verified_hit_and_miss_classes(self):
        self.init_active()
        self._register_auth_project()
        bare = self.make_project("proj-bare", None)
        rc, env = self.run_cli(
            "project", "register", bare, "--name", "proj-bare",
            "--non-git-acknowledged", "--entity-id", PRJ2)
        self.assertEqual(env["result"], "completed", env)
        rc, env = self.run_cli("search", "login")
        self.assertEqual(env["outcome"], "verified_hit", env)
        self.assertEqual(env["hits"][0]["trust"], "verified")
        self.assertEqual(
            env["query_plan"]["canonical_capabilities"],
            ["authentication"])
        # The bare project has no feature map, so absence cannot be
        # conclusive yet.
        rc, env = self.run_cli("search", "zzz-no-such-topic")
        self.assertEqual(env["outcome"], "bounded_miss", env)
        self.assertEqual(env["project_search"]["without_feature_map"],
                         1)
        # Complete the bare project's map; now the same miss is
        # conclusive: every D8 condition genuinely holds.
        feature = {"capability": "caching", "pattern": "redis cache",
                   "evidence": "user_stated", "files": []}
        rc, env = self.run_cli(
            "project", "feature-upsert", PRJ2, "--features",
            json.dumps([feature]))
        self.assertEqual(env["result"], "completed", env)
        rc, env = self.run_cli("search", "zzz-no-such-topic")
        self.assertEqual(env["outcome"], "conclusive_miss", env)
        self.assertTrue(all(
            env["conclusive_conditions"].values()), env)

    def test_claimed_hit(self):
        self.init_active()
        self._register_auth_project(with_sha=False)
        rc, env = self.run_cli("search", "authentication")
        self.assertEqual(env["outcome"], "claimed_hit", env)
        self.assertEqual(env["hits"][0]["trust"], "claimed")
        self.assertEqual(env["hits"][0]["files"][0]["status"],
                         "unverified")


class TestRebuildManifestDoctor(CliCase):
    def test_rebuild_after_catalog_delete_byte_identical(self):
        self.init_active()
        path = self.write_zone("keep.txt", b"keep me")
        rc, env = self.run_cli(
            "artifact", "register", path, "--summary", "keep",
            "--summary-evidence", "content_read", "--entity-id", ART1)
        self.assertEqual(env["result"], "completed")
        catalog_path = os.path.join(self.home, "catalog.jsonl")
        with open(catalog_path, "rb") as fh:
            before = fh.read()
        os.remove(catalog_path)
        os.remove(os.path.join(self.home, "malformed_lines.jsonl"))
        rc, env = self.run_cli("rebuild")
        self.assertEqual(env["result"], "completed", env)
        with open(catalog_path, "rb") as fh:
            self.assertEqual(fh.read(), before)

    def test_matrix_command_names(self):
        self.init_active()
        path = self.write_zone("named.txt", b"named commands")
        rc, env = self.run_cli(
            "artifact", "register", path, "--summary", "named",
            "--summary-evidence", "content_read", "--entity-id", ART1)
        self.assertEqual(env["result"], "completed", env)
        rc, env = self.run_cli(
            "artifact", "refs-update", ART1, "--add",
            "art_0000000000000002")
        self.assertEqual(rc, 0, env)
        self.assertEqual(env["result"], "completed", env)
        self.assertIn("art_0000000000000002",
                      self.catalog_records()[ART1]["refs"])
        rc, env = self.run_cli("manifest", "generate")
        self.assertEqual(rc, 0, env)
        self.assertEqual(env["result"], "completed", env)
        self.assertIn("catalog_sha256", env["manifest"])

    def test_manifest_matches_catalog(self):
        self.init_active()
        rc, env = self.run_cli("manifest")
        self.assertEqual(env["result"], "completed", env)
        with open(os.path.join(self.home, "catalog.jsonl"),
                  "rb") as fh:
            digest = hashlib.sha256(fh.read()).hexdigest()
        self.assertEqual(env["manifest"]["catalog_sha256"], digest)
        self.assertTrue(env["catalog_file_current"])
        with open(os.path.join(self.home, "manifest.json"),
                  encoding="utf-8") as fh:
            on_disk = json.load(fh)
        self.assertEqual(on_disk["writer"]["name"],
                         "artifact-lorekeeper")

    def test_doctor_and_preflight_on_fresh_library(self):
        self.init_active()
        rc, env = self.run_cli("doctor")
        self.assertEqual(rc, 0)
        self.assertEqual(env["result"], "read-only")
        by_name = {c["invariant"]: c for c in env["checks"]}
        self.assertEqual(by_name["registry_schema_alignment"]
                         ["status"], "ok")
        self.assertEqual(by_name["policy_activation"]["status"], "ok")
        self.assertEqual(by_name["failpoints"]["status"], "ok")
        rc, env = self.run_cli("writer", "preflight")
        self.assertTrue(env["would_accept"], env)
        self.assertEqual(env["contract_version_found"], 1)


class TestVocabulary(unittest.TestCase):
    def test_ambiguous_alias_returns_all_candidates(self):
        caps = {
            "alpha": {"aliases": ["shared"], "source": "core"},
            "beta": {"aliases": ["shared"], "source": "core"},
        }
        vocab = V.Vocabulary(caps, ["test@1"])
        res = vocab.resolve("shared")
        self.assertEqual(res["status"], "ambiguous")
        self.assertEqual(res["candidates"], ["alpha", "beta"])
        self.assertIsNone(res["canonical"])

    def test_extension_collision_fails_closed(self):
        tmp = tempfile.mkdtemp(prefix="lorekeeper-vocab-")
        self.addCleanup(shutil.rmtree, tmp, True)
        lib = Library(os.path.join(tmp, "lib"))
        os.makedirs(lib.home)
        with open(os.path.join(lib.home, "vocabulary.json"),
                  "w", encoding="utf-8") as fh:
            json.dump({"extensions": [{
                "id": "local@1",
                "capabilities": [{"name": "authentication",
                                  "aliases": ["sign-in-2"]}]}]}, fh)
        with self.assertRaises(V.VocabularyError):
            V.load_library_vocabulary(lib)

    def test_extension_adds_capability(self):
        tmp = tempfile.mkdtemp(prefix="lorekeeper-vocab-")
        self.addCleanup(shutil.rmtree, tmp, True)
        lib = Library(os.path.join(tmp, "lib"))
        os.makedirs(lib.home)
        with open(os.path.join(lib.home, "vocabulary.json"),
                  "w", encoding="utf-8") as fh:
            json.dump({"extensions": [{
                "id": "local@1",
                "capabilities": [{
                    "name": "student-verification",
                    "parent": "identity",
                    "aliases": ["eligibility"]}]}]}, fh)
        vocab, ids = V.load_library_vocabulary(lib)
        self.assertEqual(ids, ["local@1"])
        res = vocab.resolve("eligibility")
        self.assertEqual(res["status"], "resolved")
        self.assertEqual(res["canonical"], "student-verification")
        self.assertEqual(res["basis"], "library_alias")


if __name__ == "__main__":
    unittest.main()
