"""G8 — deterministic crash injection at the ten append/rebuild
kill boundaries (pk-000414 D5 promotion gate; pk-000415 2.2).

A controller starts the CLI as a subprocess under the D17
test-build gate with one named failpoint. The child announces the
boundary on a pipe (no sleeps, no timing guesses), the controller
reads the announcement, sends SIGKILL, then inspects the durable
state a fresh process would find, classifies it against the
matrix's five-class taxonomy, and runs the named recovery path.
Every fixture must converge with NO manual journal editing.

The harness is required to be capable of failing, and proves it:
negative controls assert that a failpoint that never fires and a
wrong expected classification are both reported as failures.
"""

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

REPO_ROOT = os.path.dirname(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))))
LAUNCHER = os.path.join(REPO_ROOT, "scripts", "artifact-lorekeeper")

BASE = "art_00000000000000ba"
NEW = "art_00000000000000c1"
PRJ = "prj_00000000000000c2"

EXPECTED = {
    "append.before_open": "CLEAN",
    "append.after_partial_write": "RECOVERABLE_AUTOMATICALLY",
    "append.after_write_before_fsync": "RECOVERABLE_AUTOMATICALLY",
    "append.after_fsync_before_verify": "RECOVERABLE_AUTOMATICALLY",
    "append.after_verify_before_rebuild": "RECOVERABLE_AUTOMATICALLY",
    "rebuild.during_catalog_write": "CLEAN",
    "rebuild.after_catalog_fsync_before_rename": "CLEAN",
    "rebuild.after_rename_before_dir_fsync": "RECOVERABLE_AUTOMATICALLY",
    "rebuild.after_publication_before_projection": "CLEAN",
    "append.during_sidecar_publication": "RECOVERABLE_AUTOMATICALLY",
}


def classify(boundary, obs):
    """Classify the observed post-kill durable state. A state that
    matches no legal outcome for its boundary is CORRUPT -- which
    makes every fixture assertion below capable of failing."""
    if boundary == "append.before_open":
        return "CLEAN" if not obs["journal_changed"] \
            and not obs["catalog_changed"] else "CORRUPT"
    if boundary == "append.after_partial_write":
        return "RECOVERABLE_AUTOMATICALLY" \
            if obs["tail_truncated"] else "CORRUPT"
    if boundary in ("append.after_write_before_fsync",
                    "append.after_fsync_before_verify",
                    "append.after_verify_before_rebuild"):
        return "RECOVERABLE_AUTOMATICALLY" \
            if obs["new_event_count"] == 1 \
            and not obs["catalog_changed"] else "CORRUPT"
    if boundary in ("rebuild.during_catalog_write",
                    "rebuild.after_catalog_fsync_before_rename"):
        return "CLEAN" if not obs["catalog_changed"] else "CORRUPT"
    if boundary == "rebuild.after_rename_before_dir_fsync":
        return "RECOVERABLE_AUTOMATICALLY" \
            if obs["catalog_changed"] else "CORRUPT"
    if boundary == "rebuild.after_publication_before_projection":
        return "CLEAN" if obs["catalog_changed"] else "CORRUPT"
    if boundary == "append.during_sidecar_publication":
        return "RECOVERABLE_AUTOMATICALLY" \
            if not obs["journal_changed"] and obs["sidecar_litter"] \
            else "CORRUPT"
    raise KeyError(boundary)


def assert_class(boundary, obs, expected):
    got = classify(boundary, obs)
    if got != expected:
        raise AssertionError(
            f"{boundary}: classified {got}, expected {expected}; "
            f"obs={obs}")
    return got


class CrashCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="lorekeeper-g8-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.home = os.path.join(self.tmp, "lib")
        self.zone = os.path.join(self.tmp, "zone")
        os.makedirs(self.zone)
        rc, env = self.run_cli("init", "--zone", self.zone)
        self.assertEqual(env["result"], "completed", env)
        rc, env = self.run_cli("policy", "approve")
        self.assertEqual(env["result"], "completed", env)
        base = self.write_zone("base.txt", b"baseline")
        rc, env = self.run_cli(
            "artifact", "register", base, "--summary", "baseline",
            "--summary-evidence", "content_read", "--entity-id", BASE)
        self.assertEqual(env["result"], "completed", env)

    # ---------- helpers ----------

    def run_cli(self, *argv, env_extra=None):
        env = dict(os.environ)
        if env_extra:
            env.update(env_extra)
        proc = subprocess.run(
            [sys.executable, LAUNCHER, "--home", self.home, *argv],
            capture_output=True, text=True, env=env)
        try:
            envelope = json.loads(proc.stdout)
        except ValueError:
            self.fail(f"CLI did not emit a JSON envelope: rc="
                      f"{proc.returncode} stdout={proc.stdout!r} "
                      f"stderr={proc.stderr!r}")
        return proc.returncode, envelope

    def write_zone(self, name, data):
        path = os.path.join(self.zone, name)
        with open(path, "wb") as fh:
            fh.write(data)
        return path

    def snapshot(self):
        out = {}
        for name in ("journal.jsonl", "catalog.jsonl"):
            with open(os.path.join(self.home, name), "rb") as fh:
                out[name] = fh.read()
        return out

    def observe(self, before):
        after = self.snapshot()
        journal = after["journal.jsonl"]
        before_ids = set()
        for raw in before["journal.jsonl"].split(b"\n"):
            if not raw:
                continue
            try:
                before_ids.add(json.loads(raw)["event_id"])
            except (ValueError, KeyError):
                continue
        new_events = []
        tail_truncated = False
        lines = journal.split(b"\n")
        for idx, raw in enumerate(lines):
            if not raw:
                continue
            try:
                obj = json.loads(raw)
            except ValueError:
                if idx == len(lines) - 1 or raw is lines[-1]:
                    tail_truncated = True
                continue
            if obj.get("event_id") not in before_ids:
                new_events.append(obj)
        if journal and not journal.endswith(b"\n"):
            tail_truncated = True
        sidecar_dir = os.path.join(self.home, "sidecars")
        sidecar_litter = [n for n in os.listdir(sidecar_dir)
                          if ".tmp." in n] \
            if os.path.isdir(sidecar_dir) else []
        catalog_tmp = {}
        for name in os.listdir(self.home):
            if name.startswith("catalog.jsonl.tmp."):
                with open(os.path.join(self.home, name), "rb") as fh:
                    catalog_tmp[name] = fh.read()
        return {
            "journal_changed": journal != before["journal.jsonl"],
            "catalog_changed":
                after["catalog.jsonl"] != before["catalog.jsonl"],
            "new_event_count": len(new_events),
            "new_events": new_events,
            "tail_truncated": tail_truncated,
            "sidecar_litter": sidecar_litter,
            "catalog_tmp": catalog_tmp,
            "journal": journal,
            "catalog": after["catalog.jsonl"],
        }

    def start_kill(self, argv, failpoint, timeout=60):
        """Run the CLI under the test-build gate; wait for the
        failpoint announcement on the pipe; SIGKILL. Raises
        AssertionError if the announcement never comes -- the
        harness must be able to fail."""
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
                    f"failpoint {failpoint} never announced within "
                    f"{timeout}s; rc={proc.returncode} "
                    f"stdout={out!r} stderr={err!r}")
            buf = b""
            while not buf.endswith(b"\n"):
                chunk = os.read(r, 4096)
                if not chunk:
                    break
                buf += chunk
            announced = buf.decode("utf-8", "replace").strip()
            if announced != failpoint:
                proc.kill()
                out, err = proc.communicate()
                raise AssertionError(
                    f"expected announcement {failpoint!r}, got "
                    f"{announced!r}; stdout={out!r} stderr={err!r}")
            proc.send_signal(signal.SIGKILL)
            proc.wait()
        finally:
            os.close(r)
        return announced

    def catalog_entities(self):
        found = set()
        with open(os.path.join(self.home, "catalog.jsonl"),
                  encoding="utf-8") as fh:
            for line in fh:
                obj = json.loads(line)
                if "entity_id" in obj:
                    found.add(obj["entity_id"])
        return found

    def register_argv(self, name="new.txt", entity=NEW, refs=()):
        path = self.write_zone(name, b"new-artifact")
        argv = ["artifact", "register", path, "--summary", "new one",
                "--summary-evidence", "content_read",
                "--entity-id", entity]
        for ref in refs:
            argv += ["--refs", ref]
        return argv

    def kill_register(self, failpoint, **kw):
        before = self.snapshot()
        self.start_kill(self.register_argv(**kw), failpoint)
        return self.observe(before), before


class TestAppendBounds(CrashCase):
    def test_b1_before_open_clean(self):
        obs, _before = self.kill_register("append.before_open")
        assert_class("append.before_open", obs, "CLEAN")
        rc, env = self.run_cli(*self.register_argv())
        self.assertEqual(env["result"], "completed", env)
        self.assertIn(NEW, self.catalog_entities())

    def test_b2_partial_write_recoverable(self):
        obs, _before = self.kill_register("append.after_partial_write")
        assert_class("append.after_partial_write", obs,
                     "RECOVERABLE_AUTOMATICALLY")
        # doctor names the state with the same classification.
        rc, env = self.run_cli("doctor")
        tail = [c for c in env["checks"]
                if c["invariant"] == "journal_tail"][0]
        self.assertEqual(tail["classification"],
                         "RECOVERABLE_AUTOMATICALLY", tail)
        # Recovery: rebuild preserves the truncated bytes as
        # malformed evidence; nothing is silently repaired.
        rc, env = self.run_cli("rebuild")
        self.assertEqual(env["result"], "completed", env)
        self.assertEqual(env["catalog_status"], "ok", env)
        self.assertGreaterEqual(env["malformed_count"], 1, env)
        with open(os.path.join(self.home, "malformed_lines.jsonl"),
                  encoding="utf-8") as fh:
            self.assertTrue(fh.read().strip())
        # The next accepted append seals the tail and lands on its
        # own line (regression: an accepted event must never be
        # glued onto the partial line and lost inside it).
        rc, env = self.run_cli(*self.register_argv())
        self.assertEqual(env["result"], "completed", env)
        with open(os.path.join(self.home, "journal.jsonl"),
                  "rb") as fh:
            raw = fh.read()
        self.assertTrue(raw.endswith(b"\n"))
        parsed = 0
        for line in raw.split(b"\n"):
            if not line:
                continue
            try:
                json.loads(line)
                parsed += 1
            except ValueError:
                pass
        total = len([ln for ln in raw.split(b"\n") if ln])
        self.assertEqual(total - parsed, 1,
                         "exactly the one truncated evidence line "
                         "may remain unparseable")
        self.assertIn(NEW, self.catalog_entities())

    def _complete_line_bound(self, failpoint):
        obs, _before = self.kill_register(failpoint)
        assert_class(failpoint, obs, "RECOVERABLE_AUTOMATICALLY")
        self.assertEqual(obs["new_events"][0]["entity_id"], NEW)
        self.assertNotIn(NEW, self.catalog_entities())
        rc, env = self.run_cli("rebuild")
        self.assertEqual(env["result"], "completed", env)
        self.assertIn(NEW, self.catalog_entities())

    def test_b3_after_write_before_fsync(self):
        self._complete_line_bound("append.after_write_before_fsync")

    def test_b4_after_fsync_before_verify(self):
        self._complete_line_bound("append.after_fsync_before_verify")

    def test_b5_after_verify_before_rebuild(self):
        self._complete_line_bound("append.after_verify_before_rebuild")


class TestRebuildBounds(CrashCase):
    def test_b6_during_catalog_write_clean(self):
        obs, _before = self.kill_register(
            "rebuild.during_catalog_write")
        assert_class("rebuild.during_catalog_write", obs, "CLEAN")
        self.assertEqual(obs["new_event_count"], 1)
        self.assertTrue(obs["catalog_tmp"],
                        "a partial catalog temp file is the "
                        "expected litter of this boundary")
        for data in obs["catalog_tmp"].values():
            self.assertLess(len(data), len(obs["catalog"]))
        rc, env = self.run_cli("rebuild")
        self.assertEqual(env["result"], "completed", env)
        self.assertIn(NEW, self.catalog_entities())

    def test_b7_after_catalog_fsync_before_rename_clean(self):
        obs, _before = self.kill_register(
            "rebuild.after_catalog_fsync_before_rename")
        assert_class("rebuild.after_catalog_fsync_before_rename",
                     obs, "CLEAN")
        self.assertTrue(obs["catalog_tmp"])
        tmp_bytes = next(iter(obs["catalog_tmp"].values()))
        rc, env = self.run_cli("rebuild")
        self.assertEqual(env["result"], "completed", env)
        with open(os.path.join(self.home, "catalog.jsonl"),
                  "rb") as fh:
            self.assertEqual(fh.read(), tmp_bytes,
                             "the fsynced temp held exactly the "
                             "catalog the recovery rebuild publishes")

    def test_b8_after_rename_before_dir_fsync(self):
        obs, _before = self.kill_register(
            "rebuild.after_rename_before_dir_fsync")
        assert_class("rebuild.after_rename_before_dir_fsync", obs,
                     "RECOVERABLE_AUTOMATICALLY")
        self.assertIn(NEW, self.catalog_entities())
        rc, env = self.run_cli("rebuild")
        self.assertEqual(env["result"], "completed", env)
        with open(os.path.join(self.home, "catalog.jsonl"),
                  "rb") as fh:
            self.assertEqual(fh.read(), obs["catalog"],
                             "recovery rebuild converges "
                             "byte-identically")

    def test_b9_after_publication_before_projection_clean(self):
        root = os.path.join(self.tmp, "projroot")
        os.makedirs(root)
        argv = ["project", "register", root, "--name", "proj-nine",
                "--non-git-acknowledged", "--entity-id", PRJ,
                "--features", json.dumps(
                    [{"capability": "authentication",
                      "pattern": "session login",
                      "evidence": "user_stated", "files": []}])]
        before = self.snapshot()
        self.start_kill(argv,
                        "rebuild.after_publication_before_projection")
        obs = self.observe(before)
        assert_class("rebuild.after_publication_before_projection",
                     obs, "CLEAN")
        self.assertIn(PRJ, self.catalog_entities())
        card = os.path.join(root, ".artifact-lorekeeper", "card.json")
        self.assertFalse(os.path.exists(card),
                         "projection had not run when the kill landed")
        rc, env = self.run_cli("project", "card-update", PRJ,
                               "--name", "proj-nine")
        self.assertEqual(env["result"], "completed", env)
        self.assertTrue(os.path.exists(card),
                        "the command's own projection step is the "
                        "recovery for projection debt (D13)")


class TestSidecarBound(CrashCase):
    def test_b10_during_sidecar_publication(self):
        refs = [f"art_{i:016x}" for i in range(4000)]
        obs, _before = self.kill_register(
            "append.during_sidecar_publication", refs=refs)
        assert_class("append.during_sidecar_publication", obs,
                     "RECOVERABLE_AUTOMATICALLY")
        self.assertTrue(obs["sidecar_litter"])
        # No journal event may reference the half-published sidecar.
        rc, env = self.run_cli(*self.register_argv(refs=refs))
        self.assertEqual(env["result"], "completed", env)
        rc, env = self.run_cli("doctor")
        side = [c for c in env["checks"]
                if c["invariant"] == "sidecar_integrity"][0]
        self.assertEqual(side["status"], "ok", side)


class TestHarnessCanFail(CrashCase):
    def test_failpoint_that_never_fires_is_a_failure(self):
        with self.assertRaises(AssertionError):
            self.start_kill(["status"],
                            "rebuild.during_catalog_write",
                            timeout=30)

    def test_wrong_expected_class_is_detected(self):
        obs, _before = self.kill_register("append.before_open")
        with self.assertRaises(AssertionError):
            assert_class("append.before_open", obs, "CORRUPT")

    def test_failpoints_inert_without_test_build(self):
        # Foreign failpoint variables, no test-build flag: the
        # command must complete normally (D17 inertness).
        path = self.write_zone("inert.txt", b"inert")
        rc, env = self.run_cli(
            "artifact", "register", path, "--summary", "inert",
            "--summary-evidence", "content_read", "--entity-id", NEW,
            env_extra={"LOREKEEPER_FAILPOINT":
                       "append.before_open"})
        self.assertEqual(env["result"], "completed", env)

    def test_failpoints_inert_for_other_boundary(self):
        path = self.write_zone("other.txt", b"other")
        rc, env = self.run_cli(
            "artifact", "register", path, "--summary", "other",
            "--summary-evidence", "content_read", "--entity-id", NEW,
            env_extra={"ARTIFACT_LOREKEEPER_TEST_BUILD": "1",
                       "LOREKEEPER_FAILPOINT":
                       "append.during_sidecar_publication"})
        self.assertEqual(env["result"], "completed", env)

    def test_doctor_shouts_when_hooks_armed(self):
        rc, env = self.run_cli(
            "doctor",
            env_extra={"ARTIFACT_LOREKEEPER_TEST_BUILD": "1",
                       "LOREKEEPER_FAILPOINT": "append.before_open"})
        fp = [c for c in env["checks"]
              if c["invariant"] == "failpoints"][0]
        self.assertEqual(fp["status"], "violation", fp)
        self.assertIn("ACTIVE", fp["detail"], fp)


if __name__ == "__main__":
    unittest.main()
