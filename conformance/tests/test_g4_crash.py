"""G4 — crash injection at the six transition boundaries (priority 4)."""

import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from refimpl import Library  # noqa: E402
from refimpl import lifecycle as L  # noqa: E402
from tests.helpers import journal_events, resolved_events  # noqa: E402

SCENARIO = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "crash_scenario.py")
ART1 = "art_0000000000000001"


class CrashCase(unittest.TestCase):
    def run_scenario(self, boundary, variant=""):
        workdir = tempfile.mkdtemp(prefix="ourlib-crash-")
        self.addCleanup(lambda: __import__("shutil").rmtree(workdir, True))
        proc = subprocess.run(
            [sys.executable, SCENARIO, workdir, boundary, variant],
            capture_output=True, text=True, timeout=120)
        self.assertEqual(proc.returncode, 70,
                         f"scenario {boundary} exited {proc.returncode}: "
                         f"{proc.stderr[-500:]}")
        # A restarted runtime is a new process: a different RNG seed, as a
        # real agent's randomness would differ across restarts.
        lib = Library(os.path.join(workdir, "lib"), seed=4242)
        return lib, workdir

    def event_types(self, lib):
        return [e["event_type"] for e in journal_events(lib)]

    def test_after_dry_run_consumption(self):
        lib, workdir = self.run_scenario("after_consume")
        drid = open(os.path.join(workdir, "drid.txt")).read()
        self.assertTrue(L.read_dry_run(lib, drid)["consumed"])
        types = self.event_types(lib)
        self.assertNotIn("transition_prepare", types)
        src = os.path.join(workdir, "zone", "a.txt")
        self.assertTrue(os.path.exists(src))  # nothing started, source kept
        actions = L.recover(lib)
        self.assertEqual(actions, [])  # consumed stays consumed; no guessing
        self.assertTrue(os.path.exists(src))
        self.assertTrue(L.read_dry_run(lib, drid)["consumed"])

    def test_after_transition_prepare(self):
        lib, workdir = self.run_scenario("after_prepare")
        types = self.event_types(lib)
        self.assertIn("transition_prepare", types)
        self.assertNotIn("transition_commit", types)
        src = os.path.join(workdir, "zone", "a.txt")
        self.assertTrue(os.path.exists(src))
        actions = L.recover(lib)
        self.assertTrue(any("transition_fail" in a for a in actions))
        types = self.event_types(lib)
        self.assertIn("transition_fail", types)
        self.assertTrue(os.path.exists(src))  # source preserved
        rec = lib.read_catalog_records()[ART1]
        self.assertEqual(rec["tier"], "Hot")
        self.assertIsNone(rec["archive_path"])

    def test_after_remote_upload_before_remote_verify(self):
        lib, workdir = self.run_scenario("after_upload")
        types = self.event_types(lib)
        self.assertIn("transition_prepare", types)
        self.assertNotIn("remote_verify", types)
        # The upload did happen (a copy sits in the remote dir)...
        remote = os.path.join(workdir, "remote")
        self.assertTrue(os.listdir(remote))
        # ...but without remote_verify there is no commit, and recovery
        # refuses to treat the upload as a transition.
        src = os.path.join(workdir, "zone", "a.txt")
        self.assertTrue(os.path.exists(src))
        L.recover(lib)
        types = self.event_types(lib)
        self.assertIn("transition_fail", types)
        self.assertNotIn("transition_commit", types)
        self.assertTrue(os.path.exists(src))

    def test_after_remote_verify_before_commit(self):
        lib, workdir = self.run_scenario("after_remote_verify")
        types = self.event_types(lib)
        self.assertIn("remote_verify", types)
        self.assertNotIn("transition_commit", types)
        src = os.path.join(workdir, "zone", "a.txt")
        self.assertTrue(os.path.exists(src))
        L.recover(lib)
        types = self.event_types(lib)
        self.assertIn("transition_fail", types)
        self.assertTrue(os.path.exists(src))  # never deleted without commit
        rec = lib.read_catalog_records()[ART1]
        self.assertIsNone(rec["archive_path"])

    def test_after_commit_before_source_removal(self):
        lib, workdir = self.run_scenario("after_commit")
        types = self.event_types(lib)
        self.assertIn("transition_commit", types)
        self.assertNotIn("transition_source_removed", types)
        src = os.path.join(workdir, "zone", "a.txt")
        self.assertTrue(os.path.exists(src))
        actions = L.recover(lib)
        self.assertTrue(any("completed source removal" in a
                            for a in actions))
        self.assertFalse(os.path.exists(src))  # removal completed exactly
        types = self.event_types(lib)
        self.assertIn("transition_source_removed", types)
        rec = lib.read_catalog_records()[ART1]
        self.assertEqual(rec["tier"], "Warm")
        self.assertTrue(os.path.exists(rec["archive_path"]))

    def test_after_commit_changed_source_never_deleted(self):
        lib, workdir = self.run_scenario("after_commit")
        src = os.path.join(workdir, "zone", "a.txt")
        with open(src, "wb") as fh:
            fh.write(b"user-edited-after-crash")
        actions = L.recover(lib)
        self.assertTrue(any("refused to delete changed source" in a
                            for a in actions))
        self.assertTrue(os.path.exists(src))
        with open(src, "rb") as fh:
            self.assertEqual(fh.read(), b"user-edited-after-crash")
        types = self.event_types(lib)
        self.assertIn("transition_fail", types)
        self.assertIn("audit_suspect", types)
        self.assertNotIn("transition_source_removed", types)
        rec = lib.read_catalog_records()[ART1]
        self.assertEqual(rec["trust_state"], "suspect")

    def test_after_source_removal_before_source_removed_event(self):
        lib, workdir = self.run_scenario("after_removal")
        types = self.event_types(lib)
        self.assertIn("transition_commit", types)
        self.assertNotIn("transition_source_removed", types)
        src = os.path.join(workdir, "zone", "a.txt")
        self.assertFalse(os.path.exists(src))  # removal already happened
        actions = L.recover(lib)
        self.assertTrue(any("completed source removal" in a
                            for a in actions))
        types = self.event_types(lib)
        self.assertIn("transition_source_removed", types)
        rec = lib.read_catalog_records()[ART1]
        self.assertEqual(rec["tier"], "Warm")
        self.assertTrue(rec["source_removed"])
        self.assertTrue(os.path.exists(rec["archive_path"]))
        # The archive really contains the original bytes.
        data = L.extract_member(rec["archive_path"], rec["archive_member"])
        self.assertEqual(data, b"alpha-content")


if __name__ == "__main__":
    unittest.main()
