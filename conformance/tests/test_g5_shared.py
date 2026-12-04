"""G5 — shared-archive properties (priority 5)."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from refimpl import lifecycle as L  # noqa: E402
from refimpl.core import BlockedError, StaleError  # noqa: E402
from tests.helpers import (  # noqa: E402
    add_artifact, journal_events, make_library, resolved_events)

ART1 = "art_0000000000000001"
ART2 = "art_0000000000000002"


def make_shared_cold_bundle(test, seed=21, deletion=False, frozen=False):
    """Two artifacts bundled together into one Cold archive."""
    remote = None
    tmp_holder = []
    lib, zone, tmp = make_library(
        test, seed=seed, deletion_enabled=deletion)
    if frozen:
        remote = os.path.join(tmp, "remote")
        os.makedirs(remote, exist_ok=True)
        policy = lib.policy()
        policy["frozen_remote"] = {"enabled": True, "target": remote,
                                   "supports_checksum_verify": True}
        import json
        with open(lib.policy_path, "w") as fh:
            json.dump(policy, fh, indent=1, sort_keys=True)
        # policy bytes changed after approval; re-approve identity is not
        # re-checked by dry-run creation in the refimpl beyond the file's
        # own digest, which create_dry_run reads fresh.
    p1 = add_artifact(lib, zone, "a.txt", b"alpha", ART1)
    p2 = add_artifact(lib, zone, "b.txt", b"beta", ART2)
    drid = L.create_dry_run(lib, [(ART1, "Cold"), (ART2, "Cold")])
    L.execute_transition(lib, drid)
    records = lib.read_catalog_records()
    assert records[ART1]["archive_path"] == records[ART2]["archive_path"]
    return lib, zone, tmp, records[ART1]["archive_path"], (p1, p2)


class TestPartialFrozenRepackages(unittest.TestCase):
    def test_partial_frozen_eligibility_repackages(self):
        lib, zone, _tmp, bundle, _paths = make_shared_cold_bundle(
            self, frozen=True)
        bundle_bytes = open(bundle, "rb").read()
        # Only ART1 goes Frozen; ART2 stays Cold in the shared bundle.
        drid = L.create_dry_run(lib, [(ART1, "Frozen")])
        L.execute_transition(lib, drid)
        # Shared bundle intact, byte for byte.
        self.assertTrue(os.path.exists(bundle))
        self.assertEqual(open(bundle, "rb").read(), bundle_bytes)
        records = lib.read_catalog_records()
        self.assertEqual(records[ART2]["tier"], "Cold")
        self.assertEqual(records[ART2]["archive_path"], bundle)
        self.assertEqual(records[ART1]["tier"], "Frozen")
        # ART2 can still be reheated out of the untouched bundle.
        L.reheat(lib, ART2)
        self.assertEqual(open(os.path.join(zone, "b.txt"), "rb").read(),
                         b"beta")

    def test_full_frozen_moves_in_place(self):
        lib, zone, _tmp, bundle, _paths = make_shared_cold_bundle(
            self, seed=22, frozen=True)
        drid = L.create_dry_run(lib, [(ART1, "Frozen"), (ART2, "Frozen")])
        L.execute_transition(lib, drid)
        # All sharers moved together: the shared cold bundle is removed
        # and both records point at the new Frozen archive.
        self.assertFalse(os.path.exists(bundle))
        records = lib.read_catalog_records()
        self.assertEqual(records[ART1]["tier"], "Frozen")
        self.assertEqual(records[ART1]["archive_path"],
                         records[ART2]["archive_path"])


class TestPartialDeletionBlocked(unittest.TestCase):
    def test_partial_deletion_of_shared_bundle_blocked(self):
        lib, _zone, _tmp, bundle, _paths = make_shared_cold_bundle(
            self, seed=23, deletion=True)
        drid = L.create_dry_run(lib, [(ART1, "delete")])
        with self.assertRaises(BlockedError):
            L.execute_deletion(lib, drid)
        self.assertTrue(os.path.exists(bundle))
        members = L.archive_members(bundle)
        self.assertEqual(len(members), 2)

    def test_full_bundle_deletion_allowed(self):
        lib, _zone, _tmp, bundle, _paths = make_shared_cold_bundle(
            self, seed=24, deletion=True)
        drid = L.create_dry_run(lib, [(ART1, "delete"), (ART2, "delete")])
        L.execute_deletion(lib, drid)
        self.assertFalse(os.path.exists(bundle))
        records = lib.read_catalog_records()
        self.assertTrue(records[ART1]["deleted"])
        self.assertTrue(records[ART2]["deleted"])


class TestReheatPreservesSiblings(unittest.TestCase):
    def test_reheat_one_member_preserves_sibling(self):
        lib, zone, _tmp, bundle, _paths = make_shared_cold_bundle(self)
        L.reheat(lib, ART1)
        self.assertEqual(open(os.path.join(zone, "a.txt"), "rb").read(),
                         b"alpha")
        records = lib.read_catalog_records()
        self.assertEqual(records[ART1]["tier"], "Hot")
        self.assertIsNone(records[ART1]["archive_path"])
        # Sibling untouched: still Cold, still in the same bundle, and the
        # bundle still contains both members.
        self.assertEqual(records[ART2]["tier"], "Cold")
        self.assertEqual(records[ART2]["archive_path"], bundle)
        members = L.archive_members(bundle)
        self.assertEqual(len(members), 2)
        data = L.extract_member(bundle, records[ART2]["archive_member"])
        self.assertEqual(data, b"beta")


class TestReheatInvalidatesDeletionDryRun(unittest.TestCase):
    def test_old_deletion_dry_run_fails_after_reheat(self):
        lib, zone, _tmp, bundle, _paths = make_shared_cold_bundle(
            self, seed=25, deletion=True)
        # Dry-run to delete ART2's restored file, created while ART2 is
        # still archived... deletion candidates are built from the current
        # record; instead: reheat first in a parallel history is not
        # possible, so create the deletion dry-run AFTER a first reheat of
        # a *different* copy is not possible either. Direct approach:
        # reheat ART2 out, create a deletion dry-run for the restored
        # file, then reheat is impossible (already Hot). So: dry-run for
        # deletion is created for ART1's bundle membership, ART1 is
        # reheated (the spec's prescribed escape), and the old dry-run
        # must now be stale.
        drid = L.create_dry_run(lib, [(ART1, "delete")])
        L.reheat(lib, ART1)
        with self.assertRaises((StaleError, BlockedError)):
            L.execute_deletion(lib, drid)
        # The restored file was NOT deleted by the stale approval.
        self.assertTrue(os.path.exists(os.path.join(zone, "a.txt")))
        # A fresh deletion dry-run for the restored file works.
        drid2 = L.create_dry_run(lib, [(ART1, "delete")])
        L.execute_deletion(lib, drid2)
        self.assertFalse(os.path.exists(os.path.join(zone, "a.txt")))
        self.assertTrue(lib.read_catalog_records()[ART1]["deleted"])


class TestOriginalPathAlwaysManagedZone(unittest.TestCase):
    def test_commit_items_original_path_is_zone_path(self):
        lib, zone, _tmp, bundle, (p1, p2) = make_shared_cold_bundle(
            self, seed=26, frozen=True)
        drid = L.create_dry_run(lib, [(ART1, "Frozen"), (ART2, "Frozen")])
        L.execute_transition(lib, drid)
        commits = [e["payload"] for e in resolved_events(lib)
                   if e["event_type"] == "transition_commit"]
        self.assertEqual(len(commits), 2)  # Hot->Cold, then Cold->Frozen
        for commit in commits:
            for item in commit["items"]:
                self.assertTrue(item["original_path"].startswith(zone))
                self.assertIn(item["original_path"], (p1, p2))
                self.assertNotIn("cold", item["original_path"].split("/")[-2])


if __name__ == "__main__":
    unittest.main()
