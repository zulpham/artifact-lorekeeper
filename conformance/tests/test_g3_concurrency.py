"""G3 — concurrency (priority 3)."""

import json
import os
import sys
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from refimpl import lifecycle as L  # noqa: E402
from refimpl.core import (  # noqa: E402
    BlockedError, Library, LibraryLock, dump_compact)
from tests.helpers import add_artifact, journal_events, make_library  # noqa: E402

ART1 = "art_0000000000000001"
ART2 = "art_0000000000000002"
ART3 = "art_0000000000000003"


def run_threads(fns):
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


class TestDryRunConsumptionRace(unittest.TestCase):
    def test_exactly_one_consumer_wins(self):
        lib, zone, _tmp = make_library(self, seed=11)
        add_artifact(lib, zone, "a.txt", b"alpha", ART1)
        drid = L.create_dry_run(lib, [(ART1, "Warm")])
        fns = [lambda: L.consume_dry_run(lib, drid) for _ in range(8)]
        results = run_threads(fns)
        oks = [r for r in results if r[0] == "ok"]
        errs = [r for r in results if r[0] == "err"]
        self.assertEqual(len(oks), 1)
        self.assertEqual(len(errs), 7)
        for _tag, exc in errs:
            self.assertIsInstance(exc, BlockedError)
        doc = L.read_dry_run(lib, drid)
        self.assertTrue(doc["consumed"])


class TestPrepareLeaseRace(unittest.TestCase):
    def test_competing_prepare_exactly_one_proceeds(self):
        lib, zone, _tmp = make_library(self, seed=12)
        add_artifact(lib, zone, "a.txt", b"alpha", ART1)
        dr1 = L.create_dry_run(lib, [(ART1, "Warm")])
        dr2 = L.create_dry_run(lib, [(ART1, "Warm")])
        doc1 = L.read_dry_run(lib, dr1)
        doc2 = L.read_dry_run(lib, dr2)
        fns = [
            lambda: L.transition_prepare_only(lib, dr1, doc1["candidates"]),
            lambda: L.transition_prepare_only(lib, dr2, doc2["candidates"]),
        ]
        results = run_threads(fns)
        oks = [r for r in results if r[0] == "ok"]
        errs = [r for r in results if r[0] == "err"]
        self.assertEqual(len(oks), 1)
        self.assertEqual(len(errs), 1)
        self.assertIsInstance(errs[0][1], BlockedError)
        prepares = [e for e in journal_events(lib)
                    if e["event_type"] == "transition_prepare"]
        self.assertEqual(len(prepares), 1)


class TestLockReclaimRace(unittest.TestCase):
    def _plant_lock(self, lib, owner):
        os.mkdir(lib_lock_dir(lib))
        with open(os.path.join(lib_lock_dir(lib), "owner.json"), "w") as fh:
            fh.write(dump_compact(owner))

    def test_live_owner_never_reclaimed(self):
        lib, _zone, _tmp = make_library(self, seed=13)
        from refimpl.core import boot_id, process_start_id
        import socket
        self._plant_lock(lib, {
            "lock_id": "f" * 32, "pid": os.getpid(),
            "process_start_id": process_start_id(os.getpid()),
            "hostname": socket.gethostname(), "boot_id": boot_id(),
            "author": "someone-else", "acquired_utc": "2026-12-04T00:00:00Z"})
        lock = LibraryLock(lib.home, "test-agent", lib.rng)
        with self.assertRaises(BlockedError):
            lock.acquire(timeout=0.3)
        owner = json.loads(open(os.path.join(
            lib_lock_dir(lib), "owner.json")).read())
        self.assertEqual(owner["lock_id"], "f" * 32)

    def test_dead_owner_reclaimed_exactly_once(self):
        lib, _zone, _tmp = make_library(self, seed=14)
        import socket
        import subprocess
        dead = subprocess.Popen([sys.executable, "-c", "pass"])
        dead.wait()
        self._plant_lock(lib, {
            "lock_id": "e" * 32, "pid": dead.pid,
            "process_start_id": "1", "hostname": socket.gethostname(),
            "boot_id": None, "author": "ghost",
            "acquired_utc": "2026-12-04T00:00:00Z"})
        fns = []
        for _ in range(6):
            def attempt():
                lk = LibraryLock(lib.home, "test-agent", lib.rng)
                lk.acquire(timeout=5)
                return lk
            fns.append(attempt)
        results = run_threads(fns)
        oks = [r[1] for r in results if r[0] == "ok"]
        self.assertEqual(len(oks), 1)
        winner = oks[0]
        owner = json.loads(open(os.path.join(
            lib_lock_dir(lib), "owner.json")).read())
        self.assertEqual(owner["lock_id"], winner.lock_id)
        winner.release()
        self.assertFalse(os.path.exists(lib_lock_dir(lib)))


def lib_lock_dir(lib):
    return os.path.join(lib.home, ".lock")


class TestOverlappingMultiItemTransitions(unittest.TestCase):
    def test_shared_entity_committed_exactly_once(self):
        lib, zone, _tmp = make_library(self, seed=15)
        add_artifact(lib, zone, "a.txt", b"alpha", ART1)
        add_artifact(lib, zone, "b.txt", b"beta", ART2)
        add_artifact(lib, zone, "c.txt", b"gamma", ART3)
        dr1 = L.create_dry_run(lib, [(ART1, "Cold"), (ART2, "Cold")])
        dr2 = L.create_dry_run(lib, [(ART2, "Cold"), (ART3, "Cold")])
        fns = [lambda: L.execute_transition(lib, dr1),
               lambda: L.execute_transition(lib, dr2)]
        results = run_threads(fns)
        oks = [r for r in results if r[0] == "ok"]
        self.assertGreaterEqual(len(oks), 1)
        commits = []
        for ev in journal_events(lib):
            if ev["event_type"] == "transition_commit":
                pay = ev["payload"]
                if set(pay) == {"sidecar"}:
                    pay, _err = lib._resolve_sidecar(pay)
                commits.append(pay)
        with_art2 = [c for c in commits
                     if any(i["entity_id"] == ART2 for i in c["items"])]
        self.assertEqual(len(with_art2), 1)
        # ART2's source was removed exactly once and it is archived.
        self.assertFalse(os.path.exists(os.path.join(zone, "b.txt")))
        rec = lib.read_catalog_records()[ART2]
        self.assertEqual(rec["tier"], "Cold")
        self.assertTrue(os.path.exists(rec["archive_path"]))


if __name__ == "__main__":
    unittest.main()
