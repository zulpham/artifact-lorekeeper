"""G9 — the lock test matrix (pk-000414 Step 3; pk-000415 2.1).

The fourteen required scenarios for the library lock as an
independent subsystem. The vital invariant runs through all of
them: a process may release only the lock directory whose current
durable owner record carries its exact lock_id.

Scenario 9 (permission-denied liveness probe) is exercised at the
classification unit: this suite runs as root in a container where
kill(pid, 0) never returns EPERM, so the probe function is stubbed
and ``_owner_state``'s rule -- EPERM counts as alive -- is what is
asserted. That limit is stated here, not hidden.
"""

import json
import os
import random
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from refimpl import core  # noqa: E402
from refimpl.core import (BlockedError, LibraryLock, boot_id,  # noqa: E402
                          dump_compact, process_start_id)

DEAD_PID_HOLDER = []


def dead_pid():
    proc = subprocess.Popen([sys.executable, "-c", "pass"],
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    proc.wait()
    return proc.pid  # reaped; kill(pid, 0) -> dead


def make_owner(pid, lock_id="d" * 32, hostname=None, start_id="x",
               boot="boot-current", age_days=0):
    from datetime import datetime, timedelta, timezone
    acquired = datetime.now(timezone.utc) - timedelta(days=age_days)
    return {
        "lock_id": lock_id,
        "pid": pid,
        "process_start_id": start_id,
        "hostname": hostname or socket.gethostname(),
        "boot_id": boot,
        "author": "test",
        "acquired_utc": acquired.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


class LockCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="lorekeeper-g9-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.home = os.path.join(self.tmp, "lib")
        os.makedirs(self.home)
        self.lockdir = os.path.join(self.home, ".lock")

    def lock(self, seed=1):
        return LibraryLock(self.home, "test", random.Random(seed))

    def plant(self, owner=None, raw=None, tmp_only=False, age=0):
        os.makedirs(self.lockdir, exist_ok=True)
        if raw is not None:
            with open(os.path.join(self.lockdir, "owner.json"),
                      "wb") as fh:
                fh.write(raw)
        elif tmp_only:
            with open(os.path.join(self.lockdir,
                                   "owner.json.tmp.deadbeef"),
                      "w", encoding="utf-8") as fh:
                fh.write('{"lock_id": "partial')
        elif owner is not None:
            with open(os.path.join(self.lockdir, "owner.json"),
                      "w", encoding="utf-8") as fh:
                fh.write(dump_compact(owner))
        if age:
            past = time.time() - age
            os.utime(self.lockdir, (past, past))

    def owner_bytes(self):
        with open(os.path.join(self.lockdir, "owner.json"),
                  "rb") as fh:
            return fh.read()


class TestLockMatrix(LockCase):
    def test_01_simultaneous_first_acquisition(self):
        barrier = threading.Barrier(2)
        held = []
        errors = []

        def worker(seed):
            lk = self.lock(seed)
            try:
                barrier.wait(timeout=10)
                lk.acquire(timeout=10)
                held.append(seed)
                time.sleep(0.3)
                lk.release()
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(s,))
                   for s in (11, 22)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)
        self.assertEqual(errors, [])
        self.assertEqual(sorted(held), [11, 22],
                         "both racers acquire, serially, exactly "
                         "once each")
        self.assertFalse(os.path.exists(self.lockdir))

    def test_02_live_holder_never_reclaimed(self):
        owner = make_owner(os.getpid(), start_id=process_start_id(
            os.getpid()), boot=boot_id(), age_days=30)
        self.plant(owner)
        before = self.owner_bytes()
        with self.assertRaises(BlockedError):
            self.lock(2).acquire(timeout=0.5)
        self.assertEqual(self.owner_bytes(), before,
                         "a live owner is never reclaimed, at any "
                         "age")

    def test_03_holder_exits_without_release(self):
        script = (
            "import os, sys, random;"
            "sys.path.insert(0, %r);"
            "from refimpl.core import LibraryLock;"
            "lk = LibraryLock(%r, 'holder', random.Random(7));"
            "lk.acquire(timeout=10);"
            "print(lk.lock_id, flush=True);"
            "os._exit(1)"
        ) % (os.path.dirname(os.path.dirname(
            os.path.abspath(__file__))), self.home)
        proc = subprocess.run([sys.executable, "-c", script],
                              capture_output=True, text=True)
        old_id = proc.stdout.strip()
        self.assertTrue(old_id)
        self.assertTrue(os.path.isdir(self.lockdir),
                        "the dead holder's lock remains behind")
        lk = self.lock(3)
        lk.acquire(timeout=10)
        self.assertNotEqual(lk.lock_id, old_id)
        lk.release()

    def test_04_pid_reuse_with_different_start_identity(self):
        sleeper = subprocess.Popen(["sleep", "30"])
        try:
            owner = make_owner(sleeper.pid, start_id="bogus-start",
                               boot=boot_id())
            self.plant(owner)
            lk = self.lock(4)
            lk.acquire(timeout=10)
            lk.release()
        finally:
            sleeper.kill()
            sleeper.wait()

    def test_05_owner_missing_within_grace(self):
        self.plant()  # directory only, just created
        with self.assertRaises(BlockedError):
            self.lock(5).acquire(timeout=0.4)
        self.assertTrue(os.path.isdir(self.lockdir),
                        "an ownerless young lock is not reclaimed")

    def test_06_owner_missing_beyond_grace(self):
        self.plant(age=30)
        lk = self.lock(6)
        lk.acquire(timeout=10)
        lk.release()

    def test_07_owner_malformed_blocked(self):
        self.plant(raw=b"{not json at all")
        before = self.owner_bytes()
        with self.assertRaises(BlockedError):
            self.lock(7).acquire(timeout=0.5)
        self.assertEqual(self.owner_bytes(), before)

    def test_08_foreign_host_blocked(self):
        owner = make_owner(dead_pid(), hostname="some-other-host",
                           start_id=None, boot=None)
        self.plant(owner)
        before = self.owner_bytes()
        with self.assertRaises(BlockedError):
            self.lock(8).acquire(timeout=0.5)
        self.assertEqual(self.owner_bytes(), before,
                         "a foreign lock is never reclaimed")

    def test_09_permission_denied_counts_as_alive(self):
        owner = make_owner(dead_pid(), start_id=None, boot=boot_id())
        self.plant(owner)
        original = core.pid_alive
        core.pid_alive = lambda pid: "eperm"  # noqa: E731
        try:
            state, _lid, _ino = self.lock(9)._owner_state()
            self.assertEqual(state, "alive")
            with self.assertRaises(BlockedError):
                self.lock(9).acquire(timeout=0.4)
        finally:
            core.pid_alive = original

    def test_10_racing_reclaimers(self):
        owner = make_owner(dead_pid(), start_id=None, boot=boot_id())
        self.plant(owner)
        errors = []
        acquired = []

        def worker(seed):
            lk = self.lock(seed)
            try:
                lk.acquire(timeout=15)
                acquired.append(seed)
                time.sleep(0.4)
                lk.release()  # raises if our lock was stolen
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(s,))
                   for s in (101, 202)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)
        self.assertEqual(errors, [])
        self.assertEqual(sorted(acquired), [101, 202])
        self.assertFalse(os.path.exists(self.lockdir))

    def test_11_release_after_quarantine_refused(self):
        a = self.lock(11)
        a.acquire(timeout=10)
        a_id = a.lock_id
        # A is judged dead and its directory is quarantined away;
        # B then takes a fresh lock at the path.
        os.rename(self.lockdir,
                  os.path.join(self.home, ".lock.reclaim.manual"))
        b = self.lock(12)
        b.acquire(timeout=10)
        with self.assertRaises(BlockedError):
            a.release()
        owner = json.loads(self.owner_bytes())
        self.assertEqual(owner["lock_id"], b.lock_id,
                         "the refused release must not disturb "
                         "the current holder")
        self.assertNotEqual(owner["lock_id"], a_id)
        b.release()

    def test_12_death_after_mkdir_classification(self):
        self.plant()
        state, _lid, _ino = self.lock(13)._owner_state()
        self.assertEqual(state, "missing",
                         "ownerless and young: inside the grace "
                         "period")
        past = time.time() - 30
        os.utime(self.lockdir, (past, past))
        state, _lid, _ino = self.lock(13)._owner_state()
        self.assertEqual(state, "dead",
                         "ownerless beyond the grace period is "
                         "reclaimable")

    def test_13_death_after_temp_owner_write(self):
        self.plant(tmp_only=True, age=30)
        state, _lid, _ino = self.lock(14)._owner_state()
        self.assertEqual(state, "dead",
                         "a temp owner file is not an owner "
                         "record")
        lk = self.lock(14)
        lk.acquire(timeout=10)
        lk.release()

    def test_14_death_after_rename_before_return(self):
        owner = make_owner(dead_pid(), start_id=None, boot=boot_id())
        self.plant(owner)
        lk = self.lock(15)
        lk.acquire(timeout=10)
        self.assertNotEqual(lk.lock_id, owner["lock_id"])
        lk.release()

    def test_15_owner_vanishing_mid_classification_is_transient(self):
        # Regression (found by G10, recorded in pk-000421): a
        # holder's release deletes owner.json while a waiter is
        # classifying the lock. The old exists()+read sequence
        # misclassified that teardown as "malformed/foreign" and
        # hard-blocked the waiter. The filesystem race cannot be
        # scheduled deterministically, so the open that loses the
        # race is stubbed: owner.json vanishing at read time must
        # classify as the transient grace case, never "blocked".
        import builtins
        owner = make_owner(dead_pid(), start_id=None, boot=boot_id())
        self.plant(owner)
        real_open = builtins.open

        def losing_open(path, *a, **k):
            if str(path).endswith("owner.json"):
                raise FileNotFoundError(path)
            return real_open(path, *a, **k)

        builtins.open = losing_open
        try:
            state, _lid, _ino = self.lock(16)._owner_state()
        finally:
            builtins.open = real_open
        self.assertEqual(state, "missing",
                         "a young lock whose owner record vanished "
                         "mid-classification is inside its grace "
                         "period, not malformed")

    def test_16_owner_missing_required_field_blocked(self):
        owner = make_owner(dead_pid(), start_id=None, boot=boot_id())
        del owner["pid"]
        self.plant(owner)
        state, _lid, _ino = self.lock(17)._owner_state()
        self.assertEqual(state, "blocked",
                         "a present record missing a required "
                         "field IS malformed -- the distinction "
                         "test_15 must not erode")


if __name__ == "__main__":
    unittest.main()
