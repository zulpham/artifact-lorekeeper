"""Reference implementation of the artifact-lorekeeper SKILL.md v9 core mechanics.

Python standard library only. Born as the test harness for the frozen
specification; as of artifact-lorekeeper v2 Release A (pk-000414 D1)
this package is PROMOTED IN PLACE to the library core of the CLI
(``refimpl.cli``, launched by ``scripts/artifact-lorekeeper``) -- there
is exactly one journal/lock/replay implementation, and it lives here.
The frozen-spec conformance surface is unchanged: ``Library.rebuild()``
keeps its v9 composite semantics (pure catalog rebuild + card
projection) for the suite, while the CLI composes ``rebuild_catalog()``
and ``project_cards()`` explicitly per D13.
"""

import base64
import hashlib
import json
import os
import random
import re
import shutil
import socket
import string
import subprocess
import sys
import tarfile
import time
import zipfile
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from schemas import registry as R  # noqa: E402
from schemas import validate as V  # noqa: E402

from . import failpoints as FP  # noqa: E402

# The registry is the source of truth. EVENT_TYPES is the current
# journal generation; LEGACY_EVENT_TYPES remains available for
# generation-aware diagnostics and migration tests.
EVENT_TYPES = R.current_event_types()
LEGACY_EVENT_TYPES = R.legacy_event_types()
EVENT_TYPE_SET = set(EVENT_TYPES)
STATE_DEFINING = {
    "create", "update", "reheat", "checksum_backfill", "transition_commit",
    "suspect_clear", "pin", "unpin",
}
ACTIVITY_TYPES = {"create", "update", "access", "reheat"}
SUPPORTED_SCHEMA_VERSIONS = set(
    R.load_registry()["envelope"]["supported_schema_versions"])
HEX64 = re.compile(r"^[0-9a-f]{64}$")
TIERS = ["Hot", "Warm", "Cold", "Frozen"]


class BlockedError(Exception):
    """Operation blocked by a spec gate (lock held, not ACTIVE, fail-closed)."""


class LeaseError(BlockedError):
    """Entity already has an unpaired transition_prepare."""


class StaleError(BlockedError):
    """Frozen expectations no longer match reality."""


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def iso_compact(dt):
    return dt.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def parse_iso(s):
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(
        tzinfo=timezone.utc)


def dump_compact(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False)


def fsync_dir(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic_write(path, data_bytes, fp_during=None, fp_after_fsync=None,
                 fp_after_rename=None):
    """Write ``data_bytes`` to ``path`` atomically: temp file in the
    same directory, fsync, rename, directory fsync.

    The ``fp_*`` arguments name D17 test-build failpoints
    (pk-000415 2.4) at the three publication boundaries: during the
    temp write, after the temp fsync but before the rename, and
    after the rename but before the directory fsync. They are inert
    unless the caller is running under the failpoint module's
    test-build gate; production callers pass none."""
    tmp = f"{path}.tmp.{os.getpid()}.{random.randrange(1 << 30):x}"
    with open(tmp, "wb") as fh:
        if fp_during and FP.armed(fp_during):
            # Publish only a prefix of the temp file, then stop at
            # the boundary: the kill lands mid-publication.
            fh.write(data_bytes[: max(1, len(data_bytes) // 2)])
            fh.flush()
            FP.hit(fp_during)
        fh.write(data_bytes)
        fh.flush()
        os.fsync(fh.fileno())
    if fp_after_fsync:
        FP.hit(fp_after_fsync)
    os.rename(tmp, path)
    if fp_after_rename:
        FP.hit(fp_after_rename)
    fsync_dir(os.path.dirname(path) or ".")


def boot_id():
    try:
        with open("/proc/sys/kernel/random/boot_id") as fh:
            return fh.read().strip()
    except OSError:
        return None


def process_start_id(pid):
    try:
        with open(f"/proc/{pid}/stat", "rb") as fh:
            data = fh.read().decode("utf-8", "replace")
        # field 22 (starttime); comm may contain spaces/parens, split after ')'
        rest = data.rsplit(")", 1)[1].split()
        return rest[19]  # field 22 overall => index 19 after comm+state
    except (OSError, IndexError):
        pass
    if sys.platform == "darwin":
        # macOS has no /proc (pk-000421 v1.2: G9 test_04 failed there
        # because this function returned None and the pid-reuse check
        # was skipped). ps lstart is the Darwin start-time source;
        # writer and checker both read it through this function, so
        # the string form is consistent on one machine. Granularity
        # is seconds, not clock ticks: two processes started within
        # the same second under a recycled pid compare equal, which
        # narrows discrimination but never misclassifies a live owner
        # as dead. Any failure returns None, skipping the check and
        # keeping the lock fail-closed, as before.
        try:
            out = subprocess.run(
                ["ps", "-p", str(pid), "-o", "lstart="],
                capture_output=True, text=True, timeout=5)
            value = " ".join(out.stdout.split())
            return value or None
        except (OSError, subprocess.SubprocessError):
            return None
    return None


def pid_alive(pid):
    """Return 'alive', 'dead', or 'eperm' (EPERM counts as alive)."""
    try:
        os.kill(pid, 0)
        return "alive"
    except PermissionError:
        return "eperm"
    except ProcessLookupError:
        return "dead"
    except OSError:
        return "dead"


class LibraryLock:
    """The .lock directory protocol from SKILL.md 'Concurrency'."""

    def __init__(self, home, author, rng):
        self.home = home
        self.author = author
        self.rng = rng
        self.lockdir = os.path.join(home, ".lock")
        self.lock_id = None
        self._dir_fd = None
        self._dir_ino = None

    def _owner_record(self):
        return {
            "lock_id": self.lock_id,
            "pid": os.getpid(),
            "process_start_id": process_start_id(os.getpid()),
            "hostname": socket.gethostname(),
            "boot_id": boot_id(),
            "author": self.author,
            "acquired_utc": iso(datetime.now(timezone.utc)),
        }

    def _publish_owner(self):
        """Write owner.json through the fd of the directory our mkdir
        created, so a racing reclaimer's rename cannot redirect the
        publication into a different directory."""
        rec = self._owner_record()
        tmp_name = f"owner.json.tmp.{self.lock_id[:16]}"
        fd = os.open(tmp_name, os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
                     dir_fd=self._dir_fd)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(dump_compact(rec))
            fh.flush()
            os.fsync(fh.fileno())
        os.rename(tmp_name, "owner.json", src_dir_fd=self._dir_fd,
                  dst_dir_fd=self._dir_fd)
        os.fsync(self._dir_fd)

    def _verify_held(self):
        """Believe we hold the lock only if the directory AT the lock path
        is the very directory we created (inode match) and its owner
        record carries our lock_id."""
        try:
            st = os.stat(self.lockdir)
        except OSError:
            return False
        if st.st_ino != self._dir_ino:
            return False
        owner = self._read_owner()
        return isinstance(owner, dict) \
            and owner.get("lock_id") == self.lock_id

    def _read_owner(self):
        try:
            with open(os.path.join(self.lockdir, "owner.json"), "rb") as fh:
                return json.loads(fh.read().decode("utf-8"))
        except (OSError, ValueError):
            return None

    def _current_lock_id(self):
        owner = self._read_owner()
        return owner.get("lock_id") if isinstance(owner, dict) else None

    def _reclaim(self, expected_lock_id, expected_ino):
        """Rename .lock to a unique quarantine and delete it — but only if
        the directory at the path is still the exact directory that was
        classified dead (inode match, re-stated immediately before the
        rename) and the renamed directory still carries the classified
        owner (lock_id match). If a fresh lock was renamed by mistake,
        restore it and report failure so the caller retries instead of
        stealing it."""
        if expected_ino is not None:
            try:
                if os.stat(self.lockdir).st_ino != expected_ino:
                    return False  # not the directory we classified
            except OSError:
                return False
        quarantine = os.path.join(
            self.home,
            f".lock.reclaim.{os.getpid()}.{self.rng.randrange(1 << 30):x}")
        try:
            os.rename(self.lockdir, quarantine)
        except FileNotFoundError:
            return False  # a racing reclaimer got there first
        except OSError:
            return False
        qowner = None
        qowner_path = os.path.join(quarantine, "owner.json")
        if os.path.exists(qowner_path):
            try:
                with open(qowner_path, "rb") as fh:
                    qowner = json.loads(fh.read().decode("utf-8"))
            except (OSError, ValueError):
                qowner = None
        q_lock_id = qowner.get("lock_id") if isinstance(qowner, dict) \
            else None
        if q_lock_id != expected_lock_id:
            # We renamed someone else's fresh lock: put it back.
            if not os.path.exists(self.lockdir):
                os.rename(quarantine, self.lockdir)
            return False
        shutil.rmtree(quarantine, ignore_errors=True)
        return True

    def _owner_state(self):
        """Classify an existing .lock. Returns (state, lock_id, ino) where
        state is 'alive', 'dead', 'missing', or 'blocked', and lock_id/ino
        identify the exact owner record and directory that were
        classified — captured together so a reclaimer can verify it is
        acting on the lock it classified, not a fresh one."""
        try:
            ino = os.stat(self.lockdir).st_ino
        except OSError:
            return "dead", None, None
        owner_path = os.path.join(self.lockdir, "owner.json")
        # Read the owner record with ONE open, never exists()+open:
        # a holder's release (rmtree) can delete owner.json between
        # the two calls, and the old code misread that teardown as
        # a malformed/foreign lock and hard-blocked an innocent
        # acquirer (caught by the G10 contention run, pk-000421).
        # A vanished owner file is transient -- a fresh holder
        # between mkdir and publication, or a release in flight --
        # so the grace rule decides it, exactly like an absent one.
        try:
            with open(owner_path, "rb") as fh:
                raw_owner = fh.read()
        except FileNotFoundError:
            try:
                age = time.time() - os.stat(self.lockdir).st_mtime
            except OSError:
                return "dead", None, ino
            return ("dead", None, ino) if age > 5 else ("missing", None, ino)
        except OSError:
            return "blocked", None, ino
        try:
            owner = json.loads(raw_owner.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return "blocked", None, ino
        if not isinstance(owner, dict):
            return "blocked", None, ino
        for field in ("lock_id", "pid", "hostname", "acquired_utc"):
            if owner.get(field) is None:
                return "blocked", None, ino
        lock_id = owner["lock_id"]
        if owner["hostname"] != socket.gethostname():
            return "blocked", lock_id, ino  # foreign: never reclaim
        ob, pb = owner.get("boot_id"), boot_id()
        if ob is not None and pb is not None and ob != pb:
            return "dead", lock_id, ino  # owner is from a previous boot
        state = pid_alive(owner["pid"])
        if state in ("alive", "eperm"):
            osid = owner.get("process_start_id")
            psid = process_start_id(owner["pid"]) if state == "alive" else None
            if osid is not None and psid is not None and osid != psid:
                return "dead", lock_id, ino  # pid recycled
            return "alive", lock_id, ino
        return "dead", lock_id, ino

    def acquire(self, timeout=10.0):
        deadline = time.time() + timeout
        reclaimed = False
        while True:
            self.lock_id = f"{self.rng.getrandbits(128):032x}"
            try:
                os.mkdir(self.lockdir)
            except FileExistsError:
                state, classified_id, classified_ino = self._owner_state()
                if state == "dead" and not reclaimed:
                    # Freshness guard: re-read the owner at the path NOW.
                    # If the lock_id no longer equals the one classified
                    # dead, the stale lock is already gone and a fresh
                    # lock stands in its place — abort the reclaim and
                    # classify afresh instead of renaming a live lock.
                    current = self._read_owner()
                    current_id = current.get("lock_id") \
                        if isinstance(current, dict) else None
                    if current_id != classified_id:
                        continue
                    if self._reclaim(classified_id, classified_ino):
                        reclaimed = True
                    continue
                if state == "blocked":
                    raise BlockedError(
                        "lock owner record malformed/foreign; not reclaiming")
                if time.time() > deadline:
                    raise BlockedError("library lock held by a live owner")
                time.sleep(0.02)
                continue
            # We created the directory: pin it by fd/inode, publish the
            # owner record through the fd, then verify by path that the
            # lock at the path is still ours before believing we hold it.
            self._dir_fd = os.open(self.lockdir, os.O_RDONLY)
            self._dir_ino = os.fstat(self._dir_fd).st_ino
            try:
                self._publish_owner()
            except OSError:
                os.close(self._dir_fd)
                self._dir_fd = None
                if time.time() > deadline:
                    raise BlockedError("library lock acquisition raced out")
                time.sleep(0.02)
                continue
            if self._verify_held():
                return self
            os.close(self._dir_fd)
            self._dir_fd = None
            if time.time() > deadline:
                raise BlockedError("library lock acquisition raced out")
            time.sleep(0.02)

    def release(self):
        if not self._verify_held():
            raise BlockedError("cannot release a lock we do not own")
        shutil.rmtree(self.lockdir)
        if self._dir_fd is not None:
            os.close(self._dir_fd)
            self._dir_fd = None
        self.lock_id = None

    def __enter__(self):
        return self.acquire()

    def __exit__(self, *exc):
        self.release()
        return False


DEFAULT_POLICY = {
    "schema_version": 1,
    "status": "INACTIVE",
    "managed_zone": None,
    "max_event_bytes": 65536,
    "hash_cap_bytes": 104857600,
    "streaming_hash_max_seconds": 60,
    "dry_run_ttl_seconds": 86400,
    "hot_days": 30,
    "warm_days": 90,
    "cold_days": 365,
    "wave": {"min_recent_days": 30, "min_recent_count": 50,
             "max_per_wave": 200},
    "scan_limits": {"max_depth": 8, "max_files": 2000,
                    "max_bytes": 52428800, "max_seconds": 30},
    "scan_exclusions": [".git", "node_modules", "dist", "build", ".venv",
                        "vendor", "target", "__pycache__"],
    "archive_limits": {"max_members": 1000,
                       "max_expanded_bytes": 1073741824,
                       "max_compression_ratio": 100,
                       "max_extract_seconds": 30},
    "cold_format": {"tool": "tar+xz", "level": 6},
    "frozen_remote": {"enabled": False, "target": None,
                      "supports_checksum_verify": False},
    "deletion_enabled": False,
}


def default_record(entity_id):
    return {
        "entity_id": entity_id, "kind": "artifact", "path_or_root": "",
        "tier": "Hot", "temperature_inferred": False,
        "last_activity_ts": None, "pinned": False, "trust_state": "ok",
        "hash_status": "legacy_unverified", "sha256": None, "size": None,
        "summary": None, "summary_evidence": None, "refs": [],
        "archive_path": None, "archive_member": None, "deleted": False,
        "source_removed": False, "last_event_id": None, "author": None,
        "updated_ts": None, "name": None, "git_protected": None,
        "scan_permission": None, "stack": [], "features": [],
        # Provenance of the entry. SKILL.md 'The journal event contract':
        # an explicit origin always wins; absent -> "born", except
        # legacy:true -> "legacy". None here means "no create seen yet";
        # rebuild drops the key for such records (origin is artifact
        # records only, and catalog.schema.json leaves it optional).
        "origin": None,
    }


class Library:
    def __init__(self, home, author="test-agent", seed=1234):
        self.home = os.path.abspath(home)
        self.author = author
        self.rng = random.Random(seed)
        self.journal_path = os.path.join(self.home, "journal.jsonl")
        self.catalog_path = os.path.join(self.home, "catalog.jsonl")
        self.malformed_path = os.path.join(self.home, "malformed_lines.jsonl")
        self.policy_path = os.path.join(self.home, "policy.json")
        self._event_ids = None
        self._incomplete = False
        self._last_replay = None

    # ---------- setup ----------

    def lock(self):
        return LibraryLock(self.home, self.author, self.rng)

    def initialize(self, managed_zone):
        for sub in ("sidecars", "warm", "cold", "dry-runs", "reports",
                    "backups"):
            os.makedirs(os.path.join(self.home, sub), exist_ok=True)
        for path in (self.journal_path, self.catalog_path,
                     self.malformed_path):
            if not os.path.exists(path):
                open(path, "wb").close()
        policy = dict(DEFAULT_POLICY)
        policy["managed_zone"] = managed_zone
        atomic_write(self.policy_path,
                     (json.dumps(policy, indent=1, sort_keys=True) + "\n")
                     .encode("utf-8"))
        with self.lock():
            self._append_unlocked(
                "initialize", "sys_journal",
                {"home": self.home, "managed_zone_proposed": managed_zone})
            self.rebuild()

    def policy(self):
        with open(self.policy_path, "rb") as fh:
            return json.loads(fh.read().decode("utf-8"))

    def policy_sha256(self):
        return sha256_file(self.policy_path)

    def approve_policy(self, approved_by="user"):
        policy = self.policy()
        policy["status"] = "ACTIVE"
        atomic_write(self.policy_path,
                     (json.dumps(policy, indent=1, sort_keys=True) + "\n")
                     .encode("utf-8"))
        with self.lock():
            self._append_unlocked(
                "policy_approve", "sys_policy",
                {"policy_sha256": self.policy_sha256(),
                 "managed_zone": policy["managed_zone"],
                 "approved_by": approved_by})
            self.rebuild()

    def is_active(self):
        try:
            return self.policy().get("status") == "ACTIVE"
        except (OSError, ValueError):
            return False

    # ---------- journal append ----------

    def _max_event_bytes(self):
        """Event byte cap, tolerating a not-yet-written policy file.

        SKILL.md First run appends ``initialize`` BEFORE ``policy.json``
        exists, so the append path must fall back to the first-run
        default instead of failing on the missing file."""
        try:
            return self.policy()["max_event_bytes"]
        except (OSError, ValueError, KeyError):
            return DEFAULT_POLICY["max_event_bytes"]

    def _new_event_id(self, dt):
        return f"{iso_compact(dt)}-{self.rng.getrandbits(128):032x}"

    def _load_event_ids(self):
        ids = set()
        if os.path.exists(self.journal_path):
            with open(self.journal_path, "rb") as fh:
                for raw in fh:
                    try:
                        obj = json.loads(raw.decode("utf-8"))
                        if isinstance(obj, dict) and "event_id" in obj:
                            ids.add(obj["event_id"])
                    except (ValueError, UnicodeDecodeError):
                        continue
        return ids

    def append_event(self, event_type, entity_id, payload, evidence="read",
                     ts=None):
        with self.lock():
            return self._append_unlocked(event_type, entity_id, payload,
                                         evidence, ts)

    def _append_unlocked(self, event_type, entity_id, payload,
                         evidence="read", ts=None):
        if self._incomplete:
            raise BlockedError("catalog incomplete_unsupported_schema; "
                               "mutation blocked")
        if self._event_ids is None:
            self._event_ids = self._load_event_ids()
        dt = ts or datetime.now(timezone.utc)
        event_id = self._new_event_id(dt)
        event = {
            "schema_version": 1,
            "event_id": event_id,
            "ts": iso(dt),
            "event_type": event_type,
            "entity_id": entity_id,
            "author": self.author,
            "evidence": evidence,
            "payload": payload,
        }
        line = dump_compact(event)
        max_bytes = self._max_event_bytes()
        if len(line.encode("utf-8")) + 1 > max_bytes:
            payload_bytes = dump_compact(payload).encode("utf-8")
            rel = f"sidecars/{event_id}.json"
            atomic_write(os.path.join(self.home, rel), payload_bytes,
                         fp_during="append.during_sidecar_publication")
            event["payload"] = {"sidecar": {
                "rel_path": rel, "sha256": sha256_bytes(payload_bytes)}}
            line = dump_compact(event)
            if len(line.encode("utf-8")) + 1 > max_bytes:
                raise BlockedError("event too large even with sidecar")
        errors = V.validate_event(event)
        if errors:
            raise ValueError(f"event failed schema validation: {errors}")
        if event_id in self._event_ids:
            raise ValueError(f"duplicate event_id {event_id}")
        data = (line + "\n").encode("utf-8")
        # Truncated-tail seal. If the journal's last byte is not a
        # newline, the tail is a truncated line left by a killed
        # append (pk-000415 bound 2). Seal it with the newline that
        # terminates it -- prepended to THIS append's own durable
        # write, so the malformed bytes are preserved exactly as
        # evidence and this event lands on its own line. Without
        # the seal the new event would be glued onto the partial
        # line and lost inside it: an accepted event destroyed by
        # its own recovery path. Existing bytes are never modified.
        # Decided here, while the caller holds the lock, by reading
        # the final byte through a separate handle.
        if os.path.exists(self.journal_path):
            with open(self.journal_path, "rb") as fh:
                fh.seek(0, os.SEEK_END)
                if fh.tell() > 0:
                    fh.seek(-1, os.SEEK_END)
                    if fh.read(1) != b"\n":
                        data = b"\n" + data
        # D17 test-build failpoints on the append boundaries
        # (pk-000415 2.2, bounds 1-5). Inert outside a test build.
        FP.hit("append.before_open")
        fd = os.open(self.journal_path, os.O_WRONLY | os.O_APPEND)
        try:
            offset = os.lseek(fd, 0, os.SEEK_END)
            if FP.armed("append.after_partial_write"):
                # Land a strict prefix of the line, then stop: the
                # kill leaves a truncated final journal line.
                n = os.write(fd, data[: max(1, len(data) // 2)])
                if n == 0:
                    raise OSError("short write on journal append")
                FP.hit("append.after_partial_write")
            written = 0
            while written < len(data):
                n = os.write(fd, data[written:])
                if n == 0:
                    raise OSError("short write on journal append")
                written += n
            FP.hit("append.after_write_before_fsync")
            os.fsync(fd)
        finally:
            os.close(fd)
        FP.hit("append.after_fsync_before_verify")
        with open(self.journal_path, "rb") as fh:
            fh.seek(offset)
            back = fh.read(len(data))
        if json.loads(back.decode("utf-8"))["event_id"] != event_id:
            raise OSError("journal read-back verification failed")
        self._event_ids.add(event_id)
        FP.hit("append.after_verify_before_rebuild")
        return event

    # ---------- replay / rebuild ----------

    def _read_journal_lines(self):
        if not os.path.exists(self.journal_path):
            return []
        with open(self.journal_path, "rb") as fh:
            content = fh.read()
        if not content:
            return []
        lines = content.split(b"\n")
        if lines and lines[-1] == b"":
            lines.pop()
        return lines

    def _resolve_sidecar(self, payload):
        """Return (resolved_payload, error_reason)."""
        ref = payload.get("sidecar")
        if not isinstance(ref, dict):
            return None, "sidecar_malformed"
        path = os.path.join(self.home, ref.get("rel_path", ""))
        if not os.path.exists(path):
            return None, "sidecar_missing"
        with open(path, "rb") as fh:
            data = fh.read()
        if sha256_bytes(data) != ref.get("sha256"):
            return None, "sidecar_checksum_mismatch"
        try:
            return json.loads(data.decode("utf-8")), None
        except (ValueError, UnicodeDecodeError):
            return None, "sidecar_unparseable"

    def _checkpoint_start(self, parsed, unsupported_at, candidate):
        """Validate the last checkpoint event as a replay starting
        point. Returns (records, start_line, malformed, pending,
        commits, remote_verified) or None to fall closed to full
        replay. The pre-checkpoint scan re-derives exactly what full
        replay derives for lines 1..up_to_line_number WITHOUT
        applying them to records: the malformed report (it covers
        the whole journal) and the transition bookkeeping
        (pending prepares, commits, remote verifications) that a
        snapshot of records alone cannot carry."""
        idx, _raw, obj, _bad = candidate
        # A checkpoint recorded under a newer schema_version than
        # this reader supports is rejected outright; so is one
        # sitting at or after the first unsupported line (trusting
        # an event replay itself refuses to reach would jump over
        # the fail-closed stop).
        if obj.get("schema_version") not in SUPPORTED_SCHEMA_VERSIONS:
            return None
        if unsupported_at is not None and unsupported_at <= idx:
            return None
        if obj.get("entity_id") != "sys_journal":
            return None
        pay = obj.get("payload")
        if not isinstance(pay, dict) or set(pay) == {"sidecar"}:
            return None  # sidecar checkpoint payloads: full replay
        if V.validate_event(obj):
            return None
        up_to = pay.get("up_to_line_number")
        if not isinstance(up_to, int) or isinstance(up_to, bool) \
                or up_to < 1 or up_to >= idx or up_to > len(parsed):
            return None
        line_obj = parsed[up_to - 1][2]
        if line_obj is None \
                or line_obj.get("event_id") != pay.get("up_to_event_id"):
            return None
        # Support scan: no unknown schema_version / event_type in
        # lines 1..up_to_line_number.
        for p_idx, _p_raw, p_obj, _p_bad in parsed:
            if p_idx > up_to:
                break
            if p_obj is None:
                continue
            if p_obj.get("schema_version") \
                    not in SUPPORTED_SCHEMA_VERSIONS:
                return None
            if p_obj.get("event_type") not in EVENT_TYPE_SET:
                return None
        # A supersede crossing the checkpoint boundary in either
        # direction breaks equivalence with full replay (a later
        # correction of a snapshotted event is not baked in; an
        # earlier correction of a later event would be lost), so
        # fall closed.
        line_of = {p[2]["event_id"]: p[0] for p in parsed
                   if p[2] and "event_id" in p[2]}
        for p_idx, _p_raw, p_obj, _p_bad in parsed:
            if p_obj is None:
                continue
            if unsupported_at is not None and p_idx >= unsupported_at:
                break
            if p_obj.get("event_type") != "supersede":
                continue
            spay = p_obj.get("payload") or {}
            if not isinstance(spay, dict):
                continue
            target_line = line_of.get(spay.get("supersedes_event_id"))
            if target_line is not None \
                    and (p_idx <= up_to) != (target_line <= up_to):
                return None
        snap_rel = pay.get("snapshot_path") or ""
        if os.path.isabs(snap_rel):
            return None
        snap_path = os.path.join(self.home, snap_rel)
        home_real = os.path.realpath(self.home)
        snap_real = os.path.realpath(snap_path)
        if snap_real != home_real and not snap_real.startswith(
                home_real + os.sep):
            return None
        if os.path.islink(snap_path) or not os.path.isfile(snap_path):
            return None
        try:
            if sha256_file(snap_path) != pay.get("catalog_sha256"):
                return None
            with open(snap_path, "rb") as fh:
                snap = json.loads(fh.read().decode("utf-8"))
        except (OSError, ValueError, UnicodeDecodeError):
            return None
        if not isinstance(snap, dict) \
                or not isinstance(snap.get("records"), dict):
            return None
        records = {}
        for eid, rec in snap["records"].items():
            if not isinstance(eid, str) or not isinstance(rec, dict):
                return None
            if rec.get("entity_id") != eid:
                return None
            if rec.get("kind") not in ("artifact", "project"):
                return None
            if rec.get("tier") not in TIERS:
                return None
            if rec["kind"] == "artifact" and rec.get("origin") not in (
                    "born", "swept", "legacy"):
                return None  # origin recoverable only by full replay
            for key in ("_legacy",):
                if key in rec and not isinstance(rec[key], bool):
                    return None
            for key in ("_evaluated", "_activity_max"):
                if rec.get(key) is not None \
                        and not isinstance(rec.get(key), str):
                    return None
            merged = default_record(eid)
            merged.update(rec)
            records[eid] = merged
        # Pre-checkpoint scan: malformed derivation + transition
        # bookkeeping, mirroring the main pass exactly (sidecar
        # resolution first, then supersede corrections from
        # supersedes at or before the checkpoint, then validation).
        known_ids = {p[2]["event_id"]: p[2] for p in parsed
                     if p[2] and "event_id" in p[2]}
        corrections = {}
        superseded_once = set()
        for p_idx, _p_raw, p_obj, _p_bad in parsed:
            if p_idx > up_to:
                break
            if p_obj is None or p_obj.get("event_type") != "supersede":
                continue
            spay = p_obj.get("payload") or {}
            if not isinstance(spay, dict):
                continue
            target = spay.get("supersedes_event_id")
            if target not in known_ids or target in superseded_once:
                continue
            superseded_once.add(target)
            corrected = spay.get("corrected_payload")
            target_obj = known_ids[target]
            if target_obj.get("event_type") == "create" \
                    and isinstance(corrected, dict) \
                    and "origin" not in corrected:
                target_pay = target_obj.get("payload") or {}
                if isinstance(target_pay, dict) \
                        and set(target_pay) == {"sidecar"}:
                    resolved, err = self._resolve_sidecar(target_pay)
                    if err is None:
                        target_pay = resolved
                if isinstance(target_pay, dict) \
                        and "origin" in target_pay:
                    corrected = dict(corrected)
                    corrected["origin"] = target_pay["origin"]
            corrections[target] = corrected
        malformed, pending, commits, remote = [], {}, {}, {}
        for p_idx, p_raw, p_obj, p_bad in parsed:
            if p_idx > up_to:
                break
            if p_bad or p_obj is None:
                malformed.append({
                    "journal_line_number": p_idx,
                    "raw_sha256": sha256_bytes(p_raw),
                    "reason": "unparseable",
                    "raw_base64": base64.b64encode(p_raw).decode(
                        "ascii")})
                continue
            payload = dict(p_obj.get("payload") or {})
            if set(payload) == {"sidecar"}:
                resolved, err = self._resolve_sidecar(payload)
                if err:
                    malformed.append({
                        "journal_line_number": p_idx,
                        "raw_sha256": sha256_bytes(p_raw),
                        "reason": err,
                        "raw_base64": base64.b64encode(p_raw).decode(
                            "ascii")})
                    continue
                payload = resolved
            effective = p_obj
            if p_obj.get("event_id") in corrections:
                effective = dict(p_obj)
                payload = dict(corrections[p_obj["event_id"]])
                effective["payload"] = payload
            if V.validate_event({**effective, "payload": payload}):
                malformed.append({
                    "journal_line_number": p_idx,
                    "raw_sha256": sha256_bytes(p_raw),
                    "reason": "schema_violation",
                    "raw_base64": base64.b64encode(p_raw).decode(
                        "ascii")})
                continue
            etype = p_obj["event_type"]
            if etype == "remote_verify":
                remote[payload["archive_path"]] = payload
            elif etype == "transition_prepare":
                for item in payload["items"]:
                    pending[(payload["dry_run_id"],
                             item["entity_id"])] = p_obj
            elif etype == "transition_commit":
                commits[payload["dry_run_id"]] = {
                    **p_obj, "payload": payload}
                for item in payload["items"]:
                    pending.pop((payload["dry_run_id"],
                                 item["entity_id"]), None)
            elif etype == "transition_fail":
                for item in payload.get("items", []):
                    pending.pop((payload["dry_run_id"],
                                 item["entity_id"]), None)
        return records, up_to, malformed, pending, commits, remote

    def replay(self, now=None):
        """Pure replay. Returns a state dict; never writes anything."""
        now = now or datetime.now(timezone.utc)
        raw_lines = self._read_journal_lines()
        parsed = []  # (line_no, raw, obj_or_None, parse_error_bool)
        for idx, raw in enumerate(raw_lines, start=1):
            try:
                obj = json.loads(raw.decode("utf-8"))
                if not isinstance(obj, dict):
                    obj, bad = None, True
                else:
                    bad = False
            except (ValueError, UnicodeDecodeError):
                obj, bad = None, True
            parsed.append((idx, raw, obj, bad))

        # First unsupported line (fail-closed), scanning the whole journal.
        unsupported_at = None
        for idx, raw, obj, bad in parsed:
            if bad or obj is None:
                continue
            if obj.get("schema_version") not in SUPPORTED_SCHEMA_VERSIONS:
                unsupported_at = idx
                break
            if obj.get("event_type") not in EVENT_TYPE_SET:
                unsupported_at = idx
                break

        # Checkpoint (A23): an optimization hint ONLY. The LAST
        # checkpoint event is the only candidate; if it fails any
        # check, replay falls closed to the full journal (an earlier
        # valid checkpoint is not resurrected -- the newest claim
        # about the snapshot state is the one that must hold).
        # Trusted only if ALL of: the checkpoint event itself is
        # supported-schema and schema-valid; the support scan of
        # lines 1..up_to_line_number finds no unknown schema_version
        # or event_type (a checkpoint never jumps over an unsupported
        # event); up_to_event_id names the event on that line; the
        # snapshot path stays inside the library home, is a regular
        # non-symlink file, and its checksum matches; every artifact
        # record in the snapshot carries `origin` (a snapshot lacking
        # it is not a valid starting point for origin -- recover only
        # by full replay); and no supersede after the checkpoint
        # corrects an event at or before it (the correction is not
        # baked into the snapshot, so equivalence would break).
        start_records = {}
        start_line = 0
        checkpoint_used = False
        pre_malformed = []
        pre_pending, pre_commits, pre_remote = {}, {}, {}
        candidates = [p for p in parsed
                      if p[2] and p[2].get("event_type") == "checkpoint"]
        if candidates:
            got = self._checkpoint_start(parsed, unsupported_at,
                                         candidates[-1])
            if got is not None:
                (start_records, start_line, pre_malformed,
                 pre_pending, pre_commits, pre_remote) = got
                checkpoint_used = True

        state = {
            "records": start_records,
            "malformed": list(pre_malformed),
            "incomplete": False,
            "unsupported_at": None,
            "checkpoint_used": checkpoint_used,
            "evaluated": {},       # entity_id -> latest state-defining event
            "activity": {},        # entity_id -> max activity ts (str)
            "pending_prepares": pre_pending,
            "remote_verified": pre_remote,
            "commits": pre_commits,
        }
        records = state["records"]
        for eid, rec in records.items():
            state["evaluated"][eid] = rec.get("_evaluated")
            state["activity"][eid] = rec.get("_activity_max")
        # Supersede pre-pass over the events we will apply.
        events = []
        for idx, raw, obj, bad in parsed:
            if idx <= start_line:
                continue
            if unsupported_at is not None and idx >= unsupported_at:
                break
            if bad or obj is None:
                state["malformed"].append({
                    "journal_line_number": idx,
                    "raw_sha256": sha256_bytes(raw),
                    "reason": "unparseable",
                    "raw_base64": base64.b64encode(raw).decode("ascii"),
                })
                continue
            events.append((idx, raw, obj))

        known_ids = {}
        for idx, raw, obj, bad in parsed:
            if obj is not None and "event_id" in obj:
                known_ids[obj["event_id"]] = obj
        corrections = {}
        superseded_once = set()
        for idx, raw, obj in events:
            if obj["event_type"] != "supersede":
                continue
            pay = obj.get("payload") or {}
            target = pay.get("supersedes_event_id")
            ent = obj["entity_id"]
            if target not in known_ids:
                rec = records.setdefault(ent, default_record(ent))
                rec["trust_state"] = "suspect"  # dangling pointer
            elif target in superseded_once:
                rec = records.setdefault(ent, default_record(ent))
                rec["trust_state"] = "suspect"  # supersession fork
            else:
                superseded_once.add(target)
                corrected = pay.get("corrected_payload")
                # SKILL.md:75 -- a supersede's corrected_payload
                # carries the target's origin verbatim whenever the
                # target carries one; the replay default (absent ->
                # born) applies only when origin is absent from every
                # version of the create.
                target_obj = known_ids[target]
                if target_obj.get("event_type") == "create" \
                        and isinstance(corrected, dict) \
                        and "origin" not in corrected:
                    target_pay = target_obj.get("payload") or {}
                    if set(target_pay) == {"sidecar"}:
                        resolved, err = self._resolve_sidecar(target_pay)
                        if err is None:
                            target_pay = resolved
                    if isinstance(target_pay, dict) \
                            and "origin" in target_pay:
                        corrected = dict(corrected)
                        corrected["origin"] = target_pay["origin"]
                corrections[target] = corrected

        for idx, raw, obj in events:
            etype = obj["event_type"]
            ent = obj["entity_id"]
            payload = dict(obj.get("payload") or {})
            if "sidecar" in payload and set(payload) == {"sidecar"}:
                resolved, err = self._resolve_sidecar(payload)
                if err:
                    state["malformed"].append({
                        "journal_line_number": idx,
                        "raw_sha256": sha256_bytes(raw),
                        "reason": err,
                        "raw_base64": base64.b64encode(raw).decode("ascii"),
                    })
                    rec = records.setdefault(ent, default_record(ent))
                    rec["trust_state"] = "suspect"
                    continue
                payload = resolved
            effective = obj
            if obj["event_id"] in corrections:
                effective = dict(obj)
                effective["payload"] = corrections[obj["event_id"]]
                payload = dict(corrections[obj["event_id"]])
            errors = V.validate_event({**effective, "payload": payload})
            if errors:
                state["malformed"].append({
                    "journal_line_number": idx,
                    "raw_sha256": sha256_bytes(raw),
                    "reason": "schema_violation",
                    "raw_base64": base64.b64encode(raw).decode("ascii"),
                })
                continue
            self._apply(state, obj, payload)
        if unsupported_at is not None:
            state["incomplete"] = True
            state["unsupported_at"] = unsupported_at
        self._finalize_temperatures(state, now)
        self._last_replay = state
        return state

    def _apply(self, state, obj, payload):
        records = state["records"]
        etype = obj["event_type"]
        ent = obj["entity_id"]
        ts = obj["ts"]
        if etype in STATE_DEFINING and ent not in ("sys_policy", "sys_journal"):
            state["evaluated"][ent] = obj["event_id"]
        # A legacy create is intake bookkeeping, not activity: the
        # file's clock is its modification time, inferred, until a
        # semantic update/access/reheat proves journal activity
        # (SKILL.md Temperature: legacy entries fall back to mtime
        # with temperature_inferred true).
        if etype in ACTIVITY_TYPES \
                and ent not in ("sys_policy", "sys_journal") \
                and not (etype == "create" and payload.get("legacy")):
            cur = state["activity"].get(ent)
            if cur is None or ts > cur:
                state["activity"][ent] = ts
        if etype == "remote_verify":
            state["remote_verified"][payload["archive_path"]] = payload
        if ent in ("sys_policy", "sys_journal") and etype not in (
                "transition_prepare", "transition_commit",
                "transition_source_removed", "transition_fail",
                "remote_verify"):
            return
        rec = records.setdefault(ent, default_record(ent))
        rec["last_event_id"] = obj["event_id"]
        rec["author"] = obj["author"]
        rec["updated_ts"] = ts
        if etype == "create":
            rec.update({
                "path_or_root": payload["path"], "size": payload["size"],
                "sha256": payload["sha256"],
                "hash_status": payload["hash_status"],
                "summary": payload["summary"],
                "summary_evidence": payload["summary_evidence"],
                "refs": list(payload["refs"]),
                # SKILL.md replay precedence: explicit origin wins;
                # absent -> "born", legacy:true -> "legacy".
                "origin": payload.get("origin") or (
                    "legacy" if payload.get("legacy") else "born"),
            })
            rec["_legacy"] = bool(payload["legacy"])
        elif etype == "update":
            if payload.get("new_path"):
                rec["path_or_root"] = payload["new_path"]
            elif payload.get("path"):
                rec["path_or_root"] = payload["path"]
            rec["size"] = payload["size"]
            rec["sha256"] = payload["sha256"]
            rec["hash_status"] = payload["hash_status"]
            if "summary" in payload:
                rec["summary"] = payload["summary"]
            if "summary_evidence" in payload:
                rec["summary_evidence"] = payload["summary_evidence"]
        elif etype == "checksum_backfill":
            rec["sha256"] = payload["sha256"]
            rec["size"] = payload["size"]
            rec["hash_status"] = payload["result"]
        elif etype == "refs_update":
            refs = [r for r in rec["refs"] if r not in payload["remove"]]
            for r in payload["add"]:
                if r not in refs:
                    refs.append(r)
            rec["refs"] = refs
        elif etype == "pin":
            rec["pinned"] = True
        elif etype == "unpin":
            rec["pinned"] = False
        elif etype == "audit_suspect":
            rec["trust_state"] = "suspect"
            if payload["reason"] in ("checksum_mismatch", "missing_file"):
                rec["hash_status"] = "mismatched"
        elif etype == "suspect_clear":
            rec["trust_state"] = "ok"
            rec["sha256"] = payload["verified_sha256"]
            rec["size"] = payload["new_size"]
            rec["hash_status"] = payload["new_hash_status"]
        elif etype == "project_register":
            rec.update({
                "kind": "project", "path_or_root": payload["root"],
                "name": payload["name"],
                "git_protected": payload["git_protected"],
                "scan_permission": payload["scan_permission"],
                "stack": payload["stack"],
                "features": [dict(f) for f in payload["features"]],
            })
        elif etype == "project_feature_upsert":
            feats = {(f["capability"], f["pattern"]): f
                     for f in rec["features"]}
            for f in payload["features"]:
                feats[(f["capability"], f["pattern"])] = dict(f)
            rec["features"] = [feats[k] for k in sorted(feats)]
        elif etype == "project_card_update":
            if payload.get("name") is not None:
                rec["name"] = payload["name"]
            if payload.get("git_protected") is not None:
                rec["git_protected"] = payload["git_protected"]
            if payload.get("scan_permission") is not None:
                rec["scan_permission"] = payload["scan_permission"]
            if payload.get("stack_replace") is not None:
                rec["stack"] = payload["stack_replace"]
            if payload.get("root_replace") is not None:
                rec["path_or_root"] = payload["root_replace"]
        elif etype == "transition_prepare":
            for item in payload["items"]:
                state["pending_prepares"][
                    (payload["dry_run_id"], item["entity_id"])] = obj
                irec = records.setdefault(item["entity_id"],
                                          default_record(item["entity_id"]))
                irec["archive_member"] = item["archive_member"]
        elif etype == "transition_commit":
            state["commits"][payload["dry_run_id"]] = {
                **obj, "payload": payload}
            for item in payload["items"]:
                # transition_commit is state-defining PER ITEM (the
                # envelope is sys_journal for multi-item transitions, so
                # the envelope-level bookkeeping above never fires).
                state["evaluated"][item["entity_id"]] = obj["event_id"]
                irec = records.setdefault(item["entity_id"],
                                          default_record(item["entity_id"]))
                irec["archive_path"] = payload["archive_path"]
                irec["tier"] = payload["to_tier"]
                irec["source_removed"] = False
                state["pending_prepares"].pop(
                    (payload["dry_run_id"], item["entity_id"]), None)
        elif etype == "transition_source_removed":
            for item in payload["items"]:
                irec = records.setdefault(item["entity_id"],
                                          default_record(item["entity_id"]))
                irec["source_removed"] = True
        elif etype == "transition_fail":
            for item in payload.get("items", []):
                state["pending_prepares"].pop(
                    (payload["dry_run_id"], item["entity_id"]), None)
        elif etype == "reheat":
            rec["archive_path"] = None
            rec["archive_member"] = None
            rec["tier"] = "Hot"
            rec["path_or_root"] = payload["restored_path"]
            rec["sha256"] = payload["sha256"]
            rec["source_removed"] = False
        elif etype == "tombstone":
            rec["deleted"] = True

    def _finalize_temperatures(self, state, now):
        policy = self.policy() if os.path.exists(self.policy_path) \
            else DEFAULT_POLICY
        for ent, rec in state["records"].items():
            rec["_evaluated"] = state["evaluated"].get(ent)
            act = state["activity"].get(ent)
            # A physically transitioned tier (archive_path set by a
            # commit) is state, never re-derived. A merely derived
            # tier -- including one restored from a checkpoint
            # snapshot taken earlier -- is recomputed from age, so
            # checkpoint replay and full replay agree at any `now`.
            physical = bool(rec.get("archive_path"))
            if act:
                rec["last_activity_ts"] = act
                rec["temperature_inferred"] = False
                age = (now - parse_iso(act)).total_seconds()
                if not physical and not rec.get("_legacy"):
                    rec["tier"] = self._temperature_for_age(age, policy)
                elif not physical and rec.get("_legacy"):
                    # Legacy entry with later semantic activity: the
                    # journal clock governs from that activity on.
                    rec["tier"] = self._temperature_for_age(age, policy)
            elif rec.get("_legacy"):
                rec["temperature_inferred"] = True
                path = rec["path_or_root"]
                if path and os.path.exists(path):
                    mtime = datetime.fromtimestamp(
                        os.path.getmtime(path), tz=timezone.utc)
                    rec["last_activity_ts"] = iso(mtime)
                    age = (now - mtime).total_seconds()
                    if not physical:
                        rec["tier"] = self._temperature_for_age(
                            age, policy)

    @staticmethod
    def _temperature_for_age(age_seconds, policy):
        if age_seconds < policy["hot_days"] * 86400:
            return "Hot"
        if age_seconds < policy["warm_days"] * 86400:
            return "Warm"
        if age_seconds < policy["cold_days"] * 86400:
            return "Cold"
        return "Frozen"

    def catalog_bytes(self, state):
        """Serialize the derived catalog and malformed report for a
        replay state, byte-exactly as ``rebuild_catalog`` writes them.
        Pure: no filesystem access, so callers (manifest) can hash the
        derived catalog without writing it."""
        meta = {"catalog_status": ("incomplete_unsupported_schema"
                                   if state["incomplete"] else "ok")}
        if state["incomplete"]:
            meta["unsupported_line"] = state["unsupported_at"]
        lines = [dump_compact(meta)]
        public_keys = [k for k in default_record("x")]
        for eid in sorted(state["records"]):
            if eid in ("sys_policy", "sys_journal"):
                continue  # system events never become catalog records
            rec = state["records"][eid]
            out = {k: rec.get(k) for k in public_keys}
            out["kind"] = rec["kind"]
            if out.get("origin") is None:
                # No create seen: origin is artifact records only and
                # optional in catalog.schema.json, so omit, never null.
                out.pop("origin", None)
            lines.append(dump_compact(out))
        catalog = ("\n".join(lines) + "\n").encode("utf-8")
        mlines = [dump_compact(m) for m in state["malformed"]]
        malformed = (("\n".join(mlines) + "\n") if mlines else "") \
            .encode("utf-8")
        return catalog, malformed

    def rebuild_catalog(self, now=None, state=None):
        """PURE rebuild (pk-000414 D13): journal -> catalog.jsonl +
        malformed_lines.jsonl only. Never writes project cards and
        never touches any project, so it cannot fail because a project
        is unreachable. Caller holds the lock. Returns the replay
        state."""
        if state is None:
            state = self.replay(now=now)
        self._incomplete = state["incomplete"]
        catalog, malformed = self.catalog_bytes(state)
        atomic_write(
            self.catalog_path, catalog,
            fp_during="rebuild.during_catalog_write",
            fp_after_fsync="rebuild.after_catalog_fsync_before_rename",
            fp_after_rename="rebuild.after_rename_before_dir_fsync")
        atomic_write(self.malformed_path, malformed)
        return state

    def project_cards(self, state=None, now=None, only=None):
        """Best-effort projection (D13): refresh project card shards
        from a replay state. Returns (refreshed, debt) where debt lists
        {"project", "reason"} for every project whose shard could not
        be written; a debt entry never raises and never contaminates
        the catalog rebuild."""
        if state is None:
            state = self.replay(now=now)
        refreshed, debt = [], []
        for eid in sorted(state["records"]):
            rec = state["records"][eid]
            if rec["kind"] != "project" or not rec["path_or_root"]:
                continue
            if only is not None and eid not in only:
                continue
            root = rec["path_or_root"]
            try:
                if not os.path.isdir(root):
                    debt.append({"project": eid,
                                 "reason": "root_unavailable"})
                    continue
                shard = os.path.join(root, ".artifact-lorekeeper")
                os.makedirs(shard, exist_ok=True)
                card = {k: rec.get(k) for k in (
                    "entity_id", "name", "git_protected",
                    "scan_permission", "stack", "features")}
                atomic_write(os.path.join(shard, "card.json"),
                             (dump_compact(card) + "\n").encode("utf-8"))
                refreshed.append(eid)
            except OSError as exc:
                debt.append({"project": eid,
                             "reason": f"os_error: {exc}"})
        return refreshed, debt

    def rebuild(self, now=None):
        """Legacy v9 composite retained for the frozen conformance
        suite: pure catalog rebuild + card projection in one call.
        The v2 CLI composes ``rebuild_catalog()`` and
        ``project_cards()`` explicitly (D13); this wrapper preserves
        the exact behaviour the suite was written against. Caller
        holds the lock (or accepts the race in tests). Returns the
        replay state."""
        state = self.rebuild_catalog(now=now)
        FP.hit("rebuild.after_publication_before_projection")
        self.project_cards(state)
        return state

    def write_checkpoint(self):
        """Snapshot the current catalog records and append a checkpoint
        event naming them. Caller holds no lock; this helper locks."""
        state = self.replay()
        snap = {"records": {}}
        for eid, rec in state["records"].items():
            keep = {k: v for k, v in rec.items() if not k.startswith("_")}
            keep["_legacy"] = bool(rec.get("_legacy"))
            keep["_evaluated"] = state["evaluated"].get(eid)
            keep["_activity_max"] = state["activity"].get(eid)
            snap["records"][eid] = keep
        lines = self._read_journal_lines()
        rel = f"backups/snapshot-{len(lines) + 1}.json"
        data = dump_compact(snap).encode("utf-8")
        atomic_write(os.path.join(self.home, rel), data)
        with self.lock():
            ev = self._append_unlocked(
                "checkpoint", "sys_journal",
                {"snapshot_path": rel,
                 "catalog_sha256": sha256_bytes(data),
                 "up_to_event_id": self._last_event_id(),
                 "up_to_line_number": len(lines)})
            self.rebuild()
        return ev

    def _last_event_id(self):
        last = None
        for raw in self._read_journal_lines():
            try:
                obj = json.loads(raw.decode("utf-8"))
                if isinstance(obj, dict) and "event_id" in obj:
                    last = obj["event_id"]
            except (ValueError, UnicodeDecodeError):
                continue
        return last

    def read_catalog_records(self):
        records = {}
        if os.path.exists(self.catalog_path):
            with open(self.catalog_path, "rb") as fh:
                for line in fh:
                    obj = json.loads(line.decode("utf-8"))
                    if "entity_id" in obj:
                        records[obj["entity_id"]] = obj
        return records
