"""artifact-lorekeeper v2 CLI -- Release A core command surface.

One executable, Python 3 standard library only, launched by
``scripts/artifact-lorekeeper``. This module is the command layer over
the promoted reference core (``refimpl.core`` / ``sweep`` /
``vocabulary`` / ``search``): there is exactly one journal, lock, and
replay implementation, and it is NOT re-implemented here.

Every mutating command is ONE transaction (pk-000414 D1): capability
gate, library lock, replay + precondition checks, journal append(s),
PURE catalog rebuild (D13), optional best-effort card projection for
the command's own projects (projection debt is reported, never fatal),
postcondition check, and one structured JSON envelope on stdout:
{result, operation, events, entities, risks, next_action, ...}.
Agents never call append and rebuild separately.

Release A scope (pk-000415 rows A1-A20) plus Release B audit and
repair (rows B1-B5: ``audit``, ``suspect clear``, ``repair
supersede``, ``recover transitions``, ``project reproject``).
Deferred rows are NOT implemented and are named as such: A21
intake survey and A22 intake wave (the amnesty protocol is its
own workflow), A23 checkpoint write (an optimization; replay
stays correct without it). Release C lifecycle Warm/Cold (rows
C1-C7: ``dry-run create``, ``execute``, ``reheat``) is
implemented below; Release D (frozen/deletion) is refused by
the capability table below, per D6/D11, and has no command
surface here. A6 writer migrate arrived
with the stage-2 promotion gate: it is authorized only on a
clean writer preflight (the shadow), and it authenticates the
policy ``writer`` field through the ``writer_migration`` event
(see ``activation``).

Capability gates (D11) in this contract generation: the published
policy object carries exactly its specified fields, so gates are
enforced as (a) the spec's activation gate -- policy ACTIVE *and* a
``policy_approve`` event whose recorded sha256 matches the current
policy bytes (post-cutover: the bytes with the ``writer`` field
removed, the field itself authenticated by its migration event)
-- plus (b) this CLI's release-stage capability table.

Failpoints (D17): this build carries failpoint hooks ONLY behind
the explicit test-build gate (``refimpl.failpoints``:
``ARTIFACT_LOREKEEPER_TEST_BUILD=1`` plus a named
``LOREKEEPER_FAILPOINT``). In a default build every hook is inert
and the durable-write paths are byte-identical to a hookless
build. ``doctor`` reports loudly in both directions: foreign
failpoint variables in a non-test build are a finding, and armed
hooks under a test build are announced as ACTIVE.
"""

import argparse
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile
from datetime import datetime, timedelta, timezone

from .core import (BlockedError, DEFAULT_POLICY, Library, atomic_write,
                   dump_compact, fsync_dir, iso, sha256_bytes,
                   sha256_file)
from . import failpoints as FP
from . import search as search_mod
from . import sweep as sweep_mod
from . import vocabulary as vocab_mod
from schemas import registry as R
from schemas import validate as V

CLI_NAME = "artifact-lorekeeper"
CLI_VERSION = "2.0.0-c1"

# D11 capability table for this release stage (D6): Release A, B
# (audit/repair) and C (warm/cold lifecycle) capabilities are on;
# D (frozen/deletion) is refused until its own promotion gate
# passes.
CAPABILITIES = {
    "catalog": True,
    "project_index": True,
    "audit": True,
    "warm_transition": True,
    "cold_transition": True,
    "frozen_transition": False,
    "deletion": False,
}

SUMMARY_EVIDENCE_TO_EVENT_EVIDENCE = {
    "content_read": "read",
    "filename_inferred": "inferred",
    "user_stated": "stated",
}


class CliBlocked(Exception):
    """A gate refused the command; carries envelope-ready detail."""

    def __init__(self, risks, next_action=None, **extra):
        super().__init__("; ".join(risks))
        self.risks = risks
        self.next_action = next_action
        self.extra = extra


def envelope(result, operation, events=None, entities=None, risks=None,
             next_action=None, **extra):
    env = {"result": result, "operation": operation,
           "events": events or [], "entities": entities or [],
           "risks": risks or [], "next_action": next_action}
    env.update(extra)
    return env


def new_entity_id(prefix):
    return f"{prefix}_{os.urandom(8).hex()}"


def failpoints_active():
    return sorted(k for k in os.environ
                  if k.startswith("LOREKEEPER_FAILPOINT"))


def test_build():
    return os.environ.get("ARTIFACT_LOREKEEPER_TEST_BUILD") == "1"


# ---------------------------------------------------------------------
# Library state, activation gate, capability gate
# ---------------------------------------------------------------------

def activation(lib):
    """The spec's activation gate, checked in full: policy.json
    present, status ACTIVE, and a policy_approve event in the journal
    whose recorded sha256 matches the current policy bytes."""
    out = {"initialized": False, "policy": None, "policy_status": None,
           "approve_bound": False, "active": False}
    if not os.path.isdir(lib.home):
        return out
    if not (os.path.exists(lib.policy_path)
            or os.path.exists(lib.journal_path)):
        return out
    out["initialized"] = True
    try:
        out["policy"] = lib.policy()
    except (OSError, ValueError):
        return out
    out["policy_status"] = out["policy"].get("status")
    if out["policy_status"] != "ACTIVE":
        return out
    try:
        current_sha = lib.policy_sha256()
    except OSError:
        return out
    recorded_sha = None
    migration = None
    for raw in lib._read_journal_lines():
        try:
            obj = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            continue
        if not isinstance(obj, dict):
            continue
        pay = obj.get("payload") or {}
        if not isinstance(pay, dict):
            continue
        if obj.get("event_type") == "policy_approve":
            recorded_sha = pay.get("policy_sha256")
            if pay.get("policy_sha256") == current_sha and \
                    pay.get("managed_zone") == \
                    out["policy"].get("managed_zone"):
                out["approve_bound"] = True
        elif obj.get("event_type") == "writer_migration":
            migration = pay
    if not out["approve_bound"]:
        out["approve_bound"] = _migrated_binding(
            lib, out["policy"], recorded_sha, migration)
    out["active"] = out["approve_bound"]
    return out


def _version_tuple(text):
    nums = []
    for part in str(text or "").replace("-", ".").split("."):
        if part.isdigit():
            nums.append(int(part))
        else:
            break
    return tuple(nums)


def _migrated_binding(lib, policy, recorded_sha, migration):
    """Post-cutover activation binding (pk-000415 row A6).

    Once ``writer migrate`` has run, the policy bytes legitimately
    differ from the bytes the user approved: the ``writer`` field
    was added by the cutover. The approval binding is therefore
    verified against the canonical policy bytes with the ``writer``
    field removed, and the field itself is authenticated by the
    ``writer_migration`` event: its recorded mode and minimum
    version must equal the field's, and this build must satisfy
    the minimum. Anything else leaves the library unbound."""
    writer = (policy or {}).get("writer")
    if not isinstance(writer, dict) \
            or writer.get("mode") != "cli_required":
        return False
    if not isinstance(migration, dict):
        return False
    if migration.get("writer_mode") != "cli_required":
        return False
    if migration.get("minimum_cli_version") != \
            writer.get("minimum_version"):
        return False
    if _version_tuple(writer.get("minimum_version")) > \
            _version_tuple(CLI_VERSION):
        return False
    if recorded_sha is None:
        return False
    stripped = {k: v for k, v in policy.items() if k != "writer"}
    canon = (json.dumps(stripped, indent=1, sort_keys=True) + "\n") \
        .encode("utf-8")
    return sha256_bytes(canon) == recorded_sha


def require_initialized(lib, operation):
    if not os.path.isdir(lib.home) or not (
            os.path.exists(lib.policy_path)
            or os.path.exists(lib.journal_path)):
        raise CliBlocked(
            [f"artifact-lorekeeper is not initialized at {lib.home}; "
             "run init first"], next_action="init")


def require_active(lib, operation):
    act = activation(lib)
    if not act["initialized"]:
        raise CliBlocked(
            [f"artifact-lorekeeper is not initialized at {lib.home}; "
             "run init first"], next_action="init")
    if not act["active"]:
        raise CliBlocked(
            ["setup is incomplete and policy approval is pending "
             f"(policy_status={act['policy_status']}, "
             f"approve_bound={act['approve_bound']})"],
            next_action="policy approve")
    return act


def require_capability(name):
    if not CAPABILITIES.get(name, False):
        raise CliBlocked(
            [f"capability {name!r} has not reached its release gate "
             "in this CLI build (pk-000414 D6/D11)"])


# ---------------------------------------------------------------------
# The one-transaction wrapper (D1)
# ---------------------------------------------------------------------

def transact(lib, operation, body, gate=None):
    """Run ``body(lib, state)`` as one CLI transaction.

    body appends via ``lib._append_unlocked`` and returns a dict:
    {events, entities, risks, next_action, extra, project_ids,
    result (optional override)}. The wrapper then performs the pure
    rebuild, projects cards for ``project_ids`` (debt reported as
    risks, never fatal -- D13), and verifies the derived catalog
    reports status ok before the envelope may say completed.
    """
    if gate:
        require_capability(gate)
    require_active(lib, operation)
    with lib.lock():
        state = lib.replay()
        if state["incomplete"]:
            return envelope(
                "blocked", operation,
                risks=["catalog incomplete_unsupported_schema at "
                       f"journal line {state['unsupported_at']}; "
                       "mutation blocked"],
                next_action="doctor")
        out = body(lib, state)
        state2 = lib.rebuild_catalog()
        FP.hit("rebuild.after_publication_before_projection")
        if state2["incomplete"]:
            return envelope(
                "blocked", operation, events=out.get("events", []),
                risks=["rebuild derived an incomplete catalog; "
                       "journal kept, catalog marked "
                       "incomplete_unsupported_schema"],
                next_action="doctor")
        risks = list(out.get("risks", []))
        debt = []
        if out.get("project_ids"):
            _refreshed, debt = lib.project_cards(
                state2, only=set(out["project_ids"]))
        for d in debt:
            risks.append(f"projection_debt: project {d['project']}: "
                         f"{d['reason']} (card refresh is best-effort; "
                         "the catalog is authoritative)")
        return envelope(out.get("result", "completed"), operation,
                        events=out.get("events", []),
                        entities=out.get("entities", []),
                        risks=risks,
                        next_action=out.get("next_action"),
                        **out.get("extra", {}))


# ---------------------------------------------------------------------
# A1 init / A2 policy approve
# ---------------------------------------------------------------------

def cmd_init(lib, args):
    home = lib.home
    zone = os.path.abspath(args.zone)
    if os.path.exists(lib.policy_path) or (
            os.path.exists(lib.journal_path)
            and os.path.getsize(lib.journal_path) > 0):
        raise CliBlocked(["library already initialized at "
                          f"{home}"], next_action="status")
    if not os.path.isdir(zone):
        raise CliBlocked([f"managed zone is not a directory: {zone}"])
    home_real = os.path.realpath(home)
    zone_real = os.path.realpath(zone)
    user_home = os.path.realpath(os.path.expanduser("~"))
    problems = []
    if zone_real == home_real:
        problems.append("managed zone must not equal the library home")
    if zone_real.startswith(home_real + os.sep):
        problems.append("managed zone must not be inside the library "
                        "home")
    if home_real.startswith(zone_real + os.sep):
        problems.append("library home must not be inside the managed "
                        "zone")
    if zone_real == os.sep:
        problems.append("managed zone must not be /")
    if zone_real == user_home:
        problems.append("managed zone must not be the user's home "
                        "directory itself")
    if problems:
        raise CliBlocked(problems)
    for sub in ("sidecars", "warm", "cold", "dry-runs", "reports",
                "backups"):
        os.makedirs(os.path.join(home, sub), exist_ok=True)
    for path in (lib.journal_path, lib.catalog_path, lib.malformed_path):
        if not os.path.exists(path):
            open(path, "wb").close()
    fsync_dir(home)  # K-8: the first durable names get a directory fsync
    with lib.lock():
        ev = lib._append_unlocked(
            "initialize", "sys_journal",
            {"home": home, "managed_zone_proposed": zone})
        lib.rebuild_catalog()
    policy = dict(DEFAULT_POLICY)
    policy["managed_zone"] = zone
    atomic_write(lib.policy_path,
                 (json.dumps(policy, indent=1, sort_keys=True) + "\n")
                 .encode("utf-8"))
    return envelope("completed", "init", events=[ev["event_id"]],
                    **{"home": home, "managed_zone_proposed": zone,
                           "policy_status": "INACTIVE"},
                    next_action="policy approve")


def cmd_policy_approve(lib, args):
    require_initialized(lib, "policy approve")
    act = activation(lib)
    if act["active"]:
        return envelope("completed", "policy approve",
                        **{"policy_sha256": lib.policy_sha256(),
                               "managed_zone":
                                   act["policy"]["managed_zone"],
                               "already_active": True})

    def body(lib, _state):
        policy = lib.policy()
        policy["status"] = "ACTIVE"
        data = (json.dumps(policy, indent=1, sort_keys=True)
                + "\n").encode("utf-8")
        # Append BEFORE writing: the event binds the sha of the exact
        # intended bytes. If the append refuses, the policy file is
        # untouched and approval can simply be retried; the reverse
        # order could strand an ACTIVE policy with no binding event.
        ev = lib._append_unlocked(
            "policy_approve", "sys_policy",
            {"policy_sha256": sha256_bytes(data),
             "managed_zone": policy["managed_zone"],
             "approved_by": args.approved_by})
        atomic_write(lib.policy_path, data)
        return {"events": [ev["event_id"]],
                "extra": {"policy_sha256": sha256_bytes(data),
                          "managed_zone": policy["managed_zone"]}}

    # policy approve is the activation act itself: it cannot require
    # an already-active library, so it runs its own lock scope here
    # instead of transact()'s require_active.
    with lib.lock():
        state = lib.replay()
        if state["incomplete"]:
            return envelope("blocked", "policy approve",
                            risks=["catalog incomplete_unsupported_"
                                   "schema; mutation blocked"],
                            next_action="doctor")
        out = body(lib, state)
        lib.rebuild_catalog()
        return envelope("completed", "policy approve",
                        events=out["events"], **out["extra"])


# ---------------------------------------------------------------------
# A3 status / A4 doctor / A5 writer preflight (all read-only)
# ---------------------------------------------------------------------

def cmd_status(lib, args):
    act = activation(lib)
    if not act["initialized"]:
        raise CliBlocked(
            [f"artifact-lorekeeper is not initialized at {lib.home}; "
             "say \"initialize artifact-lorekeeper\" to set it up."],
            next_action="init")
    policy = act["policy"] or {}
    catalog_status = "absent"
    if os.path.exists(lib.catalog_path):
        try:
            with open(lib.catalog_path, "rb") as fh:
                catalog_status = json.loads(
                    fh.readline().decode("utf-8")).get(
                        "catalog_status", "unknown")
        except (OSError, ValueError):
            catalog_status = "unreadable"
    replayed_through = None
    manifest_path = os.path.join(lib.home, "manifest.json")
    if os.path.exists(manifest_path):
        try:
            with open(manifest_path, "rb") as fh:
                replayed_through = json.loads(
                    fh.read().decode("utf-8")).get(
                        "replayed_through_event_id")
        except (OSError, ValueError):
            replayed_through = None
    if replayed_through is None:
        replayed_through = lib._last_event_id()
    sweep_state = sweep_mod.load_sweep_state(lib)
    orphan_rate = sweep_state.get("trigger_orphan_rate")
    return envelope(
        "read-only", "status",
        **{
            "policy_status": act["policy_status"],
            "approve_bound": act["approve_bound"],
            "active": act["active"],
            "writer": policy.get("writer") or {
                "mode": "prose",
                "source": "default (no writer field; cutover is a "
                          "later, gated step)"},
            "catalog_status": catalog_status,
            "replayed_through_event_id": replayed_through,
            "sweep": sweep_state,
            "failpoints_active": failpoints_active(),
            "capabilities": dict(CAPABILITIES),
            "observability": {
                "managed_zone_orphan_rate": orphan_rate,
                "project_closeout_omission_rate": None,
                "feature_index_miss_repaired_rate": None,
                "registered_project_commit_preflight_omission_rate":
                    None,
                "measured": {
                    "managed_zone_orphan_rate": orphan_rate is not None,
                    "project_closeout_omission_rate": False,
                    "feature_index_miss_repaired_rate": False,
                    "registered_project_commit_preflight_omission_"
                    "rate": False},
                "note": "rates 2-4 (D16) are not derivable from "
                        "library state alone; reported as null, "
                        "never estimated",
            },
        })


def _fs_class(path):
    """Filesystem class of a path, per the pk-000415 section 7 matrix.
    Honest about uncertainty: anything unrecognized is 'unknown'."""
    fstype = "unknown"
    try:
        best_len = -1
        with open("/proc/mounts", "r", encoding="utf-8") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) < 3:
                    continue
                mnt = parts[1].replace("\\040", " ")
                if path == mnt or path.startswith(
                        mnt.rstrip("/") + "/") or mnt == "/":
                    if len(mnt) > best_len:
                        best_len = len(mnt)
                        fstype = parts[2]
    except OSError:
        pass
    # Classes follow pk-000415 section 7 as amended 2026-12-07:
    # ext4 proven (Actions run 47823997910), APFS proven (run
    # 47823233095), XFS claim revoked by the gaffer (no hosted test
    # route exists), so xfs reports untested, never supported.
    table = {"ext4": "supported", "xfs": "untested",
             "apfs": "supported",
             "nfs": "reduced_durability", "nfs4": "reduced_durability",
             "smbfs": "reduced_durability", "cifs": "reduced_durability",
             "overlay": "untested"}
    cls = table.get(fstype)
    if cls is None:
        cls = "untested" if fstype.startswith("fuse") else "unknown"
    return fstype, cls


def cmd_doctor(lib, args):
    if not os.path.isdir(lib.home):
        raise CliBlocked(
            [f"artifact-lorekeeper is not initialized at {lib.home}"],
            next_action="init")
    checks = []

    def check(name, status, detail, classification=None, entities=None,
              safe_operations=None, recovery=None):
        checks.append({
            "invariant": name, "status": status,
            "classification": classification, "detail": detail,
            "entities": entities or [],
            "safe_operations": safe_operations or [],
            "recovery_command": recovery,
            "destructive_proposed": False})

    alignment = R.check_schema_alignment()
    check("registry_schema_alignment",
          "ok" if not alignment else "violation",
          "registry, JSON schemas, validator and replay agree"
          if not alignment else "; ".join(alignment),
          classification=None if not alignment
          else "BLOCKED_REQUIRES_OPERATOR")

    act = activation(lib)
    check("policy_activation",
          "ok" if act["active"] else "violation",
          f"policy_status={act['policy_status']}, "
          f"approve_bound={act['approve_bound']}",
          classification=None if act["active"]
          else "BLOCKED_REQUIRES_OPERATOR",
          safe_operations=["status", "doctor", "writer preflight"],
          recovery=None if act["active"] else "policy approve")

    raw_lines = lib._read_journal_lines()
    unparseable = 0
    for raw in raw_lines:
        try:
            json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            unparseable += 1
    truncated = False
    if os.path.exists(lib.journal_path) \
            and os.path.getsize(lib.journal_path) > 0:
        with open(lib.journal_path, "rb") as fh:
            fh.seek(-1, os.SEEK_END)
            truncated = fh.read(1) != b"\n"
    check("journal_tail",
          "violation" if truncated else "ok",
          f"{len(raw_lines)} lines, {unparseable} unparseable "
          "(malformed lines are preserved as evidence by replay, "
          "never silently repaired)"
          + ("; final line is truncated (no newline)" if truncated
             else ""),
          classification="RECOVERABLE_AUTOMATICALLY" if truncated
          else None)

    state = lib.replay()
    check("schema_support",
          "violation" if state["incomplete"] else "ok",
          "replay complete and supported"
          if not state["incomplete"] else
          f"unsupported schema at journal line "
          f"{state['unsupported_at']}; catalog "
          "incomplete_unsupported_schema, mutations blocked",
          classification="BLOCKED_REQUIRES_OPERATOR"
          if state["incomplete"] else None,
          safe_operations=["status", "doctor"])

    from .core import LibraryLock
    import random as _random
    lock = LibraryLock(lib.home, lib.author, _random.Random(0))
    lock_state, lock_id, _ino = lock._owner_state() \
        if os.path.exists(lock.lockdir) else ("dead", None, None)
    check("lock_state",
          "violation" if lock_state == "blocked" else "ok",
          f"lock owner state: {lock_state}"
          + (f" (lock_id {lock_id})" if lock_id else ""),
          classification="BLOCKED_REQUIRES_OPERATOR"
          if lock_state == "blocked" else None)

    sidecar_bad = []
    for raw in raw_lines:
        try:
            obj = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            continue
        if not isinstance(obj, dict):
            continue
        pay = obj.get("payload") or {}
        if isinstance(pay, dict) and set(pay) == {"sidecar"}:
            _resolved, err = lib._resolve_sidecar(pay)
            if err:
                sidecar_bad.append((obj.get("event_id"), err))
    check("sidecar_integrity",
          "violation" if sidecar_bad else "ok",
          "all referenced sidecars resolve and match their checksums"
          if not sidecar_bad else
          "; ".join(f"{eid}: {err}" for eid, err in sidecar_bad),
          classification="CORRUPT" if sidecar_bad else None,
          entities=[eid for eid, _err in sidecar_bad])

    fstype, fs_class = _fs_class(lib.home)
    check("filesystem_durability", "ok",
          f"library home filesystem: {fstype} -> {fs_class} "
          "(pk-000415 section 7); durability claims hold only on "
          "supported classes",
          classification="UNSUPPORTED_FILESYSTEM"
          if fs_class == "refused" else None)

    fps = failpoints_active()
    if FP.hooks_active():
        check("failpoints", "violation",
              "FAILPOINT HOOKS ACTIVE (test build): "
              "LOREKEEPER_FAILPOINT=" + str(FP.named())
              + " is ARMED; this process will halt at that boundary "
                "and wait to be killed. Never run this build "
                "against a production library (D17)",
              classification="BLOCKED_REQUIRES_OPERATOR")
    elif fps and not test_build():
        check("failpoints", "violation",
              "FAILPOINT ENVIRONMENT DETECTED: " + ", ".join(fps)
              + " -- this is not a test build, so the failpoint "
                "hooks are inert and the variables are ignored "
                "here, but their presence in a production "
                "environment is a finding, not a detail (D17)",
              classification="BLOCKED_REQUIRES_OPERATOR")
    elif fps:
        check("failpoints", "ok",
              "test build; failpoint variables present: "
              + ", ".join(fps)
              + " (no boundary is armed for this process)")
    else:
        check("failpoints", "ok",
              "no failpoint environment variables; failpoint hooks "
              "exist only behind the test-build gate and are inert "
              "in this build (D17)")

    sw_state = sweep_mod.load_sweep_state(lib)
    check("sweep_state",
          "ok" if (not sw_state or isinstance(
              sw_state.get("cursor"), (str, type(None)))) else
          "violation",
          f"derived sweep state: {sw_state}" if sw_state else
          "no sweep has run yet (no sweep-state.json)")

    ext_path = os.path.join(lib.home, vocab_mod.EXTENSION_NAME)
    if os.path.exists(ext_path):
        check("vocabulary_extension", "violation",
              "a per-library vocabulary extension file is present "
              "but is NOT bound by a policy checksum in this "
              "contract generation (D9 layer 2 binding is pending); "
              "search resolves against it and reports its id in "
              "every query plan",
              classification="BLOCKED_REQUIRES_OPERATOR")
    else:
        check("vocabulary_extension", "ok",
              "no per-library vocabulary extension file")

    dry_dir = os.path.join(lib.home, "dry-runs")
    dry_count, dry_malformed, dry_expired = 0, 0, 0
    if os.path.isdir(dry_dir):
        now_ts = datetime.now(timezone.utc)
        for name in sorted(os.listdir(dry_dir)):
            if not name.endswith(".json"):
                continue
            dry_count += 1
            try:
                with open(os.path.join(dry_dir, name), "rb") as fh:
                    obj = json.loads(fh.read().decode("utf-8"))
                exp = obj.get("expires_ts")
                if exp and datetime.strptime(
                        exp, "%Y-%m-%dT%H:%M:%SZ").replace(
                        tzinfo=timezone.utc) < now_ts:
                    dry_expired += 1
            except (OSError, ValueError):
                dry_malformed += 1
    check("dry_runs", "ok",
          f"{dry_count} dry-run files, {dry_expired} expired, "
          f"{dry_malformed} malformed (reported, never touched, "
          "by doctor)")

    pending = sorted({eid for (_drid, eid)
                      in state["pending_prepares"]})
    check("unpaired_prepares",
          "violation" if pending else "ok",
          "no unpaired transition_prepare" if not pending else
          "unpaired transition_prepare leases: "
          + ", ".join(pending)
          + "; reconcile before new lifecycle work",
          classification="RECOVERABLE_AUTOMATICALLY" if pending
          else None,
          entities=pending,
          safe_operations=["status", "doctor", "search"],
          recovery="recover transitions" if pending else None)

    incomplete_removal, reheated_no_event = [], []
    for eid, rec in sorted(state["records"].items()):
        if rec.get("kind") != "artifact" or rec.get("deleted") \
                or not rec.get("archive_path"):
            continue
        if not rec.get("source_removed"):
            incomplete_removal.append(eid)
        else:
            original = rec.get("path_or_root")
            if original and os.path.isfile(original) \
                    and rec.get("sha256") \
                    and sha256_file(original) == rec["sha256"]:
                reheated_no_event.append(eid)
    check("transition_source_removal",
          "violation" if incomplete_removal else "ok",
          "every committed transition has its source removed"
          if not incomplete_removal else
          "committed without transition_source_removed: "
          + ", ".join(incomplete_removal),
          classification="RECOVERABLE_AUTOMATICALLY"
          if incomplete_removal else None,
          entities=incomplete_removal,
          recovery="recover transitions" if incomplete_removal
          else None)
    check("reheat_without_event",
          "violation" if reheated_no_event else "ok",
          "no restored file lacks its reheat event"
          if not reheated_no_event else
          "original path holds the exact archived bytes with no "
          "reheat event (crashed reheat): "
          + ", ".join(reheated_no_event)
          + "; reheat with confirmation completes the append",
          classification="RECOVERABLE_AUTOMATICALLY"
          if reheated_no_event else None,
          entities=reheated_no_event,
          recovery="reheat" if reheated_no_event else None)

    violations = [c["invariant"] for c in checks
                  if c["status"] == "violation"]
    return envelope("read-only", "doctor", risks=violations,
                    **{"checks": checks,
                           "cli": {"name": CLI_NAME,
                                   "version": CLI_VERSION},
                           "journal_schema_version":
                               R.load_registry()[
                                   "journal_schema_version"]})


def cmd_writer_preflight(lib, args):
    require_initialized(lib, "writer preflight")
    findings = []
    alignment = R.check_schema_alignment()
    if alignment:
        findings.append("registry/schema alignment fails: "
                        + "; ".join(alignment))
    state = lib.replay()
    if state["incomplete"]:
        findings.append(
            f"journal replay stops at line {state['unsupported_at']} "
            "(incomplete_unsupported_schema)")
    generation = 1
    for raw in lib._read_journal_lines():
        try:
            obj = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            continue
        if isinstance(obj, dict) and obj.get("event_type") == \
                "writer_migration":
            generation = 2
    act = activation(lib)
    policy = act["policy"] or {}
    writer = policy.get("writer")
    if writer is None:
        findings.append("policy carries no writer field; the library "
                        "is in the pre-cutover (prose) regime")
    would_accept = not alignment and not state["incomplete"]
    return envelope(
        "read-only", "writer preflight",
        risks=[] if would_accept else ["preflight findings present"],
        **{"would_accept": would_accept,
               "contract_version_found": generation,
               "cli_version": CLI_VERSION,
               "writer": writer,
               "findings": findings,
               "note": "shadow mode (D2): this command reads the "
                       "library exactly as the writer would and "
                       "reports; it writes nothing and migrates "
                       "nothing"})


def cmd_writer_migrate(lib, args):
    """A6 writer migrate: the cutover (pk-000415 row A6, D2).

    Authorized only on a clean shadow: registry alignment holds and
    the journal replays completely. Writes the policy ``writer``
    field first (atomic), then appends the ``writer_migration``
    event (registry generation 2), then rebuilds. Idempotent: a
    completed migration replays as a no-op success, and either
    half-state (field without event, event without field) is
    completed rather than duplicated."""
    require_initialized(lib, "writer migrate")
    registry = R.load_registry()
    generation_found = 1
    have_migration = False
    recorded_sha = None
    for raw in lib._read_journal_lines():
        try:
            obj = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            continue
        if not isinstance(obj, dict):
            continue
        pay = obj.get("payload") or {}
        if obj.get("event_type") == "writer_migration":
            generation_found = 2
            have_migration = True
        elif obj.get("event_type") == "policy_approve" \
                and isinstance(pay, dict):
            recorded_sha = pay.get("policy_sha256")
    act = activation(lib)
    if not act["active"]:
        # The one legitimate inactive state for this command is
        # migrate's own half-state (pk-000415 A6): the writer field
        # was written but the migration event was not -- exactly
        # what a kill at writer.after_policy_write_before_append
        # leaves. It is recognizable because stripping the field
        # restores the approval binding, and it is completed here
        # rather than blocked forever. Every other inactive state
        # is refused as usual.
        policy0 = act["policy"] or {}
        writer0 = policy0.get("writer")
        half_state = (
            act["policy_status"] == "ACTIVE"
            and isinstance(writer0, dict)
            and writer0.get("mode") == "cli_required"
            and not have_migration
            and recorded_sha is not None
            and sha256_bytes(
                (json.dumps(
                    {k: v for k, v in policy0.items()
                     if k != "writer"},
                    indent=1, sort_keys=True) + "\n").encode("utf-8"))
            == recorded_sha)
        if not half_state:
            raise CliBlocked(
                ["setup is incomplete and policy approval is "
                 f"pending (policy_status={act['policy_status']}, "
                 f"approve_bound={act['approve_bound']})"],
                next_action="policy approve")
    alignment = R.check_schema_alignment()
    state = lib.replay()
    if alignment or state["incomplete"]:
        findings = ["registry/schema alignment fails: "
                    + "; ".join(alignment)] if alignment else []
        if state["incomplete"]:
            findings.append(
                f"journal replay stops at line "
                f"{state['unsupported_at']} "
                "(incomplete_unsupported_schema)")
        raise CliBlocked(
            ["writer migrate requires a clean writer preflight: "
             + "; ".join(findings)], next_action="writer preflight")
    policy = act["policy"] or {}
    writer = policy.get("writer")
    if have_migration and isinstance(writer, dict) and \
            writer.get("mode") == "cli_required":
        return envelope(
            "completed", "writer migrate", events=[],
            risks=["already migrated; no event appended "
                   "(idempotent)"],
            **{"writer": writer,
               "prior_contract_version": generation_found,
               "cli_version": CLI_VERSION})
    events = []
    with lib.lock():
        state = lib.replay()
        if state["incomplete"]:
            return envelope(
                "blocked", "writer migrate",
                risks=["catalog incomplete_unsupported_schema; "
                       "mutation blocked"], next_action="doctor")
        policy = lib.policy()
        writer = policy.get("writer")
        field_written = isinstance(writer, dict) and \
            writer.get("mode") == "cli_required"
        if not field_written:
            writer = {"mode": "cli_required",
                      "minimum_version": CLI_VERSION}
            policy["writer"] = writer
            atomic_write(
                lib.policy_path,
                (json.dumps(policy, indent=1, sort_keys=True) + "\n")
                .encode("utf-8"))
            FP.hit("writer.after_policy_write_before_append")
        if not have_migration:
            payload = {
                "from_journal_schema_version": 1,
                "to_journal_schema_version":
                    registry["journal_schema_version"],
                "prior_contract_version":
                    f"generation {generation_found} "
                    "(published contract)",
                "registry_version": registry["registry_version"],
                "cli_name": CLI_NAME,
                "cli_version": CLI_VERSION,
                "writer_mode": "cli_required",
                "minimum_cli_version": CLI_VERSION,
            }
            if getattr(args, "reason", None):
                payload["reason"] = args.reason[:200]
            ev = lib._append_unlocked("writer_migration",
                                      "sys_journal", payload)
            events.append(ev["event_id"])
        FP.hit("writer.after_append_before_rebuild")
        state2 = lib.rebuild_catalog()
        if state2["incomplete"]:
            return envelope(
                "blocked", "writer migrate", events=events,
                risks=["rebuild derived an incomplete catalog "
                       "after migration"],
                next_action="doctor")
    return envelope(
        "completed", "writer migrate", events=events,
        **{"writer": writer,
           "prior_contract_version": generation_found,
           "cli_version": CLI_VERSION})


# ---------------------------------------------------------------------
# A7 sweep
# ---------------------------------------------------------------------

def cmd_sweep(lib, args):
    require_initialized(lib, "sweep")
    require_capability("catalog")
    interval = args.stability_interval
    if interval is None:
        interval = sweep_mod.DEFAULT_STABILITY_INTERVAL
    report = sweep_mod.run_sweep_persistent(
        lib, stability_interval=interval)
    if not report["ran"]:
        return envelope(
            "blocked", "sweep",
            risks=[f"sweep did not run: {report['reason']} "
                   "(the sweep runs only under an ACTIVE policy)"],
            next_action="policy approve")
    state = report.get("sweep_state", {})
    events = (report["created"] + report["updated"]
              + report["suspect"])
    return envelope(
        "partial" if report["partial"] else "completed", "sweep",
        events=events,
        risks=(["coverage is partial; the unscanned tail is carried "
                "by the persistent rotation cursor"]
               if report["partial"] else []),
        next_action="sweep" if report["partial"] else None,
        coverage={"complete": not report["partial"],
                  "files_scanned": report["scanned"],
                  "limit_hit": report["limit_hit"],
                  "continuation_available": bool(report["partial"]),
                  "cursor_epoch": state.get("cursor_epoch"),
                  "backlog": report["unswept_orphan_backlog"],
                  "backlog_note": (
                      "backlog counts the unscanned tail plus "
                      "unstable and intake-deferred files; it is "
                      "not a count of known unreconciled orphans")},
        **{"created": report["created"],
               "refreshed": report["updated"],
               "missing_flagged": report["suspect"],
               "skipped_unstable": report["skipped_unstable"],
               "intake_deferred": report["intake_deferred"],
               "trigger_orphan_rate": report["trigger_orphan_rate"],
               "sweep_state": state})


# ---------------------------------------------------------------------
# A8-A13 artifact commands
# ---------------------------------------------------------------------

def _hash_artifact_file(lib, path):
    """(size, sha256_or_None, hash_status) for a file being cataloged,
    honouring the policy hash cap exactly as the sweep does."""
    size = os.path.getsize(path)
    try:
        cap = lib.policy().get("hash_cap_bytes", 104857600)
    except (OSError, ValueError):
        cap = 104857600
    if size > cap:
        return size, None, "oversized"
    return size, sha256_file(path), "baseline_recorded"


def _record_or_block(state, entity_id):
    rec = state["records"].get(entity_id)
    if rec is None:
        raise CliBlocked([f"entity not found: {entity_id}"])
    return rec


def cmd_artifact_register(lib, args):
    path = os.path.abspath(args.path)
    if not os.path.isfile(path):
        raise CliBlocked([f"not a file: {path}"])
    if len(args.summary) > 200:
        raise CliBlocked(["summary exceeds the 200-character contract "
                          "limit"])
    entity_id = args.entity_id or new_entity_id("art")

    def body(lib, state):
        for eid, rec in state["records"].items():
            if rec.get("kind") == "artifact" and not rec.get("deleted") \
                    and rec.get("path_or_root") == path:
                raise CliBlocked(
                    [f"path already cataloged as {eid} "
                     f"(origin {rec.get('origin')}); use artifact "
                     "update instead of registering it twice"],
                    next_action="artifact update")
        size, sha, status = _hash_artifact_file(lib, path)
        ev = lib._append_unlocked(
            "create", entity_id,
            {"path": path, "size": size, "sha256": sha,
             "hash_status": status, "summary": args.summary,
             "summary_evidence": args.summary_evidence,
             "refs": list(args.refs or []), "legacy": False,
             "origin": "born"},
            evidence=SUMMARY_EVIDENCE_TO_EVENT_EVIDENCE[
                args.summary_evidence])
        return {"events": [ev["event_id"]], "entities": [entity_id],
                "extra": {"entity": {
                    "entity_id": entity_id, "path": path,
                    "hash_status": status,
                    "provisional_baseline": False}}}

    return transact(lib, "artifact register", body, gate="catalog")


def _stale_dry_runs(lib, entity_id):
    dry_dir = os.path.join(lib.home, "dry-runs")
    stale = []
    if os.path.isdir(dry_dir):
        for name in sorted(os.listdir(dry_dir)):
            if not name.endswith(".json"):
                continue
            try:
                with open(os.path.join(dry_dir, name), "rb") as fh:
                    if entity_id.encode() in fh.read():
                        stale.append(name[:-len(".json")])
            except OSError:
                continue
    return stale


def cmd_artifact_update(lib, args):
    def body(lib, state):
        rec = _record_or_block(state, args.entity_id)
        old_path = rec.get("path_or_root")
        path = os.path.abspath(args.new_path) if args.new_path \
            else old_path
        if not path or not os.path.isfile(path):
            raise CliBlocked([f"artifact file not found: {path}"])
        size, sha, status = _hash_artifact_file(lib, path)
        payload = {"path": old_path, "new_path": args.new_path,
                   "size": size, "sha256": sha, "hash_status": status}
        if args.summary is not None:
            payload["summary"] = args.summary
            payload["summary_evidence"] = args.summary_evidence
        ev = lib._append_unlocked("update", args.entity_id, payload)
        return {"events": [ev["event_id"]],
                "entities": [args.entity_id],
                "extra": {"entity": {
                    "entity_id": args.entity_id, "path": path,
                    "hash_status": status},
                    "stale_dry_runs": _stale_dry_runs(
                        lib, args.entity_id)}}

    return transact(lib, "artifact update", body, gate="catalog")


def cmd_artifact_access(lib, args):
    def body(lib, state):
        rec = _record_or_block(state, args.entity_id)
        path = rec.get("path_or_root")
        if not path or not os.path.isfile(path):
            raise CliBlocked(
                [f"artifact file missing at read time: {path}"],
                next_action="sweep")
        try:
            cap = lib.policy().get("hash_cap_bytes", 104857600)
        except (OSError, ValueError):
            cap = 104857600
        sha_at_read = None
        if os.path.getsize(path) <= cap:
            sha_at_read = sha256_file(path)
        events = []
        ev = lib._append_unlocked(
            "access", args.entity_id,
            {"reason": args.reason, "sha256_at_read": sha_at_read})
        events.append(ev["event_id"])
        extra = {"entity": {"entity_id": args.entity_id, "path": path},
                 "tamper_detected": False}
        risks = []
        next_action = None
        recorded = rec.get("sha256")
        if recorded and sha_at_read and sha_at_read != recorded:
            events_all = sweep_mod._effective_events(lib)
            if rec.get("origin") == "swept" and rec.get(
                    "hash_status") == "baseline_recorded" and \
                    sweep_mod._drift_qualifies(lib, events_all,
                                               args.entity_id, recorded):
                # Qualifying swept drift (spec sweep item 7): the
                # baseline was provisional; refresh is update's job,
                # suspicion is not.
                risks.append("provisional drift detected on a swept "
                             "entry; its baseline was never a "
                             "verification (D15)")
                next_action = "artifact update"
            else:
                ev2 = lib._append_unlocked(
                    "audit_suspect", args.entity_id,
                    {"reason": "checksum_mismatch",
                     "observed_sha256": sha_at_read,
                     "report_path": None})
                events.append(ev2["event_id"])
                extra["tamper_detected"] = True
        return {"events": events, "entities": [args.entity_id],
                "risks": risks, "next_action": next_action,
                "extra": extra}

    return transact(lib, "artifact access", body, gate="catalog")


def cmd_artifact_pin(lib, args, unpin=False):
    event_type = "unpin" if unpin else "pin"

    def body(lib, state):
        _record_or_block(state, args.entity_id)
        ev = lib._append_unlocked(event_type, args.entity_id,
                                  {"reason": args.reason})
        return {"events": [ev["event_id"]],
                "entities": [args.entity_id],
                "extra": {"entity": {"entity_id": args.entity_id},
                          "pinned": not unpin}}

    return transact(lib, f"artifact {event_type}", body, gate="catalog")


def cmd_artifact_refs(lib, args):
    def body(lib, state):
        _record_or_block(state, args.entity_id)
        ev = lib._append_unlocked(
            "refs_update", args.entity_id,
            {"add": list(args.add or []),
             "remove": list(args.remove or [])})
        return {"events": [ev["event_id"]],
                "entities": [args.entity_id]}

    return transact(lib, "artifact refs-update", body, gate="catalog")


def _streaming_hash(path, max_seconds):
    """SHA-256 with the policy streaming budget. Returns
    (hexdigest, completed_bool); a timeout yields (None, False) and
    never a partial hash."""
    import hashlib
    h = hashlib.sha256()
    started = time.monotonic()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
            if time.monotonic() - started > max_seconds:
                return None, False
    return h.hexdigest(), True


def cmd_checksum_backfill(lib, args):
    def body(lib, state):
        rec = _record_or_block(state, args.entity_id)
        path = rec.get("path_or_root")
        if not path or not os.path.isfile(path):
            raise CliBlocked(
                [f"artifact file missing at backfill time: {path}"],
                next_action="sweep")
        try:
            policy = lib.policy()
        except (OSError, ValueError):
            policy = DEFAULT_POLICY
        sha, done = _streaming_hash(
            path, policy.get("streaming_hash_max_seconds", 60))
        if not done:
            ev = lib._append_unlocked(
                "operation_fail", args.entity_id,
                {"operation": "checksum_backfill",
                 "reason": "streaming_hash_max_seconds exceeded; "
                           "no partial hash recorded"})
            return {"result": "blocked", "events": [ev["event_id"]],
                    "entities": [args.entity_id],
                    "risks": ["streaming hash exceeded its time "
                              "budget; operation_fail recorded"],
                    "extra": {"entity": {
                        "entity_id": args.entity_id},
                        "backfill_result": None}}
        size = os.path.getsize(path)
        recorded = rec.get("sha256")
        if recorded is None:
            result = "baseline_recorded"
        elif recorded == sha:
            result = "matched"
        else:
            result = "mismatched"
        events = []
        ev = lib._append_unlocked(
            "checksum_backfill", args.entity_id,
            {"sha256": sha, "size": size, "result": result})
        events.append(ev["event_id"])
        risks = []
        if result == "mismatched":
            events_all = sweep_mod._effective_events(lib)
            if not (rec.get("origin") == "swept"
                    and sweep_mod._drift_qualifies(
                        lib, events_all, args.entity_id, recorded)):
                ev2 = lib._append_unlocked(
                    "audit_suspect", args.entity_id,
                    {"reason": "checksum_mismatch",
                     "observed_sha256": sha, "report_path": None})
                events.append(ev2["event_id"])
                risks.append("checksum mismatch; entity marked "
                             "suspect")
        return {"events": events, "entities": [args.entity_id],
                "risks": risks,
                "extra": {"entity": {"entity_id": args.entity_id},
                          "backfill_result": result,
                          "provisional_baseline":
                              rec.get("origin") == "swept"
                              and result == "baseline_recorded"}}

    return transact(lib, "artifact checksum-backfill", body,
                    gate="catalog")


# ---------------------------------------------------------------------
# A14-A17 project commands
# ---------------------------------------------------------------------

def _git(root, *argv):
    return subprocess.run(["git", "-C", root, *argv],
                          capture_output=True, text=True)


def _is_git_project(root):
    if os.path.exists(os.path.join(root, ".git")):
        return True
    try:
        return _git(root, "rev-parse", "--git-dir").returncode == 0
    except OSError:
        return False


def _install_exclusion(root):
    """Install + verify the shard exclusion in a Git project.

    Returns the exclude file's absolute path. Raises CliBlocked on
    any failure -- protection comes before the shard, always, and a
    failed verification means the shard is never created.
    """
    try:
        proc = _git(root, "rev-parse", "--git-path", "info/exclude")
    except OSError:
        raise CliBlocked(["git is unavailable; cannot install shard "
                          "exclusion protection"])
    if proc.returncode != 0:
        raise CliBlocked(["git rev-parse --git-path info/exclude "
                          f"failed: {proc.stderr.strip()}"])
    rel = proc.stdout.strip()
    exclude_path = rel if os.path.isabs(rel) else os.path.join(root, rel)
    existing = ""
    if os.path.exists(exclude_path):
        with open(exclude_path, "r", encoding="utf-8") as fh:
            existing = fh.read()
    if ".artifact-lorekeeper/" not in [
            line.strip() for line in existing.splitlines()]:
        parent = os.path.dirname(exclude_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(exclude_path, "a", encoding="utf-8") as fh:
            if existing and not existing.endswith("\n"):
                fh.write("\n")
            fh.write(".artifact-lorekeeper/\n")
            fh.flush()
            os.fsync(fh.fileno())
        if parent:
            fsync_dir(parent)
    try:
        verify = _git(root, "check-ignore", "-q",
                      ".artifact-lorekeeper/card.json")
    except OSError:
        raise CliBlocked(["git is unavailable; cannot verify shard "
                          "exclusion"])
    if verify.returncode != 0:
        raise CliBlocked(
            ["shard exclusion could not be verified with "
             "git check-ignore; the shard was NOT created and the "
             "project was NOT registered"])
    return exclude_path


def _parse_json_arg(raw, what):
    if raw is None:
        return []
    try:
        value = json.loads(raw)
    except ValueError as exc:
        raise CliBlocked([f"{what} is not valid JSON: {exc}"])
    if not isinstance(value, list):
        raise CliBlocked([f"{what} must be a JSON array"])
    return value


def cmd_project_register(lib, args):
    root = os.path.abspath(args.root)
    if not os.path.isdir(root):
        raise CliBlocked([f"project root is not a directory: {root}"])
    shard = os.path.join(root, ".artifact-lorekeeper")
    if os.path.lexists(shard):
        raise CliBlocked(
            [f"{shard} already exists; registration is refused and "
             "nothing is overwritten (an existing shard is either "
             "this library's own -- use project card-update -- or "
             "foreign)"])
    git = _is_git_project(root)
    writes = []
    if git:
        writes.append(_install_exclusion(root))
    elif not args.non_git_acknowledged:
        raise CliBlocked(
            ["non-Git project: registration requires the user's "
             "explicit acknowledgment that the shard will not be "
             "Git-protected (pass --non-git-acknowledged)"],
            )
    stack = _parse_json_arg(args.stack, "stack")
    features = _parse_json_arg(args.features, "features")
    entity_id = args.entity_id or new_entity_id("prj")
    name = args.name or os.path.basename(root)

    def body(lib, _state):
        ev = lib._append_unlocked(
            "project_register", entity_id,
            {"name": name, "root": root, "git_protected": git,
             "scan_permission": args.scan_permission, "stack": stack,
             "features": features})
        return {"events": [ev["event_id"]], "entities": [entity_id],
                "project_ids": [entity_id],
                "extra": {"project": {
                    "entity_id": entity_id, "root": root,
                    "git_protected": git,
                    "scan_permission": args.scan_permission},
                    "writes_inside_project":
                        writes + [os.path.join(shard, "card.json")]}}

    return transact(lib, "project register", body, gate="project_index")


def cmd_project_card_update(lib, args):
    payload = {}
    if args.name is not None:
        payload["name"] = args.name
    if args.git_protected is not None:
        payload["git_protected"] = args.git_protected == "true"
    if args.scan_permission is not None:
        payload["scan_permission"] = args.scan_permission
    if args.stack is not None:
        payload["stack_replace"] = _parse_json_arg(args.stack, "stack")
    writes = []
    if args.root_replace is not None:
        new_root = os.path.abspath(args.root_replace)
        if not os.path.isdir(new_root):
            raise CliBlocked([f"root_replace is not a directory: "
                              f"{new_root}"])
        if _is_git_project(new_root):
            writes.append(_install_exclusion(new_root))
        payload["root_replace"] = new_root
    if not payload:
        raise CliBlocked(["no card fields supplied; nothing to "
                          "update"])

    def body(lib, state):
        _record_or_block(state, args.entity_id)
        ev = lib._append_unlocked("project_card_update",
                                  args.entity_id, payload)
        return {"events": [ev["event_id"]],
                "entities": [args.entity_id],
                "project_ids": [args.entity_id],
                "extra": {"project": {"entity_id": args.entity_id},
                          "root_replaced":
                              args.root_replace is not None,
                          "writes_inside_project": writes}}

    return transact(lib, "project card-update", body,
                    gate="project_index")


def cmd_project_feature_upsert(lib, args):
    features = _parse_json_arg(args.features, "features")
    if not features:
        raise CliBlocked(["--features must name at least one "
                          "feature"])

    def body(lib, state):
        _record_or_block(state, args.entity_id)
        vocab, _ids = vocab_mod.load_library_vocabulary(lib)
        upserted = []
        for feature in features:
            res = vocab.resolve(feature.get("capability", ""))
            if res["status"] == "resolved":
                source = vocab.capabilities[res["canonical"]].get(
                    "source", "core")
                version = "lorekeeper-core@1" if source == "core" \
                    else source
            else:
                version = "+".join(vocab.versions)
            upserted.append({
                "capability": feature.get("capability"),
                "pattern": feature.get("pattern"),
                "vocabulary_version": version})
        ev = lib._append_unlocked("project_feature_upsert",
                                  args.entity_id,
                                  {"features": features})
        return {"events": [ev["event_id"]],
                "entities": [args.entity_id],
                "project_ids": [args.entity_id],
                "extra": {"project": {"entity_id": args.entity_id},
                          "features_upserted": upserted}}

    return transact(lib, "project feature-upsert", body,
                    gate="project_index")


def cmd_project_close(lib, args):
    paths = [p.strip() for p in (args.paths or "").split(",")
             if p.strip()]

    def body(lib, state):
        rec = _record_or_block(state, args.entity_id)
        scope_paths = paths or [rec.get("path_or_root")]
        ev = lib._append_unlocked(
            "project_close", args.entity_id,
            {"inspected_scope": {"paths": scope_paths,
                                 "files_checked":
                                     args.files_checked}})
        return {"events": [ev["event_id"]],
                "entities": [args.entity_id],
                "extra": {"project": {"entity_id": args.entity_id},
                          "inspected_scope": {
                              "paths": scope_paths,
                              "files_checked": args.files_checked}}}

    return transact(lib, "project close", body, gate="project_index")


# ---------------------------------------------------------------------
# A18 search / A19 rebuild / A20 manifest
# ---------------------------------------------------------------------

def cmd_search(lib, args):
    require_active(lib, "search")
    require_capability("project_index")
    try:
        result = search_mod.search_projects(
            lib, query_text=args.query or "",
            capabilities=args.capability, patterns=args.pattern,
            expansion_author=args.expansion_author)
    except vocab_mod.VocabularyError as exc:
        raise CliBlocked([f"vocabulary failure: {exc}"])
    extra = {k: result[k] for k in (
        "outcome", "hits", "project_search", "zone_reconciliation",
        "query_plan", "conclusive_conditions", "coverage_line")}
    return envelope("read-only", "search", **extra)


def cmd_rebuild(lib, args):
    require_initialized(lib, "rebuild")
    with lib.lock():
        state = lib.rebuild_catalog()
        return envelope(
            "partial" if state["incomplete"] else "completed",
            "rebuild",
            risks=(["catalog is incomplete_unsupported_schema; "
                    "replay stopped at the first unsupported line"]
                   if state["incomplete"] else []),
            **{"catalog_status":
                       "incomplete_unsupported_schema"
                       if state["incomplete"] else "ok",
                   "replayed_through_event_id": lib._last_event_id(),
                   "replayed_through_line":
                       len(lib._read_journal_lines()),
                   "malformed_count": len(state["malformed"])})


def cmd_manifest(lib, args):
    require_initialized(lib, "manifest")
    with lib.lock():
        state = lib.replay()
        catalog, _malformed = lib.catalog_bytes(state)
        catalog_sha = sha256_bytes(catalog)
        on_disk_current = False
        if os.path.exists(lib.catalog_path):
            with open(lib.catalog_path, "rb") as fh:
                on_disk_current = fh.read() == catalog
        sweep_state = sweep_mod.load_sweep_state(lib)
        manifest = {
            "catalog_schema_version":
                R.load_registry()["catalog_record"].get(
                    "schema_version", 1),
            "catalog_sha256": catalog_sha,
            "replayed_through_event_id": lib._last_event_id(),
            "replayed_through_line": len(lib._read_journal_lines()),
            "generated_utc": iso(datetime.now(timezone.utc)),
            "sweep": {
                "last_completed_utc":
                    sweep_state.get("last_completed_utc"),
                "coverage": sweep_state.get("coverage"),
                "cursor_epoch": sweep_state.get("cursor_epoch"),
                "backlog_estimate":
                    sweep_state.get("backlog_estimate", 0)},
            "writer": {"name": CLI_NAME, "version": CLI_VERSION},
        }
        atomic_write(os.path.join(lib.home, "manifest.json"),
                     (dump_compact(manifest) + "\n").encode("utf-8"))
        return envelope(
            "completed", "manifest",
            risks=([] if on_disk_current else
                   ["the catalog on disk differs from the derived "
                    "catalog this manifest describes; run rebuild to "
                    "refresh it"]),
            **{"manifest": manifest,
                   "catalog_file_current": on_disk_current})


# ---------------------------------------------------------------------
# B1-B5 audit and repair (Release B)
# ---------------------------------------------------------------------

def _journal_events(lib):
    """Parsed journal events in order, sidecar payloads resolved.
    Unparseable lines are skipped here; replay owns their reporting."""
    out = []
    for raw in lib._read_journal_lines():
        try:
            obj = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            continue
        if not isinstance(obj, dict):
            continue
        pay = obj.get("payload") or {}
        if isinstance(pay, dict) and set(pay) == {"sidecar"}:
            resolved, err = lib._resolve_sidecar(pay)
            if err is None:
                obj = {**obj, "payload": resolved}
        out.append(obj)
    return out


def _transition_envelope(items):
    """Envelope entity for a transition event: the single item's
    artifact id for a one-item transition, else sys_journal (the
    registry envelope rule)."""
    if len(items) == 1:
        return items[0]["entity_id"]
    return "sys_journal"


def _fsync_parent(path):
    parent = os.path.dirname(path)
    if parent and os.path.isdir(parent):
        try:
            fsync_dir(parent)
        except OSError:
            pass  # deletion already happened; a re-run converges


def _hash_budget(lib):
    try:
        return lib.policy().get("streaming_hash_max_seconds", 60)
    except (OSError, ValueError):
        return 60


def cmd_audit(lib, args):
    """B1 audit: periodic fixity audit (pk-000415 row B1).

    Never emits access events and never modifies an audited file.
    Population: artifact records that are not deleted and whose
    source has not been removed by a transition. Already-suspect
    entities are reported, never re-audited as new findings, which
    makes a re-run idempotent. Per fresh mismatch:
    checksum_backfill (mismatched) then audit_suspect; per missing
    file: audit_suspect (missing_file). Qualifying swept-entry
    drift (spec sweep item 7, the same exemption A10/A13 carry)
    refreshes the provisional baseline with one update instead of
    raising suspicion. Entities with no recorded baseline
    (legacy_unverified / oversized) are counted unverified and
    never silently baselined by an audit. The report is written
    atomically to reports/ before the closing rebuild; suspect
    payloads name its path, predetermined before the first append.
    """
    def body(lib, state):
        records = state["records"]
        population = [
            eid for eid in sorted(records)
            if records[eid].get("kind") == "artifact"
            and not records[eid].get("deleted")
            and not records[eid].get("source_removed")
            and records[eid].get("path_or_root")]
        reports_dir = os.path.join(lib.home, "reports")
        os.makedirs(reports_dir, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        report_path = os.path.join(
            reports_dir, f"audit-{stamp}-{os.urandom(3).hex()}.json")
        budget = _hash_budget(lib)
        events, findings = [], []
        newly_suspect, already_suspect, refreshed = [], [], []
        verified = 0
        events_all = None
        for index, eid in enumerate(population):
            if index:
                FP.hit("audit.between_entities")
            rec = records[eid]
            path = rec["path_or_root"]
            recorded = rec.get("sha256")
            finding = {"entity_id": eid, "path": path,
                       "recorded_sha256": recorded,
                       "observed_sha256": None}
            if rec.get("trust_state") == "suspect":
                already_suspect.append(eid)
                finding["outcome"] = "already_suspect"
                findings.append(finding)
                continue
            if not os.path.isfile(path):
                ev = lib._append_unlocked(
                    "audit_suspect", eid,
                    {"reason": "missing_file",
                     "observed_sha256": None,
                     "report_path": report_path})
                events.append(ev["event_id"])
                newly_suspect.append(eid)
                finding["outcome"] = "missing"
                findings.append(finding)
                continue
            sha, done = _streaming_hash(path, budget)
            if not done:
                finding["outcome"] = "inconclusive"
                findings.append(finding)
                continue
            finding["observed_sha256"] = sha
            if recorded is None:
                finding["outcome"] = "no_baseline"
                findings.append(finding)
                continue
            if sha == recorded:
                verified += 1
                finding["outcome"] = "verified"
                findings.append(finding)
                continue
            if rec.get("origin") == "swept" and rec.get(
                    "hash_status") == "baseline_recorded":
                if events_all is None:
                    events_all = sweep_mod._effective_events(lib)
                if sweep_mod._drift_qualifies(lib, events_all, eid,
                                              recorded):
                    ev = lib._append_unlocked(
                        "update", eid,
                        {"path": path, "new_path": None,
                         "size": os.path.getsize(path), "sha256": sha,
                         "hash_status": "baseline_recorded"})
                    events.append(ev["event_id"])
                    refreshed.append(eid)
                    finding["outcome"] = "drift_refreshed"
                    findings.append(finding)
                    continue
            ev = lib._append_unlocked(
                "checksum_backfill", eid,
                {"sha256": sha, "size": os.path.getsize(path),
                 "result": "mismatched"})
            events.append(ev["event_id"])
            ev = lib._append_unlocked(
                "audit_suspect", eid,
                {"reason": "checksum_mismatch",
                 "observed_sha256": sha, "report_path": report_path})
            events.append(ev["event_id"])
            newly_suspect.append(eid)
            finding["outcome"] = "mismatched"
            findings.append(finding)
        checked = len(population)
        # unverified_percent is the share of checked entities NOT
        # verified in this run -- already-suspect, missing,
        # mismatched, no-baseline and inconclusive all count. It is
        # a coverage figure ("not verified"), never a tamper rate.
        unverified_percent = round(
            100.0 * (checked - verified) / checked, 2) if checked \
            else 0.0
        mismatched_count = sum(
            1 for f in findings if f["outcome"] == "mismatched")
        missing_count = sum(
            1 for f in findings if f["outcome"] == "missing")
        report = {
            "generated_utc": iso(datetime.now(timezone.utc)),
            "checked": checked, "verified": verified,
            "mismatched": mismatched_count,
            "missing": missing_count,
            "newly_suspect": newly_suspect,
            "already_suspect": already_suspect,
            "drift_refreshed": refreshed,
            "unverified_percent": unverified_percent,
            "findings": findings,
        }
        atomic_write(report_path,
                     (json.dumps(report, indent=1, sort_keys=True)
                      + "\n").encode("utf-8"))
        risks = []
        if newly_suspect:
            risks.append(
                f"{len(newly_suspect)} entities newly suspect: "
                + ", ".join(newly_suspect))
        inconclusive = [f["entity_id"] for f in findings
                        if f["outcome"] == "inconclusive"]
        if inconclusive:
            risks.append(
                "fixity inconclusive (streaming hash budget) for: "
                + ", ".join(inconclusive))
        return {"events": events,
                "entities": newly_suspect + refreshed,
                "risks": risks,
                "next_action": "suspect clear" if newly_suspect
                               else None,
                "extra": {"checked": checked, "verified": verified,
                          "mismatched": mismatched_count,
                          "missing": missing_count,
                          "newly_suspect": newly_suspect,
                          "already_suspect": already_suspect,
                          "drift_refreshed": refreshed,
                          "unverified_percent": unverified_percent,
                          "report_path": report_path}}

    return transact(lib, "audit", body, gate="audit")


def _pre_suspect_baseline(lib, entity_id):
    """The last verified baseline sha256 before the entity became
    suspect, from journal history (supersede corrections applied).

    The catalog record cannot answer this: B1's checksum_backfill
    overwrites the catalog sha with the observed tampered hash.
    Baseline-defining events are create/update, checksum_backfill
    with result baseline_recorded/matched (a mismatched backfill
    records observed bytes, never a baseline), suspect_clear,
    reheat, and a transition_commit item's source_sha256. The
    baseline is frozen at the first audit_suspect since the last
    clear, so post-suspect writes cannot move it."""
    baseline = None
    frozen = None
    suspect_open = False
    for ev in sweep_mod._effective_events(lib):
        pay = ev.get("payload") or {}
        if not isinstance(pay, dict):
            continue
        etype = ev.get("event_type")
        if etype == "transition_commit":
            for it in pay.get("items", []):
                if it.get("entity_id") == entity_id \
                        and it.get("source_sha256"):
                    baseline = it["source_sha256"]
            continue
        if ev.get("entity_id") != entity_id:
            continue
        if etype in ("create", "update", "reheat"):
            if pay.get("sha256"):
                baseline = pay["sha256"]
        elif etype == "checksum_backfill":
            if pay.get("result") in ("baseline_recorded", "matched") \
                    and pay.get("sha256"):
                baseline = pay["sha256"]
        elif etype == "suspect_clear":
            if pay.get("verified_sha256"):
                baseline = pay["verified_sha256"]
            suspect_open = False
            frozen = None
        elif etype == "audit_suspect":
            if not suspect_open:
                frozen = baseline
                suspect_open = True
    return frozen if suspect_open else baseline


def _latest_commit_item(lib, entity_id):
    """(commit payload, item) of the newest transition_commit that
    carries this entity, or (None, None)."""
    found = (None, None)
    for ev in sweep_mod._effective_events(lib):
        if ev.get("event_type") != "transition_commit":
            continue
        pay = ev.get("payload") or {}
        for it in pay.get("items", []):
            if it.get("entity_id") == entity_id:
                found = (pay, it)
    return found


def cmd_suspect_clear(lib, args):
    """B2 suspect clear: the only way back from suspect.

    Explicit user confirmation is a precondition, not a capability:
    the invocation must name the entity, the resolution reason,
    the approver, and the sha256 the approver verified. Fresh
    verification under the lock re-reads and re-hashes the file;
    if the bytes do not match the approved hash, nothing is
    appended and the entity stays suspect.

    Blessing new bytes is never silent: when the verified hash
    differs from the pre-suspect baseline (journal history, see
    _pre_suspect_baseline), clearing requires the explicit
    --accept-new-baseline flag, and the envelope names the
    previous baseline and the risk either way.

    A missing file normally cannot be verified and cannot be
    cleared. The one defined exit is a source-removed entity
    (e.g. B4 conflict, operator restored the committed bytes,
    recovery completed and deleted the source while trust stayed
    suspect): the transition archive still exists and the
    approved hash equals the commit item's source_sha256. The
    suspect_clear payload schema (additionalProperties: false)
    has no field for the verification basis, so the basis is
    recorded in the envelope and appended to resolution_reason."""
    missing = [name for name, value in (
        ("--resolution-reason", args.resolution_reason),
        ("--approved-by", args.approved_by),
        ("--expected-sha256", args.expected_sha256)) if not value]
    if missing:
        raise CliBlocked(
            ["suspect clear requires explicit user confirmation "
             "naming the entity, the resolution reason, the "
             "approver, and the verified sha256; missing: "
             + ", ".join(missing)],
            next_action="suspect clear")
    expected = args.expected_sha256.lower()
    if len(expected) != 64 or any(
            c not in "0123456789abcdef" for c in expected):
        raise CliBlocked(
            ["--expected-sha256 must be a 64-character hex sha256"])

    def body(lib, state):
        rec = _record_or_block(state, args.entity_id)
        if rec.get("trust_state") != "suspect":
            raise CliBlocked(
                [f"entity {args.entity_id} is not suspect "
                 f"(trust_state={rec.get('trust_state')}); there is "
                 "nothing to clear"])
        path = rec.get("path_or_root")
        baseline = _pre_suspect_baseline(lib, args.entity_id)
        resolution_reason = args.resolution_reason
        if path and os.path.isfile(path):
            sha, done = _streaming_hash(path, _hash_budget(lib))
            if not done:
                raise CliBlocked(
                    ["fresh verification inconclusive: streaming "
                     "hash exceeded its time budget; entity "
                     "remains suspect"],
                    entity={"entity_id": args.entity_id,
                            "path": path},
                    previous_baseline_sha256=baseline)
            if sha != expected:
                raise CliBlocked(
                    ["fresh verification still mismatches the "
                     f"approved sha256 (observed {sha}); entity "
                     "remains suspect and nothing was appended"],
                    next_action="suspect clear",
                    entity={"entity_id": args.entity_id,
                            "path": path},
                    observed_sha256=sha, expected_sha256=expected,
                    previous_baseline_sha256=baseline)
            verified = sha
            new_size = os.path.getsize(path)
            basis = "file"
        else:
            # Missing file: only the source-removed archive basis
            # can clear (see docstring). Everything else stays
            # suspect, fail-closed.
            commit, item = _latest_commit_item(lib, args.entity_id)
            archive = (commit or {}).get("archive_path")
            if not rec.get("source_removed") or commit is None:
                raise CliBlocked(
                    [f"artifact file missing at verification time: "
                     f"{path}; a missing file cannot be verified "
                     "and cannot be cleared"],
                    entity={"entity_id": args.entity_id,
                            "path": path},
                    previous_baseline_sha256=baseline)
            if expected != item.get("source_sha256"):
                raise CliBlocked(
                    ["source-removed entity can only clear against "
                     "the transition commit's source_sha256 "
                     f"({item.get('source_sha256')}); the approved "
                     f"sha256 {expected} does not match it and "
                     "nothing was appended"],
                    next_action="suspect clear",
                    entity={"entity_id": args.entity_id,
                            "path": path},
                    expected_sha256=expected,
                    previous_baseline_sha256=baseline)
            if not archive or not os.path.isfile(archive):
                raise CliBlocked(
                    [f"transition archive missing at verification "
                     f"time: {archive}; the archive basis cannot "
                     "be verified and the entity remains suspect"],
                    entity={"entity_id": args.entity_id,
                            "path": path},
                    previous_baseline_sha256=baseline)
            archive_sha, done = _streaming_hash(
                archive, _hash_budget(lib))
            if not done or archive_sha != commit.get(
                    "archive_sha256"):
                raise CliBlocked(
                    ["transition archive does not verify against "
                     "the commit's archive_sha256; the archive "
                     "basis is refused and the entity remains "
                     "suspect"],
                    entity={"entity_id": args.entity_id,
                            "path": path},
                    previous_baseline_sha256=baseline)
            verified = expected
            new_size = None
            basis = "transition_archive"
            resolution_reason = (
                f"{args.resolution_reason} [verification basis: "
                f"source removed by transition dry-run "
                f"{commit.get('dry_run_id')}; archive {archive} "
                "exists and verifies against the commit "
                "archive_sha256; approved sha256 equals the commit "
                "item source_sha256]")
        risks = []
        if verified != baseline:
            risk = (
                "new_baseline_accepted: verified sha256 "
                f"{verified} differs from the pre-suspect baseline "
                f"{baseline}; clearing blesses new bytes on the "
                f"approver's authority ({args.approved_by})")
            if not getattr(args, "accept_new_baseline", False):
                raise CliBlocked(
                    ["new_baseline_not_accepted: verified sha256 "
                     f"{verified} differs from the pre-suspect "
                     f"baseline {baseline}; blessing new bytes "
                     "requires the explicit --accept-new-baseline "
                     "flag and nothing was appended"],
                    next_action="suspect clear",
                    entity={"entity_id": args.entity_id,
                            "path": path},
                    verified_sha256=verified,
                    previous_baseline_sha256=baseline,
                    verification_basis=basis)
            risks.append(risk)
        ev = lib._append_unlocked(
            "suspect_clear", args.entity_id,
            {"resolution_reason": resolution_reason,
             "verified_sha256": verified,
             "new_size": new_size,
             "new_hash_status": "baseline_recorded",
             "approved_by": args.approved_by})
        return {"events": [ev["event_id"]],
                "entities": [args.entity_id],
                "risks": risks,
                "extra": {"entity": {"entity_id": args.entity_id,
                                     "path": path},
                          "new_hash_status": "baseline_recorded",
                          "verified_sha256": verified,
                          "previous_baseline_sha256": baseline,
                          "verification_basis": basis}}

    return transact(lib, "suspect clear", body, gate="audit")


def cmd_repair_supersede(lib, args):
    """B3 repair supersede: correct one journal event's payload.

    The supersede event carries the same entity_id as the corrected
    event and corrected_payload as the COMPLETE replacement
    payload. Refused, fail-closed: unknown target, target belonging
    to another entity, superseding a supersede (replay's pre-pass
    reads raw supersede payloads, so the correction could not take
    effect), a second supersede of the same target (a fork, which
    replay derives as suspect -- this command does not knowingly
    create one), and a corrected payload that fails the target
    event type's registry schema."""
    missing = [name for name, value in (
        ("--supersedes-event-id", args.supersedes_event_id),
        ("--corrected-payload", args.corrected_payload))
        if not value]
    if missing:
        raise CliBlocked(
            ["repair supersede requires the target event id and "
             "the complete corrected payload; missing: "
             + ", ".join(missing)],
            next_action="repair supersede")
    try:
        corrected = json.loads(args.corrected_payload)
    except ValueError as exc:
        raise CliBlocked(
            [f"--corrected-payload is not valid JSON: {exc}"])
    if not isinstance(corrected, dict):
        raise CliBlocked(
            ["--corrected-payload must be a JSON object (the "
             "complete replacement payload)"])

    def body(lib, state):
        events = _journal_events(lib)
        target = next(
            (ev for ev in events
             if ev.get("event_id") == args.supersedes_event_id), None)
        if target is None:
            raise CliBlocked(
                [f"supersede target not found: "
                 f"{args.supersedes_event_id}"])
        if target.get("entity_id") != args.entity_id:
            raise CliBlocked(
                [f"supersede target {args.supersedes_event_id} "
                 f"belongs to entity {target.get('entity_id')}, "
                 f"not {args.entity_id}; refused"])
        if target.get("event_type") == "supersede":
            raise CliBlocked(
                ["superseding a supersede event is refused: the "
                 "correction could not take effect in replay"])
        for ev in events:
            if ev.get("event_type") == "supersede" and (
                    ev.get("payload") or {}).get(
                    "supersedes_event_id") == args.supersedes_event_id:
                raise CliBlocked(
                    [f"event {args.supersedes_event_id} already has "
                     "a supersede; a second one would be a fork "
                     "and is refused"])
        errors = V.validate_event({**target, "payload": corrected})
        if errors:
            # Name the failing fields, never the raw schema
            # machinery (oneOf branch noise, regex patterns).
            cleaned = []
            for err in errors:
                text = str(err)
                if "oneOf matched" in text:
                    continue
                if " does not match " in text:
                    text = text.split(" does not match ")[0] \
                        + " has an invalid format"
                if text not in cleaned:
                    cleaned.append(text)
            if not cleaned:
                cleaned = ["payload does not match the required "
                           "shape"]
            summary = "; ".join(cleaned[:3])
            if len(cleaned) > 3:
                summary += f"; (+{len(cleaned) - 3} more)"
            raise CliBlocked(
                [f"corrected_payload is not a valid "
                 f"{target.get('event_type')} payload: {summary}"])
        ev = lib._append_unlocked(
            "supersede", args.entity_id,
            {"supersedes_event_id": args.supersedes_event_id,
             "corrected_payload": corrected})
        return {"events": [ev["event_id"]],
                "entities": [args.entity_id],
                "extra": {"entity": {"entity_id": args.entity_id},
                          "supersedes_event_id":
                              args.supersedes_event_id}}

    return transact(lib, "repair supersede", body, gate="audit")


def _norm_path(path):
    return os.path.abspath(path) if path else None


def cmd_recover_transitions(lib, args):
    """B4 recover transitions: reconcile incomplete transition
    states against the filesystem, without guessing.

    Unpaired prepare (items covered by neither a commit nor a fail
    for that dry-run): discard temp work, delete a
    published-but-uncommitted archive at the final path ONLY if no
    transition_commit references it, then append transition_fail
    (recovery). A prepare that names a protected path as its temp
    or final archive -- any prepare item's source_path, any commit
    item's original_path, or any cataloged path_or_root -- is
    refused as a BLOCKED_REQUIRES_OPERATOR conflict: nothing is
    deleted for that prepare and no fail is appended, so the
    conflict is reported on every run until the operator corrects
    the prepare payload (B3 supersede). Recovery never deletes a
    path the journal names as a source.

    Commit without transition_source_removed (matched per item by
    archive_path, since the source_removed payload carries no
    dry_run_id): verify EVERY pending source before deleting
    anything. File sources verify against the commit item's
    source_sha256. Archive sources (from_tier Warm/Cold) verify
    the source archive named by the matching prepare item against
    that item's source_sha256, and are deleted only when every
    sharer of the bundle is in this commit; a changed,
    unverifiable, or still-shared source archive is a conflict.
    A commit item whose original_path equals the destination
    archive_path is likewise refused. All sources match or are
    already absent: complete the removal and append
    transition_source_removed -- never while a named source still
    exists. Any bad verdict deletes nothing for that commit,
    appends audit_suspect (changed file source only; an archive
    whose bytes changed does not impeach the already-committed
    destination archive) plus transition_fail (recovery) once,
    and surfaces a conflict. Re-runs are idempotent: covered
    items are skipped, an already-flagged conflict appends
    nothing new, and a source the operator restored completes on
    the next run."""
    def body(lib, state):
        events = _journal_events(lib)
        prepares = [ev for ev in events
                    if ev.get("event_type") == "transition_prepare"]
        commits = [ev for ev in events
                   if ev.get("event_type") == "transition_commit"]
        committed_archives = {
            _norm_path((ev.get("payload") or {}).get("archive_path"))
            for ev in commits}
        prepare_by_drid = {}
        protected = set()
        for ev in prepares:
            pay = ev.get("payload") or {}
            prepare_by_drid[pay.get("dry_run_id")] = pay
            for it in pay.get("items", []):
                protected.add(_norm_path(it.get("source_path")))
        commit_items, fail_items = set(), set()
        removed_by_archive = {}
        for ev in events:
            pay = ev.get("payload") or {}
            if ev.get("event_type") == "transition_commit":
                for it in pay.get("items", []):
                    commit_items.add((pay.get("dry_run_id"),
                                      it["entity_id"]))
                    protected.add(_norm_path(it.get("original_path")))
            elif ev.get("event_type") == "transition_fail":
                for it in pay.get("items", []):
                    fail_items.add((pay.get("dry_run_id"),
                                    it["entity_id"]))
            elif ev.get("event_type") == "transition_source_removed":
                removed_by_archive.setdefault(
                    pay.get("archive_path"), set()).update(
                    it["entity_id"] for it in pay.get("items", []))
        for rec in state["records"].values():
            protected.add(_norm_path(rec.get("path_or_root")))
        protected.discard(None)
        appended, recovered, conflicts, risks = [], [], [], []
        flagged_now = set()
        covered_now = set()   # (dry_run_id, entity_id) failed now
        removed_now = set()   # (archive_path, entity_id) removed now

        for ev in prepares:
            pay = ev.get("payload") or {}
            drid = pay.get("dry_run_id")
            pending = [it for it in pay.get("items", [])
                       if (drid, it["entity_id"]) not in commit_items
                       and (drid, it["entity_id"]) not in fail_items
                       and (drid, it["entity_id"]) not in covered_now]
            if not pending:
                continue
            named = [p for p in (pay.get("temp_archive_path"),
                                 pay.get("final_archive_path")) if p]
            guarded = [p for p in named
                       if _norm_path(p) in protected
                       and os.path.exists(p)]
            if guarded:
                for it in pending:
                    conflicts.append({
                        "entity_id": it["entity_id"],
                        "dry_run_id": drid,
                        "reason": (
                            "prepare names protected path "
                            + ", ".join(guarded)
                            + " as temp/final archive; refusing "
                              "to delete a journal-named source, "
                              "nothing was deleted for this "
                              "prepare (correct the prepare "
                              "payload via repair supersede)"),
                        "classification":
                            "BLOCKED_REQUIRES_OPERATOR"})
                continue
            deleted_any = False
            for path in named:
                if not os.path.exists(path):
                    continue
                if _norm_path(path) in committed_archives:
                    risks.append(
                        f"kept archive {path}: a transition_commit "
                        "references it, so it is not an orphan")
                    continue
                os.remove(path)
                _fsync_parent(path)
                deleted_any = True
            if deleted_any:
                FP.hit("recover.during_orphan_archive_delete")
            ev2 = lib._append_unlocked(
                "transition_fail", _transition_envelope(pending),
                {"dry_run_id": drid, "phase": "recovery",
                 "reason": "prepare without commit",
                 "items": [{"entity_id": it["entity_id"],
                            "phase": "recovery",
                            "reason": "prepare without commit"}
                           for it in pending]})
            appended.append(ev2["event_id"])
            for it in pending:
                covered_now.add((drid, it["entity_id"]))
                recovered.append({
                    "entity_id": it["entity_id"],
                    "intermediate_state": "prepare_without_commit",
                    "classification": "RECOVERABLE_AUTOMATICALLY"})

        for index, ev in enumerate(events):
            if ev.get("event_type") != "transition_commit":
                continue
            pay = ev.get("payload") or {}
            drid = pay.get("dry_run_id")
            archive = pay.get("archive_path")
            removed_eids = removed_by_archive.get(archive, set())
            pending = [it for it in pay.get("items", [])
                       if it["entity_id"] not in removed_eids
                       and (archive, it["entity_id"])
                       not in removed_now]
            if not pending:
                continue
            commit_ids = {it["entity_id"]
                          for it in pay.get("items", [])}
            prep_items = {
                it["entity_id"]: it
                for it in (prepare_by_drid.get(drid) or {}).get(
                    "items", [])}
            # Verdicts: (item, status, observed, delete_path).
            # status: match | absent | changed | unverifiable |
            # protected | shared. Only match deletes, and only
            # when no verdict in this commit is bad.
            verdicts = []
            for it in pending:
                if _norm_path(it["original_path"]) == \
                        _norm_path(archive):
                    verdicts.append((it, "protected", None, None))
                    continue
                if pay.get("from_tier") in ("Warm", "Cold"):
                    pit = prep_items.get(it["entity_id"])
                    if pit is None:
                        verdicts.append(
                            (it, "unverifiable", None, None))
                        continue
                    src_archive = pit["source_path"]
                    expected = pit.get("source_sha256")
                    if _norm_path(src_archive) == \
                            _norm_path(archive):
                        verdicts.append(
                            (it, "protected", None, None))
                    elif not os.path.exists(src_archive):
                        verdicts.append((it, "absent", None, None))
                    elif expected is None:
                        verdicts.append(
                            (it, "unverifiable", None, None))
                    else:
                        observed = sha256_file(src_archive)
                        if observed != expected:
                            verdicts.append(
                                (it, "changed_archive", observed,
                                 None))
                        else:
                            sharers = {
                                eid for eid, rec
                                in state["records"].items()
                                if rec.get("archive_path")
                                == src_archive
                                and not rec.get("deleted")}
                            if sharers - commit_ids:
                                verdicts.append(
                                    (it, "shared", observed, None))
                            else:
                                verdicts.append(
                                    (it, "match", observed,
                                     src_archive))
                    continue
                src = it["original_path"]
                expected = it.get("source_sha256")
                if not os.path.exists(src):
                    verdicts.append((it, "absent", None, None))
                elif expected is None:
                    verdicts.append((it, "unverifiable", None, None))
                else:
                    observed = sha256_file(src)
                    verdicts.append((
                        it, "match" if observed == expected
                        else "changed", observed,
                        src if observed == expected else None))
            bad = [v for v in verdicts
                   if v[1] in ("changed", "changed_archive",
                               "unverifiable", "protected",
                               "shared")]
            if bad:
                for it, status, observed, _del in bad:
                    if status == "changed":
                        already = (it["entity_id"], observed) \
                            in flagged_now or any(
                                later.get("event_type")
                                == "audit_suspect"
                                and later.get("entity_id")
                                == it["entity_id"]
                                and (later.get("payload") or {}).get(
                                    "observed_sha256") == observed
                                for later in events[index + 1:])
                        if not already:
                            ev2 = lib._append_unlocked(
                                "audit_suspect", it["entity_id"],
                                {"reason": "checksum_mismatch",
                                 "observed_sha256": observed,
                                 "report_path": None})
                            appended.append(ev2["event_id"])
                            flagged_now.add((it["entity_id"], observed))
                        reason = ("committed source changed after "
                                  "the transition commit; not "
                                  "deleted")
                    elif status == "changed_archive":
                        reason = ("source archive changed after "
                                  "the transition prepare; not "
                                  "deleted and no source_removed "
                                  "appended")
                    elif status == "shared":
                        reason = ("source archive is still shared "
                                  "by entities outside this "
                                  "commit; not deleted and no "
                                  "source_removed appended")
                    elif status == "protected":
                        reason = ("commit names the destination "
                                  "archive as its own source; "
                                  "refusing to delete it")
                    else:
                        reason = ("source removal cannot be "
                                  "verified (no recorded source "
                                  "checksum or no matching "
                                  "prepare); the source was not "
                                  "deleted")
                    conflicts.append({
                        "entity_id": it["entity_id"],
                        "dry_run_id": drid, "reason": reason,
                        "classification":
                            "BLOCKED_REQUIRES_OPERATOR"})
                fail_exists = any(
                    later.get("event_type") == "transition_fail"
                    and (later.get("payload") or {}).get(
                        "dry_run_id") == drid
                    and (later.get("payload") or {}).get(
                        "phase") == "recovery"
                    for later in events[index + 1:])
                if not fail_exists:
                    ev2 = lib._append_unlocked(
                        "transition_fail",
                        _transition_envelope(pending),
                        {"dry_run_id": drid, "phase": "recovery",
                         "reason": "committed source changed or "
                                   "unverifiable after crash",
                         "items": [{"entity_id": it["entity_id"],
                                    "phase": "recovery",
                                    "reason": "source changed or "
                                              "unverifiable"}
                                   for it in pending]})
                    appended.append(ev2["event_id"])
                continue
            removed_paths = []
            for it, status, _observed, delete_path in verdicts:
                if status == "match" and delete_path \
                        and delete_path not in removed_paths:
                    os.remove(delete_path)
                    _fsync_parent(delete_path)
                    removed_paths.append(delete_path)
            ev2 = lib._append_unlocked(
                "transition_source_removed",
                _transition_envelope(pending),
                {"archive_path": archive,
                 "removed_paths": removed_paths,
                 "items": [{"entity_id": it["entity_id"],
                            "original_path": it["original_path"]}
                           for it in pending]})
            appended.append(ev2["event_id"])
            for it in pending:
                removed_now.add((archive, it["entity_id"]))
                recovered.append({
                    "entity_id": it["entity_id"],
                    "intermediate_state":
                        "commit_without_source_removed",
                    "classification": "RECOVERABLE_AUTOMATICALLY"})

        if conflicts:
            risks.append(
                f"{len(conflicts)} transition conflicts require an "
                "operator decision; nothing was deleted for them")
        return {"result": "partial" if conflicts else "completed",
                "events": appended,
                "entities": [r["entity_id"] for r in recovered],
                "risks": risks,
                "next_action": "doctor" if conflicts else None,
                "extra": {"recovered": recovered,
                          "conflicts": conflicts}}

    return transact(lib, "recover transitions", body, gate="audit")


def cmd_project_reproject(lib, args):
    """B5 project reproject: mass projection reconciliation (D13),
    separate from rebuild -- this command appends nothing and does
    not rebuild the catalog; the catalog stays authoritative and
    card lag is healed from it. For each project whose shard card
    lags the catalog, exclusion protection is re-verified before
    the card is rewritten atomically inside the shard. The
    re-verification is owed whenever the root is inside a Git
    work tree NOW (.git present or git rev-parse succeeds), even
    if the record says git_protected: false -- a root registered
    as non-Git can become a Git repo afterwards, and the recorded
    flag must not waive the check. Per-project failure is
    projection debt and never fails the command."""
    require_capability("project_index")
    require_active(lib, "project reproject")
    with lib.lock():
        state = lib.replay()
        if state["incomplete"]:
            return envelope(
                "blocked", "project reproject",
                risks=["catalog incomplete_unsupported_schema at "
                       f"journal line {state['unsupported_at']}; "
                       "mutation blocked"],
                next_action="doctor")
        projects = [eid for eid in sorted(state["records"])
                    if state["records"][eid].get("kind") == "project"
                    and state["records"][eid].get("path_or_root")]
        refreshed, debt, up_to_date = [], [], []
        for index, eid in enumerate(projects):
            if index:
                FP.hit("reproject.between_projects")
            rec = state["records"][eid]
            root = rec["path_or_root"]
            derived = {k: rec.get(k) for k in (
                "entity_id", "name", "git_protected",
                "scan_permission", "stack", "features")}
            shard = os.path.join(root, ".artifact-lorekeeper")
            card_path = os.path.join(shard, "card.json")
            current = None
            try:
                with open(card_path, "rb") as fh:
                    current = json.loads(fh.read().decode("utf-8"))
            except (OSError, ValueError):
                current = None
            if current == derived:
                up_to_date.append(eid)
                continue
            if not os.path.isdir(root):
                debt.append({"project": eid,
                             "reason": "root_unavailable"})
                continue
            if os.path.islink(shard):
                debt.append({"project": eid,
                             "reason": "shard_is_symlink"})
                continue
            if rec.get("git_protected") or _is_git_project(root):
                try:
                    verify = _git(root, "check-ignore", "-q",
                                  ".artifact-lorekeeper/card.json")
                    protected = verify.returncode == 0
                except OSError:
                    protected = False
                if not protected:
                    debt.append({
                        "project": eid,
                        "reason": "protection_unverifiable"})
                    continue
            try:
                os.makedirs(shard, exist_ok=True)
                atomic_write(card_path,
                             (dump_compact(derived) + "\n")
                             .encode("utf-8"))
                refreshed.append(eid)
            except OSError as exc:
                debt.append({"project": eid,
                             "reason": f"os_error: {exc}"})
        risks = [f"projection_debt: project {d['project']}: "
                 f"{d['reason']} (card refresh is best-effort; "
                 "the catalog is authoritative)" for d in debt]
        return envelope("completed", "project reproject",
                        entities=refreshed, risks=risks,
                        **{"refreshed": refreshed,
                           "projection_debt": debt,
                           "up_to_date": up_to_date})


# ---------------------------------------------------------------------
# C1-C7 lifecycle Warm/Cold (Release C)
# ---------------------------------------------------------------------
#
# Dry-run is the authorization object: it freezes expectations
# (canonical path, entity, size, checksum, governing
# state-defining event -- never an access event) and execution
# compares against the frozen values, never against a possibly
# updated catalog. Capability gates (D11) are enforced at G1
# (dry-run create), G2 (execute consumption) and G3 (immediately
# before physical publication in C5); the policy_sha256 binding
# invalidates execution if policy identity changes between them.
#
# K-9 interim reading (matrix C2 marks the grouping shape
# TEMPORARY): candidates execute in groups keyed by
# (to_tier, from_tier) -- one group per target tier, split by
# physical source tier because transition_commit carries a
# single from_tier and B4 recovery keys its source handling on
# it. Consumption happens once for the whole dry-run; a group
# failure leaves earlier groups committed and the dry-run
# consumed, reported as partial, never rolled back.
#
# K-6 reading: prepare never builds a probe archive under the
# global lock. manifest_sha256 is computed from the frozen
# expectations alone (the manifest is a pure function of them),
# and C4 embeds exactly those manifest bytes. Source hashing at
# prepare/C5 is revalidation, bounded by the streaming-hash
# budget; archive building happens only under the entity lease.

TIER_ORDER = {"Hot": 0, "Warm": 1, "Cold": 2, "Frozen": 3}
ACTION_TIER = {"warm": "Warm", "cold": "Cold"}
TIER_GATE = {"Warm": "warm_transition", "Cold": "cold_transition"}
MANIFEST_MAX_BYTES = 16 * 1024 * 1024


def _inside(path, root):
    """True iff canonical path is strictly inside canonical root."""
    if not path or not root:
        return False
    rp = os.path.realpath(path)
    rr = os.path.realpath(root)
    return rp.startswith(rr + os.sep)


def _managed_zone(lib):
    try:
        return lib.policy().get("managed_zone")
    except (OSError, ValueError):
        return None


def _relation_brake_blocker(state, entity_id, target_tier):
    """Relation brake (SKILL.md): B may not sit more than one
    tier cooler than its hottest direct-or-transitive referrer;
    a pinned referrer counts as Hot. Unknown, suspect, or
    temperature-inferred referrers block execution (they may be
    listed). The candidate itself is excluded: the brake is
    about other files depending on it."""
    records = state["records"]
    incoming = {}
    for eid, rec in records.items():
        for target in rec.get("refs") or []:
            incoming.setdefault(target, []).append(eid)
    seen = {entity_id}
    stack = list(incoming.get(entity_id, []))
    hottest = None
    while stack:
        ref = stack.pop()
        if ref in seen:
            continue
        seen.add(ref)
        rec = records.get(ref)
        if rec is None or rec.get("trust_state") != "ok" \
                or rec.get("temperature_inferred"):
            return "relation_brake_unresolved"
        tier = "Hot" if rec.get("pinned") else rec.get("tier")
        if tier not in TIER_ORDER:
            return "relation_brake_unresolved"
        if hottest is None or TIER_ORDER[tier] < TIER_ORDER[hottest]:
            hottest = tier
        stack.extend(incoming.get(ref, []))
    if hottest is not None and \
            TIER_ORDER[target_tier] > TIER_ORDER[hottest] + 1:
        return "relation_brake"
    return None


def _candidate_blockers(lib, state, rec, target_tier, group_ids,
                        own_dry_run_id=None):
    """The C1 blocker set, recomputed identically at execute
    partition, prepare, and C5 revalidation. Listing a candidate
    with blockers is always allowed; executing one never is."""
    blockers = []
    eid = rec["entity_id"]
    if rec.get("kind") == "project":
        blockers.append("project_file")
    if rec.get("deleted"):
        blockers.append("deleted")
    if rec.get("trust_state") != "ok":
        blockers.append("suspect")
    if rec.get("pinned"):
        blockers.append("pinned")
    if rec.get("temperature_inferred"):
        blockers.append("temperature_inferred")
    if rec.get("hash_status") not in ("baseline_recorded", "matched"):
        blockers.append(f"hash_status:{rec.get('hash_status')}")
    for (drid, pending_eid) in state["pending_prepares"]:
        if pending_eid == eid and drid != own_dry_run_id:
            blockers.append("leased")
            break
    if rec.get("kind") != "project":
        archive = rec.get("archive_path")
        if archive:
            tier = rec.get("tier")
            if tier == target_tier:
                blockers.append("already_at_target_tier")
            elif TIER_ORDER.get(tier, 0) > TIER_ORDER[target_tier]:
                blockers.append("past_target_tier")
            if not _inside(archive, lib.home):
                blockers.append("archive_outside_library_home")
            if os.path.islink(archive):
                blockers.append("archive_is_symlink")
            elif not os.path.isfile(archive):
                blockers.append("source_missing")
            sharers = {other for other, orec
                       in state["records"].items()
                       if orec.get("archive_path") == archive
                       and not orec.get("deleted")}
            if sharers - set(group_ids):
                blockers.append("shared_archive")
        else:
            path = rec.get("path_or_root")
            if not _inside(path, _managed_zone(lib)):
                blockers.append("outside_managed_zone")
            if path and os.path.islink(path):
                blockers.append("source_is_symlink")
            elif not path or not os.path.isfile(path):
                blockers.append("source_missing")
    brake = _relation_brake_blocker(state, eid, target_tier)
    if brake:
        blockers.append(brake)
    return blockers


def _evaluate_candidate(lib, state, entity_id, target_tier, group_ids):
    rec = state["records"][entity_id]
    path = rec.get("path_or_root") or ""
    return {
        "entity_id": entity_id,
        "path": os.path.realpath(path) if path else path,
        "evaluated_event_id": state["evaluated"].get(entity_id),
        "expected_source_sha256": rec.get("sha256"),
        "expected_size": rec.get("size"),
        "current_tier": rec.get("tier"),
        "proposed_action": target_tier,
        "bytes": rec.get("size") or 0,
        "blockers": _candidate_blockers(
            lib, state, rec, target_tier, group_ids),
    }


def _dry_run_path(lib, dry_run_id):
    return os.path.join(lib.home, "dry-runs", f"{dry_run_id}.json")


def _valid_dry_run_id(dry_run_id):
    return bool(dry_run_id) and "/" not in dry_run_id \
        and "\\" not in dry_run_id and ".." not in dry_run_id \
        and "\x00" not in dry_run_id


def _read_dry_run_doc(lib, dry_run_id):
    """(doc, error): read + schema-validate a dry-run document.
    The ID is never trusted as a path component."""
    if not _valid_dry_run_id(dry_run_id):
        return None, f"malformed dry-run ID: {dry_run_id!r}"
    path = _dry_run_path(lib, dry_run_id)
    if not os.path.isfile(path):
        return None, f"dry-run {dry_run_id} missing"
    try:
        with open(path, "rb") as fh:
            doc = json.loads(fh.read().decode("utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        return None, f"dry-run {dry_run_id} malformed"
    errors = V.validate(doc, V.load_schema("dry-run.schema.json"))
    if errors:
        return None, (f"dry-run {dry_run_id} fails schema "
                      f"validation: {errors[0]}")
    if doc.get("dry_run_id") != dry_run_id:
        return None, "dry-run ID mismatch"
    return doc, None


def cmd_dry_run_create(lib, args):
    """C1 dry-run create: freeze expectations under L1, write the
    dry-run atomically, append nothing. Any candidate may be
    listed with its blockers, including inferred and unverified
    entries; a dry-run authorizes nothing."""
    target_tier = ACTION_TIER[args.action]
    require_capability(TIER_GATE[target_tier])  # G1
    require_active(lib, "dry-run create")
    entity_ids = list(args.entity_ids or [])
    if not entity_ids:
        raise CliBlocked(
            ["dry-run create requires at least one entity ID; the "
             "approval object must name its candidates"],
            next_action="dry-run create")
    if len(set(entity_ids)) != len(entity_ids):
        raise CliBlocked(
            ["duplicate entity IDs in dry-run create; the "
             "approval object must name each candidate once"])
    with lib.lock():
        state = lib.replay()
        if state["incomplete"]:
            return envelope(
                "blocked", "dry-run create",
                risks=["catalog incomplete_unsupported_schema at "
                       f"journal line {state['unsupported_at']}; "
                       "mutation blocked"],
                next_action="doctor")
        unknown = [eid for eid in entity_ids
                   if eid not in state["records"]]
        if unknown:
            raise CliBlocked(
                ["unknown entities cannot be listed in a dry-run: "
                 + ", ".join(unknown)])
        ttl = lib.policy().get("dry_run_ttl_seconds")
        if not isinstance(ttl, int) or isinstance(ttl, bool) \
                or ttl <= 0:
            raise CliBlocked(
                ["policy dry_run_ttl_seconds is missing or not a "
                 "positive integer; refusing to mint a dry-run "
                 "with an undefined expiry"])
        now = datetime.now(timezone.utc)
        candidates = [
            _evaluate_candidate(lib, state, eid, target_tier,
                                set(entity_ids))
            for eid in entity_ids]
        dry_dir = os.path.join(lib.home, "dry-runs")
        os.makedirs(dry_dir, exist_ok=True)
        for _attempt in range(10):
            dry_run_id = "DR-" + now.strftime("%Y%m%dT%H%M%SZ") \
                + "-" + os.urandom(8).hex()
            if not os.path.exists(_dry_run_path(lib, dry_run_id)):
                break
        else:
            raise CliBlocked(
                ["could not mint a unique dry-run ID"])
        doc = {
            "dry_run_id": dry_run_id,
            "created_ts": iso(now),
            "expires_ts": iso(now + timedelta(seconds=ttl)),
            "policy_sha256": lib.policy_sha256(),
            "consumed": False,
            "candidates": candidates,
        }
        atomic_write(_dry_run_path(lib, dry_run_id),
                     (dump_compact(doc) + "\n").encode("utf-8"),
                     fp_after_fsync="dryrun.after_write_before_fsync")
    blocked = [c["entity_id"] for c in candidates if c["blockers"]]
    risks = []
    if blocked:
        risks.append(
            "candidates listed with blockers (not executable): "
            + ", ".join(
                f"{c['entity_id']} [{', '.join(c['blockers'])}]"
                for c in candidates if c["blockers"]))
    return envelope(
        "completed", "dry-run create", entities=entity_ids,
        risks=risks,
        next_action=(f"execute --dry-run {dry_run_id}"
                     if len(blocked) < len(candidates) else None),
        **{"dry_run_id": dry_run_id,
           "expires_ts": doc["expires_ts"],
           "candidates": candidates})


def _consume_dry_run_locked(lib, dry_run_id, now):
    """C2 consumption, caller holds L1, in exact matrix order:
    validate schema/ID/expiry/policy checksum/consumed:false;
    write unique temp with consumed:true preserving every other
    field; fsync temp; atomic rename; fsync dry-runs/; read back
    and verify consumed:true. Any failure blocks all execution
    and consumes nothing."""
    doc, error = _read_dry_run_doc(lib, dry_run_id)
    if error:
        raise CliBlocked([error], next_action="dry-run create")
    actions = {c["proposed_action"] for c in doc["candidates"]}
    for action in sorted(actions):
        if action not in TIER_GATE:
            raise CliBlocked(
                [f"dry-run action {action!r} has no command "
                 "surface in this CLI build; frozen/deletion are "
                 "Release D (pk-000414 D6) and this dry-run was "
                 "not consumed"])
        require_capability(TIER_GATE[action])  # G2
    if doc.get("consumed"):
        raise CliBlocked(
            [f"dry-run {dry_run_id} already consumed; a consumed "
             "dry-run can never execute twice"],
            next_action="dry-run create")
    try:
        expires = datetime.strptime(
            doc["expires_ts"], "%Y-%m-%dT%H:%M:%SZ").replace(
                tzinfo=timezone.utc)
    except (ValueError, TypeError):
        raise CliBlocked(
            [f"dry-run {dry_run_id} has an unparseable expiry; "
             "refusing to execute it"])
    if expires <= now:
        raise CliBlocked(
            [f"dry-run {dry_run_id} expired at "
             f"{doc['expires_ts']}; approval of an expired "
             "dry-run is invalid"],
            next_action="dry-run create")
    if doc.get("policy_sha256") != lib.policy_sha256():
        raise CliBlocked(
            ["policy identity changed since dry-run creation; "
             "the policy_sha256 binding invalidates this "
             "execution and the dry-run was not consumed"],
            next_action="dry-run create")
    doc["consumed"] = True
    path = _dry_run_path(lib, dry_run_id)
    tmp = f"{path}.tmp.{os.getpid()}.{os.urandom(6).hex()}"
    try:
        with open(tmp, "wb") as fh:
            fh.write((dump_compact(doc) + "\n").encode("utf-8"))
            fh.flush()
            FP.hit("execute.after_temp_write_before_fsync")
            os.fsync(fh.fileno())
        os.rename(tmp, path)
        fsync_dir(os.path.dirname(path))
        FP.hit("execute.after_rename_before_readback")
        with open(path, "rb") as fh:
            back = json.loads(fh.read().decode("utf-8"))
    except OSError as exc:
        raise CliBlocked(
            [f"dry-run could not be durably marked consumed: "
             f"{exc}; all execution blocked"])
    if back.get("consumed") is not True:
        raise CliBlocked(
            ["dry-run consumption read-back failed; all "
             "execution blocked"])
    return back


def _physical_from_tier(rec):
    """The tier the bytes physically sit at: an archived entity
    sits at its recorded tier; a zone file sits Hot whatever its
    computed temperature says."""
    if rec.get("archive_path"):
        return rec.get("tier")
    return "Hot"


def _partition_candidates(lib, state, candidates, own_dry_run_id=None):
    """Split dry-run candidates into executable groups and
    skipped items, recomputed against current state and the
    frozen expectations. Returns (groups, skipped) where groups
    maps (to_tier, from_tier) -> [candidate] and skipped is
    [{entity_id, reason}]. Source checksums are verified here
    for zone files (streaming budget); archived members are
    content-verified at C4 against the frozen checksum."""
    group_ids = {}
    for cand in candidates:
        rec = state["records"].get(cand["entity_id"])
        if rec is None:
            continue
        key = (cand["proposed_action"], _physical_from_tier(rec))
        group_ids.setdefault(key, set()).add(cand["entity_id"])
    groups, skipped = {}, []
    for cand in candidates:
        eid = cand["entity_id"]
        rec = state["records"].get(eid)
        if rec is None:
            skipped.append({"entity_id": eid,
                            "reason": "no catalog record"})
            continue
        key = (cand["proposed_action"], _physical_from_tier(rec))
        reasons = []
        if state["evaluated"].get(eid) != \
                cand["evaluated_event_id"]:
            reasons.append("governing event changed since dry-run")
        if rec.get("sha256") != cand["expected_source_sha256"]:
            reasons.append("recorded checksum differs from frozen "
                           "expectation")
        if rec.get("size") != cand["expected_size"]:
            reasons.append("recorded size differs from frozen "
                           "expectation")
        if os.path.realpath(rec.get("path_or_root") or "") != \
                cand["path"]:
            reasons.append("canonical path differs from frozen "
                           "expectation")
        reasons.extend(_candidate_blockers(
            lib, state, rec, cand["proposed_action"],
            group_ids.get(key, {eid}),
            own_dry_run_id=own_dry_run_id))
        if not reasons and not rec.get("archive_path"):
            sha, done = _streaming_hash(cand["path"],
                                        _hash_budget(lib))
            if not done:
                reasons.append("source checksum verification "
                               "inconclusive (streaming budget)")
            elif sha != cand["expected_source_sha256"]:
                reasons.append("source checksum changed since "
                               "dry-run")
        if reasons:
            skipped.append({"entity_id": eid,
                            "reason": "; ".join(reasons)})
        else:
            groups.setdefault(key, []).append(cand)
    return groups, skipped


# ---------------- archives: hostile validation, build, verify ----

def _archive_limits(lib):
    try:
        limits = lib.policy().get("archive_limits") or {}
    except (OSError, ValueError):
        limits = {}
    defaults = {"max_members": 1000,
                "max_expanded_bytes": 1073741824,
                "max_compression_ratio": 100,
                "max_extract_seconds": 30}
    out = {}
    for key, default in defaults.items():
        value = limits.get(key, default)
        out[key] = value if isinstance(value, (int, float)) \
            and not isinstance(value, bool) and value > 0 else default
    return out


def _member_table(path):
    """(kind, members) from archive headers only, before a single
    byte is extracted. Member: {name, size, compressed_size,
    is_dir, is_symlink, is_hardlink, is_device, encrypted, raw}.
    Raises ValueError/OSError on an unreadable archive."""
    if zipfile.is_zipfile(path):
        members = []
        with zipfile.ZipFile(path) as z:
            for info in z.infolist():
                mode = (info.external_attr >> 16) & 0xFFFF
                members.append({
                    "name": info.filename,
                    "size": info.file_size,
                    "compressed_size": info.compress_size,
                    "is_dir": info.is_dir(),
                    "is_symlink": (mode & 0o170000) == 0o120000,
                    "is_hardlink": False,
                    "is_device": (mode & 0o170000) in
                                 (0o020000, 0o060000, 0o010000),
                    "encrypted": bool(info.flag_bits & 0x1),
                    "raw": info})
        return "zip", members
    if tarfile.is_tarfile(path):
        members = []
        with tarfile.open(path, "r:*") as t:
            for info in t.getmembers():
                members.append({
                    "name": info.name,
                    "size": info.size,
                    "compressed_size": None,
                    "is_dir": info.isdir(),
                    "is_symlink": info.issym(),
                    "is_hardlink": info.islnk(),
                    "is_device": info.isdev() or info.isfifo(),
                    "encrypted": False,
                    "raw": info})
        return "tar", members
    raise ValueError(f"not a recognized archive: {path}")


def _validate_members(members, limits, archive_size=None):
    """Hostile-archive rules (SKILL.md), enforced from headers
    BEFORE any extraction. Returns an error string or None.
    Rule set: member-count limit; absolute paths; `..` traversal
    components; NUL bytes; backslash separators; empty names;
    duplicate normalized paths; case-folding collisions;
    symlink members; hard links; device/FIFO members; directory
    members (bundles carry regular files only); encrypted
    members; total expanded-bytes limit; per-member and total
    compression-ratio limits (expanded / max(compressed, 1)).
    Tar headers do not carry per-member compressed sizes, so a
    tar bundle's total ratio is total expanded bytes divided by
    the archive file size supplied by the caller."""
    if len(members) > limits["max_members"]:
        return (f"archive has {len(members)} members, over the "
                f"limit {limits['max_members']}")
    seen, folded = set(), set()
    total_expanded = 0
    total_compressed = 0
    compressed_unknown = False
    for m in members:
        name = m["name"]
        if not name or "\x00" in name:
            return "archive member with empty or NUL-bearing name"
        if name.startswith("/") or name.startswith("\\"):
            return f"archive member with absolute path: {name!r}"
        if "\\" in name:
            return f"archive member with backslash separator: {name!r}"
        parts = [p for p in name.split("/") if p not in ("", ".")]
        if any(p == ".." for p in parts):
            return f"archive member with traversal path: {name!r}"
        normalized = "/".join(parts)
        if normalized in seen:
            return f"duplicate archive member path: {name!r}"
        if normalized.casefold() in folded:
            return f"case-folding archive member collision: {name!r}"
        seen.add(normalized)
        folded.add(normalized.casefold())
        if m["is_symlink"]:
            return f"symlink archive member refused: {name!r}"
        if m["is_hardlink"]:
            return f"hard-link archive member refused: {name!r}"
        if m["is_device"]:
            return f"device/FIFO archive member refused: {name!r}"
        if m["is_dir"]:
            return f"directory archive member refused: {name!r}"
        if m["encrypted"]:
            return f"encrypted archive member refused: {name!r}"
        total_expanded += m["size"]
        if m["compressed_size"] is not None:
            total_compressed += m["compressed_size"]
            ratio = m["size"] / max(m["compressed_size"], 1)
            if ratio > limits["max_compression_ratio"]:
                return (f"archive member {name!r} compression "
                        f"ratio {ratio:.1f} over the limit "
                        f"{limits['max_compression_ratio']}")
        else:
            compressed_unknown = True
    if total_expanded > limits["max_expanded_bytes"]:
        return (f"archive expanded size {total_expanded} over "
                f"the limit {limits['max_expanded_bytes']}")
    if compressed_unknown:
        if archive_size is None:
            return ("archive compression ratio cannot be "
                    "verified from member headers; archive "
                    "file size is required")
        ratio = total_expanded / max(archive_size, 1)
        if ratio > limits["max_compression_ratio"]:
            return (f"archive compression ratio {ratio:.1f} over "
                    f"the limit {limits['max_compression_ratio']}")
    elif total_compressed:
        ratio = total_expanded / max(total_compressed, 1)
        if ratio > limits["max_compression_ratio"]:
            return (f"archive compression ratio {ratio:.1f} over "
                    f"the limit {limits['max_compression_ratio']}")
    return None


def _stream_member(lib, archive_path, kind, member, sink,
                   fp_during=None):
    """Stream one member's bytes into sink (a binary file object)
    with the archive_limits second line of defence: expanded-byte
    counter and extraction-time budget enforced DURING
    extraction. Returns (bytes_written, sha256)."""
    import hashlib
    limits = _archive_limits(lib)
    deadline = time.monotonic() + limits["max_extract_seconds"]
    hasher = hashlib.sha256()
    total = 0

    fp_pending = [fp_during]

    def pump(src):
        nonlocal total
        while True:
            if time.monotonic() > deadline:
                raise ValueError("archive extraction exceeded "
                                 "max_extract_seconds")
            chunk = src.read(1024 * 256)
            if not chunk:
                break
            total += len(chunk)
            if total > limits["max_expanded_bytes"]:
                raise ValueError("archive extraction exceeded "
                                 "max_expanded_bytes")
            hasher.update(chunk)
            if sink is not None:
                sink.write(chunk)
            if fp_pending[0]:
                FP.hit(fp_pending[0])
                fp_pending[0] = None

    if kind == "zip":
        with zipfile.ZipFile(archive_path) as z:
            with z.open(member["raw"], "r") as src:
                pump(src)
    else:
        with tarfile.open(archive_path, "r:*") as t:
            src = t.extractfile(member["raw"])
            if src is None:
                raise ValueError(
                    f"archive member not extractable: "
                    f"{member['name']!r}")
            with src:
                pump(src)
    return total, hasher.hexdigest()


def _read_manifest(lib, archive_path):
    """Validate every member header first, then read and parse
    the embedded manifest. Returns (manifest, kind, members).
    Raises ValueError with a named reason on any refusal."""
    kind, members = _member_table(archive_path)
    error = _validate_members(
        members, _archive_limits(lib),
        archive_size=os.path.getsize(archive_path))
    if error:
        raise ValueError(error)
    manifest_member = next(
        (m for m in members if m["name"] == "manifest.json"), None)
    if manifest_member is None:
        raise ValueError("archive has no manifest.json member")
    if manifest_member["size"] > MANIFEST_MAX_BYTES:
        raise ValueError("archive manifest over the size cap")
    buf = io.BytesIO()
    _stream_member(lib, archive_path, kind, manifest_member, buf)
    try:
        manifest = json.loads(buf.getvalue().decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise ValueError("archive manifest is not valid JSON")
    if not isinstance(manifest, dict) \
            or not isinstance(manifest.get("entries"), list):
        raise ValueError("archive manifest has no entries list")
    return manifest, kind, members


def _member_name(entity_id):
    return entity_id.replace("_", "-") + ".bin"


def _manifest_bytes(final_path, to_tier, dry_run_id, candidates,
                    created_ts):
    manifest = {
        "schema_version": 1,
        "archive_id": os.path.basename(final_path),
        "tier": to_tier,
        "created_ts": created_ts,
        "dry_run_id": dry_run_id,
        "tool": {"name": "zipfile" if to_tier == "Warm"
                 else "tarfile+lzma",
                 "version": "stdlib", "args": []},
        "entries": [{
            "entity_id": c["entity_id"],
            "archive_member": _member_name(c["entity_id"]),
            "original_path": c["path"],
            "size": c["expected_size"],
            "sha256": c["expected_source_sha256"],
        } for c in candidates],
    }
    return manifest, dump_compact(manifest).encode("utf-8")


def _copy_source_into(lib, entry, sink):
    """Stream one entry's source bytes into sink, verifying size
    and checksum against the frozen expectation as they pass.
    Entry source: ("file", path) or ("member", archive, kind,
    member). Returns bytes written; raises ValueError."""
    import hashlib
    hasher = hashlib.sha256()
    total = 0

    def pump(src):
        nonlocal total
        while True:
            chunk = src.read(1024 * 256)
            if not chunk:
                break
            total += len(chunk)
            hasher.update(chunk)
            sink.write(chunk)

    source = entry["source"]
    if source[0] == "file":
        with open(source[1], "rb") as fh:
            pump(fh)
    else:
        _tag, archive_path, kind, member = source
        if kind == "zip":
            with zipfile.ZipFile(archive_path) as z:
                with z.open(member["raw"], "r") as src:
                    pump(src)
        else:
            with tarfile.open(archive_path, "r:*") as t:
                src = t.extractfile(member["raw"])
                if src is None:
                    raise ValueError(
                        f"source archive member not extractable: "
                        f"{member['name']!r}")
                with src:
                    pump(src)
    if total != entry["size"]:
        raise ValueError(
            f"{entry['entity_id']}: source size {total} differs "
            f"from frozen expectation {entry['size']}")
    if hasher.hexdigest() != entry["sha256"]:
        raise ValueError(
            f"{entry['entity_id']}: source checksum differs from "
            "frozen expectation")
    return total


def _build_archive(lib, plan, stored=False):
    """C4 build: stream the bundle to the temp path, fsync it.
    Entries are verified against frozen size/checksum as their
    bytes pass through; any mismatch raises ValueError and the
    caller discards the temp archive."""
    temp_path = plan["temp_path"]
    os.makedirs(os.path.dirname(temp_path), exist_ok=True)
    if plan["to_tier"] == "Warm":
        # ZIP carries per-member compression choice natively.
        # Highly compressible content (repetitive logs) would
        # breach the policy compression-ratio limit that the
        # hostile-archive rules enforce on every extraction,
        # including reheating our own bundle; such bundles are
        # rebuilt with stored members so the bundle we publish
        # is a bundle the rules allow us to open. Cold has no
        # equivalent stored-member fallback: cold_format policy
        # fixes tar+xz, and header validation enforces the
        # total ratio (expanded bytes / archive file size)
        # before extraction. A legitimately hyper-compressible
        # Cold candidate therefore fails named at C4
        # verification with its source intact; the operator
        # raises archive_limits in policy to admit it.
        method = zipfile.ZIP_STORED if stored \
            else zipfile.ZIP_DEFLATED
        with zipfile.ZipFile(temp_path, "w", method) as z:
            for index, entry in enumerate(plan["entries"]):
                info = zipfile.ZipInfo(entry["archive_member"])
                info.external_attr = 0o600 << 16
                info.compress_type = method
                with z.open(info, "w") as sink:
                    _copy_source_into(lib, entry, sink)
                if index == 0:
                    FP.hit("transition.during_temp_archive_creation")
            info = zipfile.ZipInfo("manifest.json")
            info.external_attr = 0o600 << 16
            info.compress_type = method
            z.writestr(info, plan["manifest_bytes"])
    else:
        try:
            level = int(lib.policy().get("cold_format", {})
                        .get("level", 6))
        except (OSError, ValueError, TypeError):
            level = 6
        level = min(9, max(0, level))
        with tarfile.open(temp_path, "w:xz", preset=level) as t:
            for index, entry in enumerate(plan["entries"]):
                info = tarfile.TarInfo(entry["archive_member"])
                info.size = entry["size"]
                info.mode = 0o600
                # tarfile needs a readable stream of exactly
                # info.size bytes; spool through a temp file so
                # verification happens as bytes pass.
                spool = tempfile.SpooledTemporaryFile(
                    max_size=8 * 1024 * 1024,
                    dir=os.path.dirname(temp_path))
                _copy_source_into(lib, entry, spool)
                spool.seek(0)
                t.addfile(info, spool)
                if index == 0:
                    FP.hit("transition.during_temp_archive_creation")
            info = tarfile.TarInfo("manifest.json")
            info.size = len(plan["manifest_bytes"])
            info.mode = 0o600
            t.addfile(info, io.BytesIO(plan["manifest_bytes"]))
    fd = os.open(temp_path, os.O_RDWR)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    fsync_dir(os.path.dirname(temp_path))


def _verify_built_archive(lib, plan):
    """C4 verification: validate every member header (hostile
    rules) BEFORE extraction, test-extract into a fresh temp
    directory inside the library home, and compare every
    restored file's checksum against the frozen source checksum.
    The probe directory is removed on all outcomes."""
    manifest, kind, members = _read_manifest(lib, plan["temp_path"])
    if dump_compact(manifest).encode("utf-8") != \
            plan["manifest_bytes"]:
        raise ValueError("built archive manifest differs from "
                         "the prepared manifest")
    by_name = {m["name"]: m for m in members}
    probe_dir = None
    try:
        for entry in plan["entries"]:
            member = by_name.get(entry["archive_member"])
            if member is None:
                raise ValueError(
                    f"built archive missing member "
                    f"{entry['archive_member']}")
            if probe_dir is None:
                probe_dir = _fresh_dir(
                    lib.home, ".transition-probe-")
            dest = os.path.join(probe_dir, entry["archive_member"])
            if not _inside(dest, probe_dir):
                raise ValueError("test extraction path escapes "
                                 "the probe directory")
            with open(dest, "wb") as sink:
                size, sha = _stream_member(
                    lib, plan["temp_path"], kind, member, sink)
            if size != entry["size"] or sha != entry["sha256"]:
                raise ValueError(
                    f"{entry['entity_id']}: test extraction "
                    "checksum differs from frozen expectation")
    finally:
        if probe_dir:
            shutil.rmtree(probe_dir, ignore_errors=True)
    return len(plan["entries"])


def _fresh_dir(parent, prefix):
    for _attempt in range(20):
        path = os.path.join(parent, prefix + os.urandom(6).hex())
        try:
            os.makedirs(path)
            return path
        except FileExistsError:
            continue
    raise OSError(f"could not create a fresh directory in {parent}")


def _discard_temp(plan):
    try:
        if os.path.exists(plan["temp_path"]):
            os.remove(plan["temp_path"])
            _fsync_parent(plan["temp_path"])
    except OSError:
        pass  # B4 discards orphan temp work deterministically


def _append_transition_fail(lib, dry_run_id, items, phase, reason):
    """Append transition_fail for items [{entity_id, reason}];
    caller holds the lock. Returns the event."""
    return lib._append_unlocked(
        "transition_fail", _transition_envelope(items),
        {"dry_run_id": dry_run_id, "phase": phase,
         "reason": reason,
         "items": [{"entity_id": it["entity_id"], "phase": phase,
                    "reason": it["reason"]} for it in items]})


def _prepare_group(lib, dry_run_id, key, candidates):
    """C3 prepare under L1: revalidate the group, scan for an
    unpaired prepare naming any item (leased: that item is
    skipped, never prepared twice), append transition_prepare,
    release the lock. Returns (plan_or_None, skipped, events).
    The plan carries everything C4-C6 need; manifest bytes are a
    pure function of the frozen expectations (K-6: no probe
    archive is built under the lock)."""
    to_tier, from_tier = key
    skipped, events = [], []
    with lib.lock():
        state = lib.replay()
        if state["incomplete"]:
            raise CliBlocked(
                ["catalog incomplete_unsupported_schema at "
                 f"journal line {state['unsupported_at']}; "
                 "mutation blocked"], next_action="doctor")
        groups, part_skipped = _partition_candidates(
            lib, state, candidates, own_dry_run_id=dry_run_id)
        skipped.extend(part_skipped)
        eligible = groups.get(key, [])
        # Candidates that re-partitioned into a different physical
        # group since consumption are stale for this plan.
        for other_key, other in groups.items():
            if other_key != key:
                for cand in other:
                    skipped.append({
                        "entity_id": cand["entity_id"],
                        "reason": "physical source tier changed "
                                  "since consumption"})
        if skipped:
            ev = _append_transition_fail(
                lib, dry_run_id, skipped, "revalidation",
                "candidate stale or blocked at prepare")
            events.append(ev["event_id"])
        if not eligible:
            return None, skipped, events
        ext = "zip" if to_tier == "Warm" else "tar.xz"
        sub = "warm" if to_tier == "Warm" else "cold"
        final_path = os.path.join(
            lib.home, sub,
            f"{dry_run_id}-{from_tier.lower()}-to-"
            f"{to_tier.lower()}.{ext}")
        if os.path.exists(final_path):
            items = [{"entity_id": c["entity_id"],
                      "reason": "final archive path already "
                                "exists; refusing to overwrite"}
                     for c in eligible]
            ev = _append_transition_fail(
                lib, dry_run_id, items, "prepare",
                "final archive path already exists")
            events.append(ev["event_id"])
            skipped.extend(items)
            return None, skipped, events
        temp_path = final_path + f".tmp.{os.getpid()}." \
            + os.urandom(4).hex()
        now = datetime.now(timezone.utc)
        manifest, manifest_bytes = _manifest_bytes(
            final_path, to_tier, dry_run_id, eligible, iso(now))
        import hashlib
        prepare_items, entries = [], []
        for cand in eligible:
            rec = state["records"][cand["entity_id"]]
            if rec.get("archive_path"):
                source_path = rec["archive_path"]
                sha, done = _streaming_hash(source_path,
                                            _hash_budget(lib))
                if not done:
                    items = [{"entity_id": c["entity_id"],
                              "reason": "source archive checksum "
                                        "verification "
                                        "inconclusive"}
                             for c in eligible]
                    ev = _append_transition_fail(
                        lib, dry_run_id, items, "prepare",
                        "source archive verification inconclusive")
                    events.append(ev["event_id"])
                    skipped.extend(items)
                    return None, skipped, events
                source_sha = sha
                # Resolve the source member now (headers only);
                # content is verified as bytes pass at C4.
                try:
                    _src_manifest, src_kind, src_members = \
                        _read_manifest(lib, source_path)
                except (ValueError, OSError) as exc:
                    items = [{"entity_id": c["entity_id"],
                              "reason": f"source archive refused: "
                                        f"{exc}"}
                             for c in eligible]
                    ev = _append_transition_fail(
                        lib, dry_run_id, items, "prepare",
                        "source archive refused")
                    events.append(ev["event_id"])
                    skipped.extend(items)
                    return None, skipped, events
                member_name = rec.get("archive_member") or \
                    _member_name(cand["entity_id"])
                member = next(
                    (m for m in src_members
                     if m["name"] == member_name), None)
                if member is None:
                    items = [{"entity_id": c["entity_id"],
                              "reason": "source archive has no "
                                        f"member {member_name}"}
                             for c in eligible]
                    ev = _append_transition_fail(
                        lib, dry_run_id, items, "prepare",
                        "source archive member missing")
                    events.append(ev["event_id"])
                    skipped.extend(items)
                    return None, skipped, events
                source = ("member", source_path, src_kind, member)
            else:
                source_path = cand["path"]
                source_sha = cand["expected_source_sha256"]
                source = ("file", source_path)
            prepare_items.append({
                "entity_id": cand["entity_id"],
                "source_path": source_path,
                "source_sha256": source_sha,
                "archive_member": _member_name(cand["entity_id"])})
            entries.append({
                "entity_id": cand["entity_id"],
                "archive_member": _member_name(cand["entity_id"]),
                "original_path": cand["path"],
                "size": cand["expected_size"],
                "sha256": cand["expected_source_sha256"],
                "source": source})
        FP.hit("transition.before_prepare")
        ev = lib._append_unlocked(
            "transition_prepare",
            _transition_envelope(prepare_items),
            {"dry_run_id": dry_run_id, "items": prepare_items,
             "temp_archive_path": temp_path,
             "final_archive_path": final_path,
             "manifest_sha256":
                 hashlib.sha256(manifest_bytes).hexdigest(),
             "tool": manifest["tool"]})
        events.append(ev["event_id"])
        FP.hit("transition.after_prepare_durable")
        plan = {
            "dry_run_id": dry_run_id, "to_tier": to_tier,
            "from_tier": from_tier, "candidates": eligible,
            "prepare_items": prepare_items, "entries": entries,
            "temp_path": temp_path, "final_path": final_path,
            "manifest": manifest, "manifest_bytes": manifest_bytes,
            "prepare_event_id": ev["event_id"],
            "group_ids": {c["entity_id"] for c in eligible},
        }
        return plan, skipped, events


def _fail_plan(lib, plan, phase, reason):
    """Append transition_fail for a prepared group under L1 and
    discard its temp archive. Returns event IDs appended."""
    _discard_temp(plan)
    items = [{"entity_id": c["entity_id"], "reason": reason}
             for c in plan["candidates"]]
    with lib.lock():
        ev = _append_transition_fail(
            lib, plan["dry_run_id"], items, phase, reason)
        lib.rebuild_catalog()
    return [ev["event_id"]]


def _publish_commit_remove(lib, plan, doc):
    """C5+C6 under one L1 hold: revalidate everything, G3 gate,
    publish, commit, rebuild, verify, remove sources, append
    source_removed, rebuild. Returns (group_result, events)."""
    dry_run_id = plan["dry_run_id"]
    events = []
    group = {"from_tier": plan["from_tier"],
             "to_tier": plan["to_tier"],
             "entities": [c["entity_id"]
                          for c in plan["candidates"]],
             "prepare_event_id": plan["prepare_event_id"],
             "result": "failed"}
    with lib.lock():
        state = lib.replay()
        if state["incomplete"]:
            group["reason"] = ("catalog "
                               "incomplete_unsupported_schema; "
                               "source untouched, temp archive "
                               "left for recovery")
            return group, events
        # Revalidate everything (matrix C5).
        problems = []
        if lib.policy_sha256() != doc["policy_sha256"]:
            problems.append("policy identity changed")
        current_doc, error = _read_dry_run_doc(lib, dry_run_id)
        if error or not current_doc.get("consumed"):
            problems.append("dry-run is no longer the consumed one")
        journal = _journal_events(lib)
        covered = set()
        for ev in journal:
            pay = ev.get("payload") or {}
            if pay.get("dry_run_id") != dry_run_id:
                continue
            if ev.get("event_type") in ("transition_commit",
                                        "transition_fail"):
                for it in pay.get("items", []):
                    covered.add(it["entity_id"])
        for cand in plan["candidates"]:
            eid = cand["entity_id"]
            if eid in covered:
                problems.append(
                    f"{eid}: prepare is no longer the latest word")
            if state["evaluated"].get(eid) != \
                    cand["evaluated_event_id"]:
                problems.append(f"{eid}: governing event changed")
            rec = state["records"].get(eid)
            if rec is None:
                problems.append(f"{eid}: no catalog record")
                continue
            blockers = _candidate_blockers(
                lib, state, rec, plan["to_tier"], plan["group_ids"],
                own_dry_run_id=dry_run_id)
            if blockers:
                problems.append(
                    f"{eid}: blocked at revalidation "
                    f"[{', '.join(blockers)}]")
        prep_by_eid = {it["entity_id"]: it
                       for it in plan["prepare_items"]}
        for cand in plan["candidates"]:
            pit = prep_by_eid[cand["entity_id"]]
            sha, done = _streaming_hash(pit["source_path"],
                                        _hash_budget(lib))
            if not done:
                problems.append(
                    f"{cand['entity_id']}: source checksum "
                    "verification inconclusive")
            elif sha != pit["source_sha256"]:
                problems.append(
                    f"{cand['entity_id']}: source checksum "
                    "changed since prepare")
        if os.path.exists(plan["final_path"]):
            problems.append("final archive path already exists; "
                            "refusing to overwrite")
        if problems:
            reason = "; ".join(problems)
            _discard_temp(plan)
            items = [{"entity_id": c["entity_id"], "reason": reason}
                     for c in plan["candidates"]]
            ev = _append_transition_fail(
                lib, dry_run_id, items, "revalidation", reason)
            events.append(ev["event_id"])
            lib.rebuild_catalog()
            group["reason"] = reason
            return group, events
        # G3: capability gate immediately before physical
        # publication.
        require_capability(TIER_GATE[plan["to_tier"]])
        os.rename(plan["temp_path"], plan["final_path"])
        fsync_dir(os.path.dirname(plan["final_path"]))
        FP.hit("transition.after_publication_before_commit")
        archive_sha = sha256_file(plan["final_path"])
        commit_items = [{
            "entity_id": c["entity_id"],
            "source_sha256": c["expected_source_sha256"],
            "original_path": c["path"],
        } for c in plan["candidates"]]
        ev = lib._append_unlocked(
            "transition_commit",
            _transition_envelope(commit_items),
            {"dry_run_id": dry_run_id,
             "from_tier": plan["from_tier"],
             "to_tier": plan["to_tier"],
             "archive_path": plan["final_path"],
             "archive_sha256": archive_sha,
             "items": commit_items})
        events.append(ev["event_id"])
        group["commit_event_id"] = ev["event_id"]
        group["archive_path"] = plan["final_path"]
        group["archive_sha256"] = archive_sha
        FP.hit("transition.after_commit_before_rebuild")
        state2 = lib.rebuild_catalog()
        verified = not state2["incomplete"] and all(
            (state2["records"].get(c["entity_id"]) or {}).get(
                "archive_path") == plan["final_path"]
            and (state2["records"].get(c["entity_id"]) or {}).get(
                "tier") == plan["to_tier"]
            for c in plan["candidates"])
        if not verified:
            # STOP: source is not removed. The commit is durable;
            # B4 completes the removal once the catalog verifies.
            group["result"] = "partial"
            group["reason"] = ("committed transition not visible "
                               "in rebuilt catalog; source not "
                               "removed")
            return group, events
        FP.hit("transition.after_rebuild_before_source_removal")
        # C6 source removal, same lock hold. Shared source
        # archives were refused at partition/prepare/C5; recheck
        # here so a sharer appearing since cannot be destroyed.
        state3 = lib.replay()
        removal_problems = []
        delete_paths = []
        for pit in plan["prepare_items"]:
            src = pit["source_path"]
            if plan["from_tier"] in ("Warm", "Cold"):
                sharers = {eid for eid, rec
                           in state3["records"].items()
                           if rec.get("archive_path") == src
                           and not rec.get("deleted")}
                if sharers - plan["group_ids"]:
                    removal_problems.append(
                        f"source archive {src} is shared by "
                        "entities outside this group")
                    continue
            if src not in delete_paths:
                delete_paths.append(src)
        removed_paths = []
        if not removal_problems:
            for index, src in enumerate(delete_paths):
                if index >= 1 or len(delete_paths) == 1:
                    FP.hit("transition.during_multi_source_removal")
                if not os.path.exists(src):
                    continue
                try:
                    os.remove(src)
                    _fsync_parent(src)
                    removed_paths.append(src)
                except OSError as exc:
                    removal_problems.append(
                        f"source removal failed for {src}: {exc}")
            for src in delete_paths:
                if os.path.exists(src) and \
                        src not in removed_paths:
                    removal_problems.append(
                        f"source still present after removal: "
                        f"{src}")
        if removal_problems:
            reason = ("archive published and committed; source "
                      "retained: " + "; ".join(removal_problems))
            items = [{"entity_id": c["entity_id"], "reason": reason}
                     for c in plan["candidates"]]
            ev = _append_transition_fail(
                lib, dry_run_id, items, "source_removal", reason)
            events.append(ev["event_id"])
            lib.rebuild_catalog()
            group["result"] = "partial"
            group["reason"] = reason
            group["removed_paths"] = removed_paths
            return group, events
        FP.hit("transition.after_removal_before_source_removed_event")
        ev = lib._append_unlocked(
            "transition_source_removed",
            _transition_envelope(commit_items),
            {"archive_path": plan["final_path"],
             "removed_paths": removed_paths,
             "items": [{"entity_id": c["entity_id"],
                        "original_path": c["path"]}
                       for c in plan["candidates"]]})
        events.append(ev["event_id"])
        group["source_removed_event_id"] = ev["event_id"]
        group["removed_paths"] = removed_paths
        lib.rebuild_catalog()
        group["result"] = "completed"
        return group, events


def cmd_execute(lib, args):
    """C2-C6 execute: consume the dry-run atomically, then run
    each group through prepare (L1), build+verify (lease, no
    global lock), publish+commit+remove (L1). Confirmation is a
    precondition, not a capability: the invocation must name
    the dry-run ID again and name the approver."""
    dry_run_id = args.dry_run
    missing = [name for name, value in (
        ("--confirm-dry-run", args.confirm_dry_run),
        ("--approved-by", args.approved_by)) if not value]
    if missing:
        raise CliBlocked(
            ["execute requires a new explicit approval naming "
             "the dry-run ID and the approver; missing: "
             + ", ".join(missing)],
            next_action="execute")
    if args.confirm_dry_run != dry_run_id:
        raise CliBlocked(
            ["--confirm-dry-run does not name the dry-run being "
             "executed; approval of another dry-run is invalid"])
    doc, error = _read_dry_run_doc(lib, dry_run_id)
    if error:
        raise CliBlocked([error], next_action="dry-run create")
    for action in sorted({c["proposed_action"]
                          for c in doc["candidates"]}):
        if action not in TIER_GATE:
            raise CliBlocked(
                [f"dry-run action {action!r} has no command "
                 "surface in this CLI build; frozen/deletion are "
                 "Release D (pk-000414 D6) and this dry-run was "
                 "not consumed"])
        require_capability(TIER_GATE[action])  # G2, pre-lock
    require_active(lib, "execute")
    now = datetime.now(timezone.utc)
    events, skipped = [], []
    with lib.lock():
        state = lib.replay()
        if state["incomplete"]:
            return envelope(
                "blocked", "execute",
                risks=["catalog incomplete_unsupported_schema at "
                       f"journal line {state['unsupported_at']}; "
                       "dry-run not consumed"],
                next_action="doctor",
                **{"dry_run_id": dry_run_id, "consumed": False,
                   "groups": []})
        doc = _consume_dry_run_locked(lib, dry_run_id, now)
        FP.hit("execute.after_consume_before_prepare")
        state = lib.replay()
        groups, skipped = _partition_candidates(
            lib, state, doc["candidates"],
            own_dry_run_id=dry_run_id)
        if skipped:
            ev = _append_transition_fail(
                lib, dry_run_id, skipped, "revalidation",
                "candidate stale or blocked at execution")
            events.append(ev["event_id"])
            lib.rebuild_catalog()
    group_results = []
    transitioned = []
    for key in sorted(groups):
        plan, group_skipped, prepare_events = _prepare_group(
            lib, dry_run_id, key, groups[key])
        events.extend(prepare_events)
        skipped.extend(group_skipped)
        if plan is None:
            group_results.append({
                "from_tier": key[1], "to_tier": key[0],
                "entities": [c["entity_id"] for c in groups[key]],
                "result": "failed",
                "reason": "no candidate survived prepare "
                          "revalidation"})
            continue
        try:
            _build_archive(lib, plan)
            FP.hit("transition.after_temp_complete_before_verification")
            try:
                _verify_built_archive(lib, plan)
            except ValueError as exc:
                if plan["to_tier"] != "Warm" or \
                        "compression ratio" not in str(exc):
                    raise
                _build_archive(lib, plan, stored=True)
                _verify_built_archive(lib, plan)
            FP.hit("transition.after_verification_before_publication")
        except (ValueError, OSError) as exc:
            reason = f"archive build/verification failed: {exc}"
            events.extend(_fail_plan(lib, plan, "build", reason))
            group_results.append({
                "from_tier": key[1], "to_tier": key[0],
                "entities": [c["entity_id"]
                             for c in plan["candidates"]],
                "prepare_event_id": plan["prepare_event_id"],
                "result": "failed", "reason": reason})
            continue
        group, group_events = _publish_commit_remove(lib, plan, doc)
        events.extend(group_events)
        group_results.append(group)
        if group["result"] in ("completed", "partial") and \
                group.get("commit_event_id"):
            transitioned.extend(group["entities"])
    risks = []
    for item in skipped:
        risks.append(f"skipped {item['entity_id']}: "
                     f"{item['reason']}")
    for group in group_results:
        if group["result"] != "completed":
            risks.append(
                f"group {group['from_tier']}->{group['to_tier']} "
                f"{group['result']}: {group.get('reason', '')}")
    if group_results and all(
            g["result"] == "completed" for g in group_results) \
            and not skipped:
        result = "completed"
    elif transitioned:
        result = "partial"
    else:
        result = "blocked"
    return envelope(
        result, "execute", events=events, entities=transitioned,
        risks=risks,
        next_action=("recover transitions"
                     if any(g["result"] == "partial"
                            for g in group_results)
                     else "dry-run create" if result == "blocked"
                     else None),
        **{"dry_run_id": dry_run_id, "consumed": True,
           "approved_by": args.approved_by,
           "groups": group_results, "skipped": skipped})


def cmd_reheat(lib, args):
    """C7 reheat: restore one archived member to the managed
    zone. Its own authorization object: confirmation flags name
    the entity and the approver; no dry-run is involved and no
    deletion approval ever carries across it. The bundle
    checksum is verified against the transition commit, every
    member header is validated before extraction, only the
    requested member is staged, and the destination is the
    original path only if inside the zone and unoccupied --
    occupied means stop and ask, never overwrite, never
    auto-rename."""
    missing = [name for name, value in (
        ("--confirm-entity", args.confirm_entity),
        ("--approved-by", args.approved_by)) if not value]
    if missing:
        raise CliBlocked(
            ["reheat requires explicit confirmation naming the "
             "entity and the approver; missing: "
             + ", ".join(missing)],
            next_action="reheat")
    if args.confirm_entity != args.entity_id:
        raise CliBlocked(
            ["--confirm-entity does not name the entity being "
             "reheated"])

    def body(lib, state):
        rec = state["records"].get(args.entity_id)
        if rec is None:
            raise CliBlocked(
                [f"unknown entity: {args.entity_id}"])
        archive = rec.get("archive_path")
        if not archive:
            raise CliBlocked(
                [f"{args.entity_id}: not archived (tier "
                 f"{rec.get('tier')}); nothing to reheat"])
        if not os.path.isfile(archive):
            raise CliBlocked(
                [f"{args.entity_id}: archive missing: {archive}"])
        commit, _item = _latest_commit_item(lib, args.entity_id)
        if commit is None or \
                commit.get("archive_path") != archive:
            raise CliBlocked(
                [f"{args.entity_id}: no transition commit "
                 "records this archive, so the bundle checksum "
                 "cannot be verified; reheat refused "
                 "fail-closed"])
        bundle_sha, done = _streaming_hash(archive,
                                           _hash_budget(lib))
        if not done or bundle_sha != commit.get("archive_sha256"):
            raise CliBlocked(
                [f"{args.entity_id}: bundle checksum does not "
                 "verify against the transition commit; reheat "
                 "refused"])
        try:
            manifest, kind, members = _read_manifest(lib, archive)
        except (ValueError, OSError) as exc:
            raise CliBlocked(
                [f"{args.entity_id}: archive refused: {exc}"])
        entry = next(
            (e for e in manifest["entries"]
             if e.get("entity_id") == args.entity_id), None)
        if entry is None:
            raise CliBlocked(
                [f"{args.entity_id}: archive manifest has no "
                 "entry for this entity"])
        member = next(
            (m for m in members
             if m["name"] == entry.get("archive_member")), None)
        if member is None:
            raise CliBlocked(
                [f"{args.entity_id}: archive member "
                 f"{entry.get('archive_member')} missing"])
        if entry.get("sha256") != rec.get("sha256"):
            raise CliBlocked(
                [f"{args.entity_id}: manifest checksum differs "
                 "from the catalog record; reheat refused"])
        zone = _managed_zone(lib)
        overridden = args.destination is not None
        dest = os.path.abspath(args.destination) if overridden \
            else entry["original_path"]
        if not _inside(dest, zone):
            raise CliBlocked(
                [f"reheat destination {dest} is outside the "
                 "managed zone; refused"])
        if not os.path.isdir(os.path.dirname(dest)):
            raise CliBlocked(
                [f"reheat destination directory does not exist: "
                 f"{os.path.dirname(dest)}; supply --destination "
                 "inside an existing zone directory"],
                next_action="reheat")
        risks = []
        if os.path.exists(dest):
            # Crash-completion exit: a previous reheat moved the
            # file and died before its append (matrix C7
            # reheat.after_move_before_append). Byte-identical
            # occupation by exactly the manifest bytes completes
            # the append; anything else is a collision stop.
            sha, done = _streaming_hash(dest, _hash_budget(lib)) \
                if os.path.isfile(dest) else (None, False)
            if not done or sha != entry["sha256"]:
                raise CliBlocked(
                    [f"reheat destination occupied: {dest}; "
                     "stop and ask for a destination -- never "
                     "overwrite, never auto-rename"],
                    next_action="reheat")
            risks.append(
                "recovered_crashed_reheat: destination already "
                "holds the exact manifest bytes with no reheat "
                "event; completing the append only")
        else:
            # Orphan staging dirs can only belong to a crashed
            # reheat: L1 is held, so no live reheat owns one.
            for name in os.listdir(zone):
                if name.startswith(".artifact-lorekeeper-staging-"):
                    stale = os.path.join(zone, name)
                    if os.path.isdir(stale) \
                            and not os.path.islink(stale):
                        shutil.rmtree(stale, ignore_errors=True)
            staging = _fresh_dir(
                zone, ".artifact-lorekeeper-staging-")
            try:
                staged = os.path.join(staging, "member.bin")
                with open(staged, "wb") as sink:
                    size, sha = _stream_member(
                        lib, archive, kind, member, sink,
                        fp_during="reheat.during_staging_extract")
                    sink.flush()
                    os.fsync(sink.fileno())
                if size != entry["size"] or \
                        sha != entry["sha256"]:
                    raise CliBlocked(
                        [f"{args.entity_id}: staged member "
                         "checksum differs from the manifest; "
                         "reheat refused"])
                if os.path.exists(dest):
                    raise CliBlocked(
                        [f"reheat destination occupied: {dest}; "
                         "stop and ask for a destination"],
                        next_action="reheat")
                try:
                    os.rename(staged, dest)
                except OSError as exc:
                    raise CliBlocked(
                        [f"reheat move failed ({exc}); staging "
                         "cleaned, bundle untouched"])
                _fsync_parent(dest)
            finally:
                shutil.rmtree(staging, ignore_errors=True)
            FP.hit("reheat.after_move_before_append")
        ev = lib._append_unlocked(
            "reheat", args.entity_id,
            {"from_tier": commit.get("to_tier", rec["tier"]),
             "archive_path": archive,
             "restored_path": dest, "sha256": entry["sha256"],
             "destination_overridden": overridden})
        return {"events": [ev["event_id"]],
                "entities": [args.entity_id],
                "risks": risks,
                "extra": {"entity": {"entity_id": args.entity_id},
                          "restored_path": dest,
                          "destination_overridden": overridden,
                          "approved_by": args.approved_by}}

    return transact(lib, "reheat", body, gate="catalog")


# ---------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------

def build_parser():
    p = argparse.ArgumentParser(
        prog=CLI_NAME,
        description="Artifact Lorekeeper v2 CLI (Release A+B+C). "
                    "Every command prints one JSON envelope.")
    p.add_argument("--home", default=None,
                   help="library home (default: "
                        "$ARTIFACT_LOREKEEPER_HOME or "
                        "~/artifact-lorekeeper)")
    p.add_argument("--author", default=os.environ.get(
        "ARTIFACT_LOREKEEPER_AUTHOR", "artifact-lorekeeper-cli"))
    sub = p.add_subparsers(dest="command", required=True)

    sp = sub.add_parser("init")
    sp.add_argument("--zone", required=True)

    sp = sub.add_parser("policy")
    psub = sp.add_subparsers(dest="policy_command", required=True)
    sp2 = psub.add_parser("approve")
    sp2.add_argument("--approved-by", default="user")

    sub.add_parser("status")
    sub.add_parser("doctor")

    sp = sub.add_parser("writer")
    psub = sp.add_subparsers(dest="writer_command", required=True)
    psub.add_parser("preflight")
    sp2 = psub.add_parser("migrate")
    sp2.add_argument("--reason", default=None)

    sp = sub.add_parser("sweep")
    sp.add_argument("--stability-interval", type=float, default=None)

    sp = sub.add_parser("artifact")
    asub = sp.add_subparsers(dest="artifact_command", required=True)
    sp2 = asub.add_parser("register")
    sp2.add_argument("path")
    sp2.add_argument("--summary", required=True)
    sp2.add_argument("--summary-evidence",
                     choices=["content_read", "filename_inferred",
                              "user_stated"], required=True)
    sp2.add_argument("--entity-id", default=None)
    sp2.add_argument("--refs", action="append", default=None)
    sp2 = asub.add_parser("update")
    sp2.add_argument("entity_id")
    sp2.add_argument("--new-path", default=None)
    sp2.add_argument("--summary", default=None)
    sp2.add_argument("--summary-evidence",
                     choices=["content_read", "filename_inferred",
                              "user_stated"], default="content_read")
    sp2 = asub.add_parser("access")
    sp2.add_argument("entity_id")
    sp2.add_argument("--reason", choices=["user_read", "agent_read"],
                     default="agent_read")
    for name in ("pin", "unpin"):
        sp2 = asub.add_parser(name)
        sp2.add_argument("entity_id")
        sp2.add_argument("--reason", default="operator")
    sp2 = asub.add_parser("refs", aliases=["refs-update"])
    sp2.add_argument("entity_id")
    sp2.add_argument("--add", action="append", default=None)
    sp2.add_argument("--remove", action="append", default=None)
    sp2 = asub.add_parser("checksum-backfill")
    sp2.add_argument("entity_id")

    sp = sub.add_parser("project")
    psub = sp.add_subparsers(dest="project_command", required=True)
    sp2 = psub.add_parser("register")
    sp2.add_argument("root")
    sp2.add_argument("--name", default=None)
    sp2.add_argument("--scan-permission",
                     choices=["allowed", "ask_each_time"],
                     default="ask_each_time")
    sp2.add_argument("--stack", default=None,
                     help="JSON array of stack items")
    sp2.add_argument("--features", default=None,
                     help="JSON array of feature entries")
    sp2.add_argument("--entity-id", default=None)
    sp2.add_argument("--non-git-acknowledged", action="store_true")
    sp2 = psub.add_parser("card-update")
    sp2.add_argument("entity_id")
    sp2.add_argument("--name", default=None)
    sp2.add_argument("--git-protected", choices=["true", "false"],
                     default=None)
    sp2.add_argument("--scan-permission",
                     choices=["allowed", "ask_each_time"], default=None)
    sp2.add_argument("--stack", default=None,
                     help="JSON array replacing the stack")
    sp2.add_argument("--root-replace", default=None)
    sp2 = psub.add_parser("feature-upsert")
    sp2.add_argument("entity_id")
    sp2.add_argument("--features", required=True,
                     help="JSON array of feature entries")
    sp2 = psub.add_parser("close")
    sp2.add_argument("entity_id")
    sp2.add_argument("--paths", default=None,
                     help="comma-separated inspected paths")
    sp2.add_argument("--files-checked", type=int, required=True)
    psub.add_parser("reproject")

    sub.add_parser("audit")

    sp = sub.add_parser("suspect")
    ssub = sp.add_subparsers(dest="suspect_command", required=True)
    sp2 = ssub.add_parser("clear")
    sp2.add_argument("entity_id")
    sp2.add_argument("--resolution-reason", default=None)
    sp2.add_argument("--approved-by", default=None)
    sp2.add_argument("--expected-sha256", default=None)
    sp2.add_argument("--accept-new-baseline", action="store_true",
                     help="explicitly bless verified bytes that "
                          "differ from the pre-suspect baseline")

    sp = sub.add_parser("repair")
    rsub = sp.add_subparsers(dest="repair_command", required=True)
    sp2 = rsub.add_parser("supersede")
    sp2.add_argument("entity_id")
    sp2.add_argument("--supersedes-event-id", default=None)
    sp2.add_argument("--corrected-payload", default=None,
                     help="JSON object: the complete replacement "
                          "payload")

    sp = sub.add_parser("recover")
    rcsub = sp.add_subparsers(dest="recover_command", required=True)
    rcsub.add_parser("transitions")

    sp = sub.add_parser("search")
    sp.add_argument("query", nargs="?", default="")
    sp.add_argument("--capability", action="append", default=None)
    sp.add_argument("--pattern", action="append", default=None)
    sp.add_argument("--expansion-author", default=None)

    sp = sub.add_parser("dry-run")
    drsub = sp.add_subparsers(dest="dry_run_command", required=True)
    sp2 = drsub.add_parser("create")
    sp2.add_argument("--action", choices=["warm", "cold"],
                     required=True)
    sp2.add_argument("entity_ids", nargs="+")

    sp = sub.add_parser("execute")
    sp.add_argument("--dry-run", required=True)
    sp.add_argument("--confirm-dry-run", default=None)
    sp.add_argument("--approved-by", default=None)

    sp = sub.add_parser("reheat")
    sp.add_argument("entity_id")
    sp.add_argument("--destination", default=None)
    sp.add_argument("--confirm-entity", default=None)
    sp.add_argument("--approved-by", default=None)

    sub.add_parser("rebuild")
    sp = sub.add_parser("manifest")
    msub = sp.add_subparsers(dest="manifest_command", required=False)
    msub.add_parser("generate")
    return p


def dispatch(lib, args):
    cmd = args.command
    if cmd == "init":
        return cmd_init(lib, args)
    if cmd == "policy":
        return cmd_policy_approve(lib, args)
    if cmd == "status":
        return cmd_status(lib, args)
    if cmd == "doctor":
        return cmd_doctor(lib, args)
    if cmd == "writer":
        if args.writer_command == "migrate":
            return cmd_writer_migrate(lib, args)
        return cmd_writer_preflight(lib, args)
    if cmd == "sweep":
        return cmd_sweep(lib, args)
    if cmd == "artifact":
        sub = args.artifact_command
        if sub == "register":
            return cmd_artifact_register(lib, args)
        if sub == "update":
            return cmd_artifact_update(lib, args)
        if sub == "access":
            return cmd_artifact_access(lib, args)
        if sub == "pin":
            return cmd_artifact_pin(lib, args, unpin=False)
        if sub == "unpin":
            return cmd_artifact_pin(lib, args, unpin=True)
        if sub in ("refs", "refs-update"):
            return cmd_artifact_refs(lib, args)
        if sub == "checksum-backfill":
            return cmd_checksum_backfill(lib, args)
    if cmd == "project":
        sub = args.project_command
        if sub == "register":
            return cmd_project_register(lib, args)
        if sub == "card-update":
            return cmd_project_card_update(lib, args)
        if sub == "feature-upsert":
            return cmd_project_feature_upsert(lib, args)
        if sub == "close":
            return cmd_project_close(lib, args)
        if sub == "reproject":
            return cmd_project_reproject(lib, args)
    if cmd == "audit":
        return cmd_audit(lib, args)
    if cmd == "suspect":
        return cmd_suspect_clear(lib, args)
    if cmd == "repair":
        return cmd_repair_supersede(lib, args)
    if cmd == "recover":
        return cmd_recover_transitions(lib, args)
    if cmd == "dry-run":
        return cmd_dry_run_create(lib, args)
    if cmd == "execute":
        return cmd_execute(lib, args)
    if cmd == "reheat":
        return cmd_reheat(lib, args)
    if cmd == "search":
        return cmd_search(lib, args)
    if cmd == "rebuild":
        return cmd_rebuild(lib, args)
    if cmd == "manifest":
        return cmd_manifest(lib, args)
    raise CliBlocked([f"unknown command: {cmd}"])


def main(argv=None):
    args = build_parser().parse_args(argv)
    home = args.home or os.environ.get("ARTIFACT_LOREKEEPER_HOME") \
        or os.path.join(os.path.expanduser("~"), "artifact-lorekeeper")
    # The core's fixed RNG seed is a conformance-test feature
    # (deterministic fixtures); a product process must seed from OS
    # entropy, or event IDs and lock IDs repeat identically across
    # processes and same-second appends collide as duplicates.
    lib = Library(home, author=args.author,
                  seed=int.from_bytes(os.urandom(16), "big"))
    try:
        env = dispatch(lib, args)
        code = 2 if env["result"] == "blocked" else 0
    except CliBlocked as exc:
        env = envelope("blocked", args.command, risks=exc.risks,
                       next_action=exc.next_action, **exc.extra)
        code = 2
    except BlockedError as exc:
        env = envelope("blocked", args.command, risks=[str(exc)],
                       next_action="doctor")
        code = 2
    except ValueError as exc:
        env = envelope("blocked", args.command,
                       risks=[f"validation refused the operation: "
                              f"{exc}"])
        code = 2
    except OSError as exc:
        env = envelope("blocked", args.command,
                       risks=[f"os_error: {exc}"])
        code = 1
    print(json.dumps(env, indent=2, sort_keys=True))
    return code


if __name__ == "__main__":
    sys.exit(main())
