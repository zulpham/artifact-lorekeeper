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

Release A scope (pk-000415 rows A1-A23) plus Release B audit and
repair (rows B1-B5: ``audit``, ``suspect clear``, ``repair
supersede``, ``recover transitions``, ``project reproject``),
Release C lifecycle Warm/Cold (rows C1-C7: ``dry-run create``,
``execute``, ``reheat``), and Release D Frozen/deletion (rows
D1-D4), plus the S3-compatible network Frozen remote target
(SigV4, standard library only; credentials from the environment
only, never from policy or journal). The formerly deferred rows A21 intake survey, A22 intake
wave, and A23 checkpoint write are implemented below; checkpoint
replay consumption is hardened in ``refimpl.core`` and falls
closed to full replay on any doubt. A6 writer migrate arrived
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

from .core import (EVENT_TYPE_SET, SUPPORTED_SCHEMA_VERSIONS, TIERS,
                   BlockedError, DEFAULT_POLICY, Library, atomic_write,
                   dump_compact, fsync_dir, iso, sha256_bytes,
                   sha256_file)
from . import failpoints as FP
from . import search as search_mod
from . import sweep as sweep_mod
from . import vocabulary as vocab_mod
from schemas import registry as R
from schemas import validate as V

CLI_NAME = "artifact-lorekeeper"
CLI_VERSION = "2.2.0"

# D11 capability table for this release stage (D6): Release A, B
# (audit/repair), C (warm/cold lifecycle) and D (frozen/deletion)
# capabilities are on; the D6 promotion ladder is complete. The
# policy preconditions still apply per operation: Frozen requires
# an enabled frozen_remote with a verifiable target, deletion
# requires deletion_enabled in the ACTIVE policy.
CAPABILITIES = {
    "catalog": True,
    "project_index": True,
    "audit": True,
    "warm_transition": True,
    "cold_transition": True,
    "frozen_transition": True,
    "deletion": True,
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


def _checkpoint_snapshot_problems(snap):
    """Why a checkpoint snapshot cannot serve as a replay start,
    mirroring ``Library._checkpoint_start``'s record checks. An
    artifact record without a valid ``origin`` is the load-bearing
    case: origin is recoverable only by full replay, so a snapshot
    carrying such a record (for example a dangling-supersede record
    with no create) can never be used."""
    if not isinstance(snap, dict) \
            or not isinstance(snap.get("records"), dict):
        return ["snapshot is not an object with a records object"]
    problems = []
    for eid, rec in sorted(snap["records"].items()):
        if not isinstance(eid, str) or not isinstance(rec, dict):
            problems.append(f"snapshot record {eid!r} is malformed")
            continue
        if rec.get("entity_id") != eid:
            problems.append(
                f"snapshot record {eid} carries entity_id "
                f"{rec.get('entity_id')!r}")
        if rec.get("kind") not in ("artifact", "project"):
            problems.append(
                f"snapshot record {eid} has kind "
                f"{rec.get('kind')!r}")
        if rec.get("tier") not in TIERS:
            problems.append(
                f"snapshot record {eid} has tier "
                f"{rec.get('tier')!r}")
        if rec.get("kind") == "artifact" and rec.get("origin") not in (
                "born", "swept", "legacy"):
            problems.append(
                f"snapshot record {eid} lacks a valid origin "
                f"({rec.get('origin')!r}); origin is recoverable "
                "only by full replay")
        if "_legacy" in rec and not isinstance(rec["_legacy"], bool):
            problems.append(
                f"snapshot record {eid} has non-boolean _legacy")
        for key in ("_evaluated", "_activity_max"):
            if rec.get(key) is not None \
                    and not isinstance(rec.get(key), str):
                problems.append(
                    f"snapshot record {eid} has non-string {key}")
    return problems


def _parse_journal_lines(lib):
    """(line_number, raw, obj_or_None, parse_error) per journal
    line, mirroring core replay's parse."""
    parsed = []
    for idx, raw in enumerate(lib._read_journal_lines(), start=1):
        try:
            obj = json.loads(raw.decode("utf-8"))
            if not isinstance(obj, dict):
                obj, bad = None, True
            else:
                bad = False
        except (ValueError, UnicodeDecodeError):
            obj, bad = None, True
        parsed.append((idx, raw, obj, bad))
    return parsed


def _checkpoint_snapshot_rel_key(lib, snap_rel):
    """Library-relative key for a checkpoint snapshot_path, or
    None when it does not name a path inside the library home."""
    if not isinstance(snap_rel, str) or not snap_rel:
        return None
    path = snap_rel if os.path.isabs(snap_rel) else os.path.join(
        lib.home, snap_rel)
    rel = os.path.relpath(os.path.abspath(path),
                          os.path.abspath(lib.home))
    if rel == ".." or rel.startswith(".." + os.sep):
        return None
    return os.path.normpath(rel)


def _orphan_checkpoint_snapshots(lib, parsed):
    """backups/checkpoint-*.json files no checkpoint event
    references (the crash-after-snapshot orphan). Replay never
    uses them; doctor names them rather than leaving silent
    debris in backups/."""
    referenced = set()
    for _idx, _raw, obj, _bad in parsed:
        if not obj or obj.get("event_type") != "checkpoint":
            continue
        pay = obj.get("payload") or {}
        if isinstance(pay, dict) and set(pay) == {"sidecar"}:
            resolved, err = lib._resolve_sidecar(pay)
            pay = resolved if err is None else {}
        if isinstance(pay, dict):
            key = _checkpoint_snapshot_rel_key(
                lib, pay.get("snapshot_path"))
            if key:
                referenced.add(key)
    backups_dir = os.path.join(lib.home, "backups")
    orphans = []
    if os.path.isdir(backups_dir):
        for name in sorted(os.listdir(backups_dir)):
            if name.startswith("checkpoint-") \
                    and name.endswith(".json"):
                rel = os.path.join("backups", name)
                if os.path.normpath(rel) not in referenced:
                    orphans.append(rel)
    return orphans


def _checkpoint_usability_problems(lib, parsed, candidate):
    """Why replay cannot start from this checkpoint event,
    mirroring ``Library._checkpoint_start``: schema support,
    up_to line/event identity, support scan, supersede boundary,
    snapshot containment/checksum, and snapshot record usability
    (including origin presence). Empty means usable."""
    idx, _raw, obj, _bad = candidate
    problems = []
    if obj.get("schema_version") not in SUPPORTED_SCHEMA_VERSIONS:
        problems.append(
            f"checkpoint schema_version "
            f"{obj.get('schema_version')!r} is unsupported")
    unsupported_at = None
    for p_idx, _p_raw, p_obj, p_bad in parsed:
        if p_bad or p_obj is None:
            continue
        if p_obj.get("schema_version") \
                not in SUPPORTED_SCHEMA_VERSIONS \
                or p_obj.get("event_type") not in EVENT_TYPE_SET:
            unsupported_at = p_idx
            break
    if unsupported_at is not None and unsupported_at <= idx:
        problems.append(
            f"unsupported journal line {unsupported_at} is at or "
            "before the checkpoint; replay stops before it")
    if obj.get("entity_id") != "sys_journal":
        problems.append(
            f"checkpoint entity_id {obj.get('entity_id')!r} is "
            "not sys_journal")
    pay = obj.get("payload")
    if not isinstance(pay, dict) or set(pay) == {"sidecar"}:
        problems.append(
            "checkpoint payload is not a direct checkpoint object")
        return problems
    errors = V.validate_event(obj)
    if errors:
        problems.append(
            "checkpoint event is schema-invalid: "
            + "; ".join(str(e) for e in errors))
    up_to = pay.get("up_to_line_number")
    if not isinstance(up_to, int) or isinstance(up_to, bool) \
            or up_to < 1 or up_to >= idx or up_to > len(parsed):
        problems.append(
            f"up_to_line_number {up_to!r} does not name a journal "
            f"line before the checkpoint at line {idx}")
    else:
        line_obj = parsed[up_to - 1][2]
        if line_obj is None:
            problems.append(
                f"up_to_line_number {up_to} is a malformed journal "
                "line, so up_to_event_id "
                f"{pay.get('up_to_event_id')!r} cannot match it")
        elif line_obj.get("event_id") != pay.get("up_to_event_id"):
            problems.append(
                f"up_to_event_id {pay.get('up_to_event_id')!r} "
                f"does not match journal line {up_to} event "
                f"{line_obj.get('event_id')!r}")
        for p_idx, _p_raw, p_obj, _p_bad in parsed:
            if p_idx > up_to:
                break
            if p_obj is None:
                continue
            if p_obj.get("schema_version") \
                    not in SUPPORTED_SCHEMA_VERSIONS:
                problems.append(
                    f"covered journal line {p_idx} has unsupported "
                    "schema_version")
                break
            if p_obj.get("event_type") not in EVENT_TYPE_SET:
                problems.append(
                    f"covered journal line {p_idx} has unknown "
                    f"event_type {p_obj.get('event_type')!r}")
                break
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
            target_line = line_of.get(
                spay.get("supersedes_event_id"))
            if target_line is not None \
                    and (p_idx <= up_to) != (target_line <= up_to):
                problems.append(
                    f"supersede at journal line {p_idx} crosses "
                    "the checkpoint boundary")
                break
    snap_rel = pay.get("snapshot_path") or ""
    snap_path = os.path.join(lib.home, snap_rel) \
        if isinstance(snap_rel, str) else lib.home
    if not isinstance(snap_rel, str) or os.path.isabs(snap_rel) \
            or not _inside(snap_path, lib.home):
        problems.append("snapshot path escapes the library home")
    elif os.path.islink(snap_path) or not os.path.isfile(snap_path):
        problems.append("snapshot file missing")
    elif sha256_file(snap_path) != pay.get("catalog_sha256"):
        problems.append("snapshot checksum mismatch")
    else:
        try:
            with open(snap_path, "rb") as fh:
                snap = json.loads(fh.read().decode("utf-8"))
        except (OSError, ValueError, UnicodeDecodeError) as exc:
            problems.append(f"snapshot is unparseable: {exc}")
        else:
            problems.extend(_checkpoint_snapshot_problems(snap))
    return problems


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

    debt = _frozen_backup_debt(lib)
    check("frozen_backup",
          "violation" if debt else "ok",
          "every Frozen commit has its complete backup "
          "snapshot (journal and catalog halves)"
          if not debt else
          "Frozen commit without complete backup snapshot "
          "(both journal and catalog halves required; "
          "partial coverage is debt) "
          "(BLOCKED_REQUIRES_OPERATOR): "
          + "; ".join(_frozen_backup_debt_detail(lib))
          + "; new Frozen work is blocked until the operator "
            "completes the snapshot explicitly",
          classification="BLOCKED_REQUIRES_OPERATOR" if debt
          else None,
          safe_operations=["status", "doctor", "search",
                           "backup complete"],
          recovery="backup complete" if debt else None)

    # frozen_remote configuration sanity, local evidence
    # only: doctor never phones home, so an S3 target is
    # checked for grammar, endpoint/region configuration,
    # and credential PRESENCE (names only, never values),
    # not reachability.
    try:
        remote_cfg = lib.policy().get("frozen_remote")
    except (OSError, ValueError):
        remote_cfg = None
    if not isinstance(remote_cfg, dict) \
            or remote_cfg.get("enabled") is not True:
        check("frozen_remote", "ok",
              "frozen_remote not enabled in policy; no "
              "remote destination configured")
    else:
        try:
            desc = _frozen_remote_target(
                lib, require_credentials=False)
        except CliBlocked as exc:
            check("frozen_remote", "violation",
                  "frozen_remote enabled but misconfigured: "
                  + "; ".join(exc.risks),
                  classification="BLOCKED_REQUIRES_OPERATOR",
                  safe_operations=["status", "doctor",
                                   "search"],
                  recovery="fix frozen_remote policy or "
                           "S3 environment configuration")
        else:
            if desc["kind"] == "s3" \
                    and _s3_credentials() is None:
                check("frozen_remote", "violation",
                      "frozen_remote S3 target configured "
                      f"(s3://{desc['bucket']}/"
                      f"{desc['prefix']}) but "
                      "AWS_ACCESS_KEY_ID / "
                      "AWS_SECRET_ACCESS_KEY are not in the "
                      "environment; Frozen work will refuse "
                      "before consumption (doctor made no "
                      "network call)",
                      classification=
                      "BLOCKED_REQUIRES_OPERATOR",
                      safe_operations=["status", "doctor",
                                       "search"],
                      recovery="set S3 credentials in the "
                               "environment")
            elif desc["kind"] == "s3":
                check("frozen_remote", "ok",
                      "frozen_remote S3 target configured "
                      f"(s3://{desc['bucket']}/"
                      f"{desc['prefix']}, endpoint "
                      f"{desc['endpoint']}, region "
                      f"{desc['region']}); credentials "
                      "present in environment; doctor made "
                      "no network call and reachability is "
                      "not verified here")
            else:
                check("frozen_remote", "ok",
                      "frozen_remote local-directory target "
                      f"configured ({desc['dir']})")

    journal_events = _journal_events(lib)
    pending_del = _pending_deletions(lib, journal_events,
                                     state)
    pending_detail = []
    for entry in pending_del:
        note = ("removed path verified absent, tombstone "
                "pending" if entry["absent"] else
                "file present, deletion did not happen")
        pending_detail.append(
            f"{entry['candidate']['entity_id']} ({note})")
    check("deletion_recovery",
          "violation" if pending_del else "ok",
          "no consumed deletion dry-run is left unclosed"
          if not pending_del else
          "consumed deletion dry-run candidates without "
          "tombstone or closing fail: "
          + ", ".join(pending_detail),
          classification="RECOVERABLE_AUTOMATICALLY"
          if pending_del else None,
          entities=[p["candidate"]["entity_id"]
                    for p in pending_del],
          recovery="recover transitions" if pending_del
          else None)

    outstanding_backlog = sweep_mod._outstanding_backlogs(
        sweep_mod._effective_events(lib))
    check("intake_backlog",
          "violation" if outstanding_backlog else "ok",
          "no outstanding intake backlog"
          if not outstanding_backlog else
          "outstanding intake backlog (files are intake's, "
          "deferred from the sweep): "
          + ", ".join(
              f"{root}: {pay['unprocessed_count']} recorded "
              f"unprocessed ({pay.get('reason')})"
              for root, pay in sorted(outstanding_backlog.items())),
          classification="RECOVERABLE_AUTOMATICALLY"
          if outstanding_backlog else None,
          safe_operations=["status", "doctor", "intake survey",
                           "intake wave"],
          recovery="intake wave" if outstanding_backlog else None)

    parsed_journal = _parse_journal_lines(lib)
    checkpoint_candidates = [
        entry for entry in parsed_journal
        if entry[2] and entry[2].get("event_type") == "checkpoint"]
    orphan_snapshots = _orphan_checkpoint_snapshots(
        lib, parsed_journal)
    cp_problems = []
    cp_detail = "no checkpoint recorded; replay reads the full journal"
    if checkpoint_candidates:
        last_cp = checkpoint_candidates[-1]
        cp_pay = last_cp[2].get("payload") or {}
        if isinstance(cp_pay, dict) and set(cp_pay) == {"sidecar"}:
            resolved, err = lib._resolve_sidecar(cp_pay)
            cp_pay = resolved if err is None else {}
        cp_problems = _checkpoint_usability_problems(
            lib, parsed_journal, last_cp)
        if not cp_problems and not state["checkpoint_used"]:
            # Belt and braces: doctor must never call a checkpoint
            # usable when replay itself did not start from it.
            cp_problems.append(
                "replay does not start from the latest checkpoint")
        cp_detail = (
            f"latest checkpoint covers journal through line "
            f"{cp_pay.get('up_to_line_number') if isinstance(cp_pay, dict) else None}; "
            + ("snapshot present, checksum-verified and usable "
               "(replay may start from it; any doubt falls "
               "closed to full replay)"
               if not cp_problems else
               "checkpoint unusable: "
               + "; ".join(cp_problems)
               + "; replay falls closed to the full journal"))
    if orphan_snapshots:
        cp_problems = cp_problems + [
            "orphan checkpoint snapshot(s) unreferenced by any "
            "checkpoint event: " + ", ".join(orphan_snapshots)]
        cp_detail += (
            "; orphan checkpoint snapshot(s) unreferenced by any "
            "checkpoint event: " + ", ".join(orphan_snapshots)
            + " (replay never uses them; remove only after "
              "verifying they are crash debris)")
    check("checkpoint",
          "violation" if cp_problems else "ok",
          cp_detail,
          classification="RECOVERABLE_AUTOMATICALLY"
          if cp_problems else None,
          safe_operations=["status", "doctor", "rebuild"],
          recovery="checkpoint write" if checkpoint_candidates
          and cp_problems else None)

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
    the next run.

    Release D extensions: a Frozen commit whose backup snapshot
    is missing is BLOCKED_REQUIRES_OPERATOR -- recovery does not
    complete its source removal before the operator completes
    the snapshot explicitly (backup complete), and never
    completes the snapshot itself. An unpaired Frozen prepare
    may leave an uploaded remote object; recovery names it as
    an orphan risk and does not delete remote bytes it cannot
    journal. Consumed deletion dry-runs left unclosed by a
    crash are closed here: removed path verified absent with
    the governing event unchanged appends the tombstone; file
    still present means the deletion did not happen and a
    recovery transition_fail closes it; absent with a changed
    governing event is an operator conflict, never a guessed
    tombstone."""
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
        backup_debt = set(_frozen_backup_debt(lib, events))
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
            final_named = pay.get("final_archive_path") or ""
            if _inside(final_named,
                       os.path.join(lib.home, "frozen")):
                try:
                    desc = _frozen_remote_target(
                        lib, require_credentials=False)
                except CliBlocked:
                    desc = None
                if desc is not None \
                        and desc["kind"] == "local":
                    remote_object = os.path.join(
                        desc["dir"],
                        os.path.basename(final_named))
                    if os.path.exists(remote_object):
                        risks.append(
                            "orphan remote object from an "
                            "unpaired Frozen prepare: "
                            + remote_object
                            + "; recovery does not delete "
                              "remote bytes it cannot journal")
                elif desc is not None:
                    key = (desc["prefix"] + "/"
                           + os.path.basename(final_named)
                           if desc["prefix"] else
                           os.path.basename(final_named))
                    uri = f"s3://{desc['bucket']}/{key}"
                    present = None
                    if _s3_credentials() is not None:
                        try:
                            present = _s3_head(desc, key)
                        except ValueError:
                            present = None
                    if present:
                        risks.append(
                            "orphan remote object from an "
                            "unpaired Frozen prepare: " + uri
                            + "; recovery does not delete "
                              "remote bytes it cannot journal")
                    elif present is None:
                        risks.append(
                            "possible orphan remote object "
                            "from an unpaired Frozen prepare "
                            "at " + uri + " (absence could "
                            "not be verified: no credentials "
                            "or the remote check failed); "
                            "recovery does not delete remote "
                            "bytes it cannot journal")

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
            if pay.get("to_tier") == "Frozen" \
                    and drid in backup_debt:
                for it in pending:
                    conflicts.append({
                        "entity_id": it["entity_id"],
                        "dry_run_id": drid,
                        "reason": (
                            "Frozen commit has no complete "
                            "backup snapshot (journal and "
                            "catalog halves; partial coverage "
                            "is debt); source removal is not "
                            "completed before the operator "
                            "completes the snapshot explicitly "
                            "(backup complete)"),
                        "classification":
                            "BLOCKED_REQUIRES_OPERATOR"})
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

        for entry in _pending_deletions(lib, events, state):
            cand = entry["candidate"]
            eid = cand["entity_id"]
            drid = entry["dry_run_id"]
            if entry["absent"] and entry["governing_match"]:
                ev2 = lib._append_unlocked(
                    "tombstone", eid,
                    {"reason": "recovery: deletion dry-run "
                               "consumed and removed path "
                               "verified absent; completing "
                               "the tombstone after a crash",
                     "dry_run_id": drid,
                     "removed_path": cand["path"]})
                appended.append(ev2["event_id"])
                recovered.append({
                    "entity_id": eid,
                    "intermediate_state":
                        "deletion_without_tombstone",
                    "classification": "RECOVERABLE_AUTOMATICALLY"})
            elif not entry["absent"]:
                ev2 = _append_transition_fail(
                    lib, drid,
                    [{"entity_id": eid,
                      "reason": "deletion did not happen; the "
                                "file is still present and the "
                                "dry-run is consumed"}],
                    "recovery",
                    "deletion did not happen; file present")
                appended.append(ev2["event_id"])
                recovered.append({
                    "entity_id": eid,
                    "intermediate_state":
                        "deletion_not_performed",
                    "classification": "RECOVERABLE_AUTOMATICALLY"})
            else:
                conflicts.append({
                    "entity_id": eid,
                    "dry_run_id": drid,
                    "reason": (
                        "deletion candidate path is absent but "
                        "the governing event changed since the "
                        "dry-run; refusing to guess a tombstone"),
                    "classification":
                        "BLOCKED_REQUIRES_OPERATOR"})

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
ACTION_TIER = {"warm": "Warm", "cold": "Cold", "frozen": "Frozen"}
TIER_GATE = {"Warm": "warm_transition", "Cold": "cold_transition",
             "Frozen": "frozen_transition"}
# Dry-run proposed_action -> D11 capability gate. Transition
# actions name their target tier; deletion is its own action with
# its own dry-run object (pk-000415 row D3).
ACTION_GATE = {**TIER_GATE, "delete": "deletion"}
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


def _relation_brake_blocker(state, entity_id, target_tier,
                            exclude_ids=()):
    """Relation brake (SKILL.md): B may not sit more than one
    tier cooler than its hottest direct-or-transitive referrer;
    a pinned referrer counts as Hot. Unknown, suspect, or
    temperature-inferred referrers block execution (they may be
    listed). The candidate itself is excluded: the brake is
    about other files depending on it.

    Deletion (target_tier "Deleted", Release D reading): any
    live referrer outside the deletion group blocks -- deletion
    is cooling without limit, and SKILL.md requires no
    unresolved relation brake. Referrers inside the group are
    traversed through (their own referrers still count) but do
    not themselves block."""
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
        if ref in exclude_ids:
            stack.extend(incoming.get(ref, []))
            continue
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
    if target_tier == "Deleted":
        if hottest is not None:
            return "relation_brake"
    elif hottest is not None and \
            TIER_ORDER[target_tier] > TIER_ORDER[hottest] + 1:
        return "relation_brake"
    return None


def _candidate_blockers(lib, state, rec, target_tier, group_ids,
                        own_dry_run_id=None, allow_shared=False):
    """The C1 blocker set, recomputed identically at execute
    partition, prepare, and C5 revalidation. Listing a candidate
    with blockers is always allowed; executing one never is.

    Frozen (Release D): the candidate must be a Cold entity whose
    source is the catalog archive_path inside cold/. A shared
    Cold bundle is NOT a blocker for Frozen (allow_shared): the
    eligible members are repackaged into a dedicated archive by
    the C4 build, which only ever packs group members, and the
    shared bundle is retained intact at source removal when
    sharers remain outside the group (SKILL.md shared-archive
    rule)."""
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
        if target_tier == "Frozen" and not archive:
            blockers.append("not_cold_archived")
        elif archive:
            tier = rec.get("tier")
            if tier == target_tier:
                blockers.append("already_at_target_tier")
            elif TIER_ORDER.get(tier, 0) > TIER_ORDER[target_tier]:
                blockers.append("past_target_tier")
            if target_tier == "Frozen":
                if tier not in ("Cold", "Frozen"):
                    blockers.append("not_cold")
                if tier == "Cold" and not _inside(
                        archive, os.path.join(lib.home, "cold")):
                    blockers.append("archive_not_in_cold")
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
            if sharers - set(group_ids) and not allow_shared:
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
            lib, state, rec, target_tier, group_ids,
            allow_shared=(target_tier == "Frozen")),
    }


# ---------------- Release D: deletion candidates, frozen remote --
#
# Remote target semantics: policy frozen_remote.target names
# either a LOCAL DIRECTORY (plain absolute path or file:// URI
# naming an existing directory outside the library home and
# managed zone; upload under a temp name, checksum-verified by
# re-reading, published by atomic link) or an S3-COMPATIBLE
# network target s3://<bucket>/<prefix...> (gaffer decision
# 2026-12-17: S3-compatible only, SigV4 implemented with the
# standard library; no other network protocol is invented and
# any other scheme is blocked named as unsupported). S3
# credentials come ONLY from the environment
# (AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY / optional
# AWS_SESSION_TOKEN); they are never read from policy, never
# journaled, and never appear in envelopes, reports, or error
# messages. The endpoint comes from
# ARTIFACT_LOREKEEPER_S3_ENDPOINT (default the AWS endpoint for
# the region; custom endpoints -- R2, B2, MinIO, Tigris -- use
# path-style addressing, the default AWS endpoint uses
# virtual-hosted-style). Region comes from
# ARTIFACT_LOREKEEPER_S3_REGION, else AWS_REGION, else
# AWS_DEFAULT_REGION, else us-east-1 (the AWS default; with a
# custom endpoint the region only scopes the signature, and
# operators whose provider wants another scope -- R2 "auto",
# for example -- set it explicitly). A plain http:// endpoint
# is refused unless loopback: credentials and archive bytes do
# not travel in plaintext. An existing remote object is never
# overwritten on either target kind, and the CLI never deletes
# remote objects.

def _remote_object_path(uri):
    """Local path named by a remote_uri, or None when the URI
    is not a local file:// URI whose absence can be verified."""
    if not uri or not isinstance(uri, str) \
            or not uri.startswith("file://"):
        return None
    from urllib.parse import unquote, urlparse
    parsed = urlparse(uri)
    if parsed.netloc not in ("", "localhost"):
        return None
    return unquote(parsed.path)



# ---------------- S3-compatible Frozen remote ----------------
#
# Single attempt per request, bounded socket timeouts, no
# silent retry: a failed upload is a named transition_fail and
# the operator retries under a new dry-run (the approval was
# consumed; that is stated, never hidden). The signed payload
# hash is always the actual sha256 of the body (the empty-body
# hash for GET/HEAD), never UNSIGNED-PAYLOAD. Redirects are
# refused outright: a signed request is never re-sent to
# another origin. Provider error bodies are untrusted input:
# only allowlisted error codes are quoted, and credential
# values are redacted from provider-influenced text. Error
# messages name the bucket/key, HTTP status, and the provider
# error code; they never carry credentials, signatures, or
# signed URLs (auth travels in headers, not the URL). The
# endpoint grammar is validated fail-closed in
# _s3_descriptor, before consumption, and network-layer
# exceptions (including http.client.HTTPException and
# UnicodeError) are wrapped into named ValueErrors.

_S3_TIMEOUT = 30        # seconds per socket operation, PUT/GET
_S3_HEAD_TIMEOUT = 10   # absence proofs run under locks
_S3_EMPTY_SHA256 = (
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b"
    "7852b855")


class _S3HttpError(ValueError):
    """An S3 HTTP failure with its status, for callers that
    must distinguish 404/412 from other failures. The message
    is credential-free by construction."""

    def __init__(self, message, status):
        super().__init__(message)
        self.status = status


def _s3_parse_target(target):
    """Parse s3://<bucket>/<prefix...> fail-closed. Returns
    (bucket, prefix) with prefix "" or slash-joined segments
    without leading/trailing slash. Raises CliBlocked."""
    rest = target[len("s3://"):]
    if not rest or "?" in rest or "#" in rest or "\\" in rest:
        raise CliBlocked(
            [f"frozen_remote.target {target!r} is not a valid "
             "s3://<bucket>/<prefix> target; query, fragment, "
             "and backslash forms are refused"])
    bucket, _sep, prefix = rest.partition("/")
    import re
    if not re.fullmatch(
            r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", bucket) \
            or ".." in bucket or ".-" in bucket \
            or "-." in bucket \
            or re.fullmatch(r"\d+\.\d+\.\d+\.\d+", bucket):
        raise CliBlocked(
            [f"frozen_remote.target bucket {bucket!r} is not "
             "a valid S3 bucket name (3-63 chars, lowercase "
             "letters, digits, hyphens, dots; not IP-shaped)"])
    prefix = prefix.strip("/")
    if prefix:
        segments = prefix.split("/")
        if any(seg in ("", ".", "..") for seg in segments) \
                or any(ord(ch) < 0x20 for ch in prefix):
            raise CliBlocked(
                [f"frozen_remote.target prefix {prefix!r} "
                 "contains an empty, dot, or control-character "
                 "segment; refused as ambiguous"])
    return bucket, prefix


def _s3_descriptor(bucket, prefix):
    """Resolve endpoint + region from the environment
    fail-closed. Returns the S3 target descriptor (without
    credentials; those are read per request and never stored
    in a descriptor that could be logged). Raises CliBlocked
    naming the exact configuration fault."""
    import re
    region = (os.environ.get("ARTIFACT_LOREKEEPER_S3_REGION")
              or os.environ.get("AWS_REGION")
              or os.environ.get("AWS_DEFAULT_REGION")
              or "us-east-1")
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", region):
        raise CliBlocked(
            [f"S3 region {region!r} from the environment is "
             "not a valid region token; Frozen transition "
             "blocked"])
    endpoint = os.environ.get(
        "ARTIFACT_LOREKEEPER_S3_ENDPOINT") or None
    if endpoint is None:
        if "." in bucket:
            raise CliBlocked(
                [f"frozen_remote.target bucket {bucket!r} "
                 "contains dots; virtual-hosted-style TLS on "
                 "the default AWS endpoint cannot cover it. "
                 "Set ARTIFACT_LOREKEEPER_S3_ENDPOINT to use "
                 "path-style addressing, or rename the bucket"])
        return {"kind": "s3", "bucket": bucket,
                "prefix": prefix, "region": region,
                "endpoint":
                    f"https://s3.{region}.amazonaws.com",
                "endpoint_explicit": False}
    from urllib.parse import urlparse
    # Endpoint grammar is validated here, once, fail-closed,
    # so doctor, dry-run create, and the execute
    # pre-consumption check all refuse the same malformed
    # configuration BEFORE any approval is burned. urlparse
    # alone is not validation: it accepts an empty host, a
    # non-numeric or out-of-range port (raising only when
    # .port is touched, which used to happen first inside a
    # signed request, after consumption), and it silently
    # strips some control characters. Every character is
    # therefore checked on the raw string first.
    def _endpoint_blocked(why):
        raise CliBlocked(
            [f"ARTIFACT_LOREKEEPER_S3_ENDPOINT {why}; "
             "Frozen transition blocked before any "
             "consumption"])
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7f
           or ch == "\\" for ch in endpoint):
        _endpoint_blocked(
            "contains whitespace, a control character, or a "
            "backslash; a plain https://host[:port][/path] "
            "endpoint is required")
    try:
        parsed = urlparse(endpoint)
        scheme_ok = parsed.scheme in ("https", "http")
        plain = bool(parsed.netloc) and not parsed.username \
            and not parsed.password and not parsed.query \
            and not parsed.fragment
        host = parsed.hostname or ""
    except ValueError:
        # urlparse itself raises on a malformed IPv6 literal
        # or unsafe netloc characters.
        _endpoint_blocked(
            "is not a parseable https://host[:port][/path] "
            "endpoint")
    if not scheme_ok or not plain:
        _endpoint_blocked(
            "is not a plain https://host[:port][/path] "
            "endpoint (no userinfo, query, or fragment)")
    if not host:
        _endpoint_blocked("has an empty host")
    # Port: absent is fine; present must be decimal digits
    # in range. parsed.port raises ValueError for a
    # non-numeric or out-of-range port; an empty port after
    # a trailing colon parses as absent, so the netloc
    # shape is checked explicitly too.
    netloc = parsed.netloc
    if netloc.startswith("["):
        closing = netloc.find("]")
        if closing < 0:
            _endpoint_blocked("has a malformed IPv6 host")
        rest = netloc[closing + 1:]
        if rest and not rest.startswith(":"):
            _endpoint_blocked("has a malformed authority")
        port_text = rest[1:] if rest else None
    elif ":" in netloc:
        _host_text, _sep, port_text = netloc.partition(":")
        if ":" in port_text:
            _endpoint_blocked(
                "has a malformed authority (an IPv6 host "
                "must be bracketed)")
    else:
        port_text = None
    if port_text is not None:
        if not port_text.isdigit():
            _endpoint_blocked(
                f"has a non-numeric port {port_text!r}")
        try:
            port = parsed.port
        except ValueError:
            _endpoint_blocked(
                f"has an out-of-range port {port_text!r}")
        if port is None or not 1 <= port <= 65535:
            _endpoint_blocked(
                f"has an out-of-range port {port_text!r}")
    # Hostname: an IP literal, or DNS labels of letters,
    # digits, and interior hyphens. Underscores, empty
    # labels, percent-escapes, and zone identifiers are
    # refused rather than guessed at.
    import ipaddress
    try:
        ipaddress.ip_address(host)
        host_ok = True
    except ValueError:
        labels = host.rstrip(".").split(".")
        host_ok = bool(host.rstrip(".")) \
            and len(host) <= 253 and "%" not in host \
            and all(
                re.fullmatch(
                    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}"
                    r"[A-Za-z0-9])?", label)
                for label in labels)
    if not host_ok:
        _endpoint_blocked(
            f"host {host!r} is not a valid hostname or IP "
            "literal")
    if parsed.scheme == "http":
        import ipaddress
        host = parsed.hostname or ""
        loopback = host == "localhost"
        if not loopback:
            try:
                loopback = ipaddress.ip_address(
                    host).is_loopback
            except ValueError:
                loopback = False
        if not loopback:
            raise CliBlocked(
                ["ARTIFACT_LOREKEEPER_S3_ENDPOINT uses plain "
                 "http:// to a non-loopback host; credentials "
                 "and archive bytes do not travel in "
                 "plaintext. Use https:// (loopback http is "
                 "allowed for local test servers only)"])
    return {"kind": "s3", "bucket": bucket, "prefix": prefix,
            "region": region,
            "endpoint": parsed.scheme + "://" + parsed.netloc
            + parsed.path.rstrip("/"),
            "endpoint_explicit": True}


def _s3_credentials():
    """(access_key_id, secret, session_token_or_None) from the
    environment only, or None when either required value is
    missing/empty. Never read from policy or journal."""
    access = os.environ.get("AWS_ACCESS_KEY_ID") or None
    secret = os.environ.get("AWS_SECRET_ACCESS_KEY") or None
    token = os.environ.get("AWS_SESSION_TOKEN") or None
    if not access or not secret:
        return None
    return access, secret, token


def _require_s3_credentials():
    if _s3_credentials() is None:
        raise CliBlocked(
            ["S3 frozen_remote target requires "
             "AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY in "
             "the environment; credentials are never read "
             "from policy or journal, and this refusal happens "
             "before consumption so no approval is burned"])


def _s3_url(desc, key):
    """(url, host_header, canonical_uri) for one object.
    Custom endpoints use path-style addressing
    ({endpoint}/{bucket}/{key}, the form R2/B2/MinIO/Tigris
    expect); the default AWS endpoint uses
    virtual-hosted-style ({bucket}.s3.{region}.amazonaws.com).
    """
    from urllib.parse import quote, urlparse
    if desc["endpoint_explicit"]:
        parsed = urlparse(desc["endpoint"])
        host = parsed.netloc
        path = (parsed.path + "/" + desc["bucket"]
                + "/" + key)
        scheme = parsed.scheme
    else:
        host = (f"{desc['bucket']}.s3.{desc['region']}"
                ".amazonaws.com")
        path = "/" + key
        scheme = "https"
    canonical_uri = "/".join(
        quote(seg, safe="-_.~") for seg in path.split("/"))
    return scheme + "://" + host + canonical_uri, host, \
        canonical_uri


def _sigv4_headers(desc, method, host, canonical_uri,
                   payload_sha, extra_headers, creds, now=None):
    """AWS Signature Version 4 headers for one S3 request,
    standard library only. Signed headers: host,
    x-amz-content-sha256, x-amz-date, plus the session token
    and any caller extra headers (If-None-Match). The return
    value carries the Authorization header; callers must
    never log it."""
    import hashlib
    import hmac
    now = now or datetime.now(timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")
    headers = {"host": host,
               "x-amz-content-sha256": payload_sha,
               "x-amz-date": amz_date}
    if creds[2]:
        headers["x-amz-security-token"] = creds[2]
    for name, value in (extra_headers or {}).items():
        headers[name.lower()] = value
    signed = ";".join(sorted(headers))
    canonical_headers = "".join(
        f"{name}:{' '.join(str(headers[name]).split())}\n"
        for name in sorted(headers))
    canonical_request = "\n".join(
        [method, canonical_uri, "", canonical_headers,
         signed, payload_sha])
    scope = (f"{date_stamp}/{desc['region']}/s3/"
             "aws4_request")
    string_to_sign = "\n".join(
        ["AWS4-HMAC-SHA256", amz_date, scope,
         hashlib.sha256(
             canonical_request.encode("utf-8")).hexdigest()])

    def _sign(key_bytes, message):
        return hmac.new(key_bytes, message.encode("utf-8"),
                        hashlib.sha256).digest()

    signing_key = _sign(
        ("AWS4" + creds[1]).encode("utf-8"), date_stamp)
    signing_key = _sign(signing_key, desc["region"])
    signing_key = _sign(signing_key, "s3")
    signing_key = _sign(signing_key, "aws4_request")
    signature = hmac.new(
        signing_key, string_to_sign.encode("utf-8"),
        hashlib.sha256).hexdigest()
    out = {name: value for name, value in headers.items()
           if name != "host"}
    out["Authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={creds[0]}/{scope}, "
        f"SignedHeaders={signed}, Signature={signature}")
    return out


# Provider error bodies are UNTRUSTED INPUT. A hostile or
# broken provider can reflect the access key, the session
# token, or Authorization components back inside <Code>, and
# that string used to land verbatim in the envelope and in
# the transition_fail journal reason. Only allowlisted,
# well-known S3 error codes are ever quoted; anything else
# is dropped whole. As a second belt, every credential
# value is redacted from any provider-influenced text before
# it enters a message.
_S3_KNOWN_ERROR_CODES = frozenset({
    "AccessDenied", "AccountProblem", "AllAccessDisabled",
    "AmbiguousGrantByEmailAddress",
    "AuthorizationHeaderMalformed", "BadDigest",
    "BucketAlreadyExists", "BucketAlreadyOwnedByYou",
    "BucketNotEmpty", "CredentialsNotSupported",
    "CrossLocationLoggingProhibited", "EntityTooLarge",
    "EntityTooSmall", "ExpiredToken",
    "IllegalVersioningConfigurationException",
    "IncompleteBody", "IncorrectNumberOfFilesInPostRequest",
    "InlineDataTooLarge", "InternalError",
    "InvalidAccessKeyId", "InvalidAddressingHeader",
    "InvalidArgument", "InvalidBucketName",
    "InvalidBucketState", "InvalidClientTokenId",
    "InvalidDigest", "InvalidEncryptionAlgorithmError",
    "InvalidLocationConstraint", "InvalidObjectState",
    "InvalidPart", "InvalidPartOrder", "InvalidPayer",
    "InvalidPolicyDocument", "InvalidRange",
    "InvalidRequest", "InvalidSecurity",
    "InvalidStorageClass", "InvalidTargetBucketForLogging",
    "InvalidToken", "InvalidURI", "KeyTooLongError",
    "MalformedACLError", "MalformedPOSTRequest",
    "MalformedXML", "MaxMessageLengthExceeded",
    "MaxPostPreDataLengthExceededError", "MetadataTooLarge",
    "MethodNotAllowed", "MissingAttachment",
    "MissingContentLength", "MissingRequestBodyError",
    "MissingSecurityElement", "MissingSecurityHeader",
    "NoLoggingStatusForKey", "NoSuchBucket",
    "NoSuchBucketPolicy", "NoSuchCORSConfiguration",
    "NoSuchKey", "NoSuchLifecycleConfiguration",
    "NoSuchUpload", "NoSuchVersion",
    "NoSuchWebsiteConfiguration", "NotImplemented",
    "NotSignedUp", "OperationAborted", "PermanentRedirect",
    "PreconditionFailed", "Redirect", "RequestTimeout",
    "RequestTimeTooSkewed", "RequestTorrentOfBucketError",
    "SignatureDoesNotMatch", "SlowDown",
    "TemporaryRedirect", "TokenRefreshRequired",
    "TooManyBuckets", "UnexpectedContent",
    "UnresolvableGrantByEmailAddress",
    "UserKeyMustBeSpecified",
})


def _s3_redact(text, secrets):
    """Replace every credential value in text with a
    redaction marker. Applied to any provider-influenced
    string before it can reach an envelope or the journal,
    so a provider reflecting credentials back at us cannot
    get them recorded."""
    out = str(text)
    for secret in secrets or ():
        if secret:
            out = out.replace(str(secret), "[redacted]")
    return out


def _s3_error_detail(exc, secrets=()):
    """Provider error code from an S3 XML error body: only
    an allowlisted known code is quoted, redacted; empty
    string otherwise. The body itself is never quoted."""
    try:
        body = exc.read(4096)
    except Exception:
        return ""
    try:
        text = body.decode("utf-8", "replace")
    except Exception:
        return ""
    import re
    match = re.search(r"<Code>([^<]{1,80})</Code>", text)
    if not match:
        return ""
    code = match.group(1).strip()
    if code not in _S3_KNOWN_ERROR_CODES:
        return ""
    return f" ({_s3_redact(code, secrets)})"


def _s3_open(desc, method, key, payload_sha, body=None,
             body_len=None, extra_headers=None,
             timeout=_S3_TIMEOUT):
    """One signed S3 request. Returns the response object.
    Raises ValueError (or _S3HttpError) naming bucket/key,
    status, and provider code -- never credentials or the
    Authorization header. Single attempt, bounded timeout."""
    import http.client
    import urllib.error
    import urllib.request
    creds = _s3_credentials()
    if creds is None:
        raise ValueError(
            "remote S3 credentials missing from the "
            "environment (AWS_ACCESS_KEY_ID / "
            "AWS_SECRET_ACCESS_KEY); refusing to call the "
            "remote destination unauthenticated")
    url, host, canonical_uri = _s3_url(desc, key)
    headers = _sigv4_headers(
        desc, method, host, canonical_uri, payload_sha,
        extra_headers, creds)
    if body_len is not None:
        headers["Content-Length"] = str(body_len)
    # Every credential value, for redacting provider-
    # influenced text: access key, secret, session token,
    # the Authorization header, and the signature in it.
    secrets = [creds[0], creds[1], creds[2],
               headers.get("Authorization")]
    auth = headers.get("Authorization") or ""
    if "Signature=" in auth:
        secrets.append(auth.rsplit("Signature=", 1)[1])

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        """Refuse every redirect. The default opener follows
        301/302/303/307/308 and re-sends Authorization and
        x-amz-security-token to the redirect origin (HEAD
        even becomes GET): credentials would leave for an
        origin nobody configured, a HEAD redirected to a 404
        would fabricate a deletion absence proof, and a GET
        read-back would hash foreign-origin bytes and attest
        them as the journaled s3://bucket/key. Returning
        None makes the 3xx surface as an HTTPError here,
        named, with no second request ever sent."""
        def redirect_request(self, req, fp, code, msg,
                             headers, newurl):
            return None

    opener = urllib.request.build_opener(_NoRedirect)
    try:
        request = urllib.request.Request(
            url, data=body, method=method, headers=headers)
        return opener.open(request, timeout=timeout)
    except urllib.error.HTTPError as exc:
        detail = _s3_error_detail(exc, secrets)
        if 300 <= exc.code < 400:
            detail += (
                "; redirect refused: signed requests are "
                "never re-sent to another origin")
        raise _S3HttpError(
            _s3_redact(
                f"remote S3 {method} "
                f"s3://{desc['bucket']}/{key} "
                f"failed: HTTP {exc.code}{detail}", secrets),
            exc.code) from None
    except (urllib.error.URLError, OSError,
            http.client.HTTPException, UnicodeError) as exc:
        # HTTPException covers InvalidURL and BadStatusLine
        # (a garbage response); UnicodeError covers header
        # encoding failures. Neither is an OSError, and both
        # used to escape uncaught after consumption -- no
        # envelope, no transition_fail, lease left hanging.
        reason = getattr(exc, "reason", exc)
        raise ValueError(
            _s3_redact(
                f"remote S3 {method} "
                f"s3://{desc['bucket']}/{key} "
                f"failed: {type(exc).__name__}: {reason}",
                secrets)) from None


def _s3_head(desc, key):
    """True when the object exists, False only on a proven
    404. Any other outcome raises ValueError: absence is
    never assumed from an error."""
    try:
        response = _s3_open(
            desc, "HEAD", key, _S3_EMPTY_SHA256,
            timeout=_S3_HEAD_TIMEOUT)
    except _S3HttpError as exc:
        if exc.status == 404:
            return False
        raise
    try:
        response.close()
    except Exception:
        pass    # a 200 was received; close noise proves nil
    return True


def _s3_get_hash(desc, key, budget_seconds,
                 expected_size=None):
    """Stream the remote object back and hash it within the
    streaming budget. Returns (sha256_or_None, completed,
    size). Oversize against expected_size is a named
    mismatch, not a silent truncation."""
    import hashlib
    import http.client
    response = _s3_open(desc, "GET", key, _S3_EMPTY_SHA256)
    digest = hashlib.sha256()
    size = 0
    started = time.monotonic()
    try:
        while True:
            chunk = response.read(1 << 20)
            if not chunk:
                break
            size += len(chunk)
            if expected_size is not None \
                    and size > expected_size:
                raise ValueError(
                    f"remote S3 object s3://{desc['bucket']}"
                    f"/{key} is larger than the local archive "
                    f"({size} > {expected_size} bytes); "
                    "checksum verification failed")
            digest.update(chunk)
            if time.monotonic() - started > budget_seconds:
                return None, False, size
    except ValueError:
        raise
    except (OSError, http.client.HTTPException,
            UnicodeError) as exc:
        # A truncated or garbage body raises IncompleteRead /
        # BadStatusLine (HTTPException, not OSError) here;
        # it must become a named verification failure, never
        # an uncaught traceback after consumption.
        creds = _s3_credentials() or ()
        raise ValueError(
            _s3_redact(
                f"remote S3 GET s3://{desc['bucket']}/{key} "
                f"failed mid-stream: "
                f"{type(exc).__name__}: {exc}",
                creds)) from None
    finally:
        try:
            response.close()
        except Exception:
            pass
    # read(amt) reports a clean EOF even when the server
    # promised more bytes than it sent, so truncation is
    # detected against Content-Length explicitly: a body
    # shorter (or longer) than promised is not the object
    # the headers described, however well it hashes.
    declared = response.headers.get("Content-Length") \
        if getattr(response, "headers", None) else None
    if declared is not None:
        try:
            declared_len = int(declared)
        except (TypeError, ValueError):
            declared_len = -1
        if declared_len != size:
            raise ValueError(
                f"remote S3 GET s3://{desc['bucket']}/{key} "
                f"failed: truncated response body ({size} "
                f"of {declared} declared bytes); checksum "
                "verification refused")
    return digest.hexdigest(), True, size


def _s3_remote_present(uri):
    """Deletion-blocker absence proof for an s3://
    remote_uri: True when the object exists OR its absence
    cannot be proven (no credentials, invalid endpoint
    configuration, any error -- including 403, which some
    providers return for absent objects without list
    permission). False only on a credentialed HEAD 404
    against the currently configured endpoint; the endpoint
    is environment configuration and is not journaled, so
    the proof speaks for the endpoint configured now, which
    the operator must keep pointing at the same store."""
    rest = uri[len("s3://"):]
    bucket, _sep, key = rest.partition("/")
    if not bucket or not key:
        return True
    if _s3_credentials() is None:
        return True
    try:
        desc = _s3_descriptor(bucket, "")
    except CliBlocked:
        return True
    try:
        return _s3_head(desc, key)
    except ValueError:
        return True

def _remote_copy_present(lib, entity_id):
    """True when any remote_verify journaled for this entity
    names a remote object that still exists (or whose absence
    cannot be verified locally), regardless of the entity's
    current tier. Reheating a Frozen entity orphans the remote
    object; it does not unmake the copy, so deleting the
    reheated zone file while that object persists would
    tombstone bytes that still exist. The remote_verify
    payload names only the archive, so attribution to entities
    comes from the transition_prepare / transition_commit items
    naming the same archive, plus the event envelope entity
    for single-item transitions."""
    events = _journal_events(lib)
    archive_entities = {}
    for ev in events:
        pay = ev.get("payload") or {}
        if ev.get("event_type") == "transition_commit":
            archive = _norm_path(pay.get("archive_path"))
            items = pay.get("items") or []
        elif ev.get("event_type") == "transition_prepare":
            archive = _norm_path(pay.get("final_archive_path"))
            items = pay.get("items") or []
        else:
            continue
        if archive:
            archive_entities.setdefault(archive, set()).update(
                it["entity_id"] for it in items
                if isinstance(it, dict) and it.get("entity_id"))
    for ev in events:
        if ev.get("event_type") != "remote_verify":
            continue
        pay = ev.get("payload") or {}
        entities = set(archive_entities.get(
            _norm_path(pay.get("archive_path")), ()))
        envelope_entity = ev.get("entity_id")
        if envelope_entity and envelope_entity not in (
                "sys_journal", "sys_policy"):
            entities.add(envelope_entity)
        if entity_id not in entities:
            continue
        uri = pay.get("remote_uri")
        if isinstance(uri, str) and uri.startswith("s3://"):
            if _s3_remote_present(uri):
                return True
            continue
        remote_path = _remote_object_path(uri)
        if remote_path is None or os.path.exists(remote_path):
            return True
    return False


def _retained_archive_blockers(lib, state, entity_id,
                               deletion_path):
    """Blockers for bytes retained in another live archive:
    an archive that is still the catalog archive_path of some
    other non-deleted record (a retained shared bundle, e.g.
    after one sharer was repackaged out to Frozen) and whose
    manifest still carries this entity. Deleting the entity's
    current path would leave those member bytes behind under
    a tombstone. The deletion path itself is excluded, so the
    last catalog sharer of a retained bundle may delete it
    (destroying only a stale copy of a sibling that retains
    its own copies). An existing retained archive whose
    manifest cannot be read blocks as unverifiable: absence
    of membership cannot be proven from a refused archive."""
    blockers = []
    deletion_norm = _norm_path(deletion_path)
    archives = []
    for other, orec in sorted(state["records"].items()):
        if other == entity_id or orec.get("deleted"):
            continue
        archive = orec.get("archive_path")
        if not archive or _norm_path(archive) == deletion_norm:
            continue
        if archive not in archives:
            archives.append(archive)
    for archive in archives:
        if not os.path.isfile(archive):
            continue
        try:
            manifest, _kind, _members = _read_manifest(
                lib, archive)
        except (ValueError, OSError):
            if "retained_archive_membership_unverifiable" \
                    not in blockers:
                blockers.append(
                    "retained_archive_membership_unverifiable")
            continue
        if any(isinstance(entry, dict)
               and entry.get("entity_id") == entity_id
               for entry in manifest["entries"]):
            if "retained_archive_membership" not in blockers:
                blockers.append("retained_archive_membership")
    return blockers


def _orphan_archive_blockers(lib, state, entity_id,
                             deletion_path):
    """Blockers for bytes retained in an orphan local archive:
    an archive under the library home tier directories
    (warm/, cold/, frozen/), or named by a transition_commit
    for this entity, that no live record references as its
    archive_path -- e.g. the Frozen bundle a reheat left
    behind when it cleared the catalog archive_path. Its
    manifest still carries this entity's member bytes, so
    deleting the current path would tombstone bytes that
    persist inside the library home itself. The operator
    removes the orphan archive first, the same pattern as
    the remote copy; its verified absence unblocks deletion.
    Excluded: the deletion path itself (the last catalog
    sharer deleting a retained bundle, an all-members-
    approved shared deletion) and archives a live record
    still references (those are the retained-archive check,
    named separately). An existing orphan archive whose
    manifest cannot be read blocks as unverifiable, mirroring
    the retained-archive handling: absence of membership
    cannot be proven from a refused archive."""
    blockers = []
    deletion_real = os.path.realpath(deletion_path) \
        if deletion_path else None
    live_archives = {
        os.path.realpath(orec["archive_path"])
        for orec in state["records"].values()
        if not orec.get("deleted") and orec.get("archive_path")}
    candidates = {}

    def consider(path):
        if not path or not os.path.isfile(path):
            return
        real = os.path.realpath(path)
        if real == deletion_real or real in live_archives:
            return
        candidates.setdefault(real, path)

    for sub in ("warm", "cold", "frozen"):
        tier_dir = os.path.join(lib.home, sub)
        if not os.path.isdir(tier_dir):
            continue
        for root, _dirs, files in os.walk(tier_dir):
            for name in sorted(files):
                if name.endswith((".zip", ".tar.xz",
                                  ".tar.gz", ".tgz")):
                    consider(os.path.join(root, name))
    for ev in _journal_events(lib):
        if ev.get("event_type") != "transition_commit":
            continue
        pay = ev.get("payload") or {}
        items = pay.get("items") or []
        if any(isinstance(it, dict)
               and it.get("entity_id") == entity_id
               for it in items):
            consider(pay.get("archive_path"))
    for archive in sorted(candidates.values()):
        try:
            manifest, _kind, _members = _read_manifest(
                lib, archive)
        except (ValueError, OSError):
            if "orphan_archive_membership_unverifiable" \
                    not in blockers:
                blockers.append(
                    "orphan_archive_membership_unverifiable")
            continue
        if any(isinstance(entry, dict)
               and entry.get("entity_id") == entity_id
               for entry in manifest["entries"]):
            if "orphan_archive_membership" not in blockers:
                blockers.append("orphan_archive_membership")
    return blockers


def _delete_blockers(lib, state, rec, group_ids,
                     own_dry_run_id=None):
    """D3 blocker set: current verified checksum, unpinned,
    relation brake passes, and bytes inside a shared
    multi-member archive are deletable only when every member
    is approved in the same dry-run -- otherwise the member is
    reheated out first (SKILL.md Deletion). No repackage path
    is offered for deletion: rewriting a bundle without the
    deleted member has no journal event that records it
    honestly, so the reading is fail-closed. Three copies
    beyond the current path also block, at dry-run create and
    at execute revalidation alike (this function is both): a
    remote object named by any remote_verify for the entity
    that still exists, whatever the current tier; member
    bytes retained in another live record's archive manifest;
    and member bytes in an orphan local archive under the
    tier directories that no live record references."""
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
    if rec.get("hash_status") not in ("baseline_recorded",
                                      "matched"):
        blockers.append(f"hash_status:{rec.get('hash_status')}")
    for (drid, pending_eid) in state["pending_prepares"]:
        if pending_eid == eid and drid != own_dry_run_id:
            blockers.append("leased")
            break
    if rec.get("kind") != "project":
        archive = rec.get("archive_path")
        if archive:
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
        # Copies beyond the current path: a tombstone while
        # any persists would claim a deletion that did not
        # happen. The operator removes the remote copy and
        # any orphan local archive first; their verified
        # absence unblocks deletion at any tier, including
        # after a reheat orphaned both.
        if _remote_copy_present(lib, eid):
            blockers.append("frozen_remote_copy_present")
        deletion_path = rec.get("archive_path") or \
            rec.get("path_or_root")
        blockers.extend(_retained_archive_blockers(
            lib, state, eid, deletion_path))
        blockers.extend(_orphan_archive_blockers(
            lib, state, eid, deletion_path))
    brake = _relation_brake_blocker(state, eid, "Deleted",
                                    exclude_ids=set(group_ids))
    if brake:
        blockers.append(brake)
    return blockers


def _evaluate_delete_candidate(lib, state, entity_id, group_ids):
    """D3 candidate: path is the physical removal path -- the
    archive for an archived entity, the zone file otherwise.
    expected_source_sha256/size are the entity content facts
    re-verified at execute (member bytes for archived)."""
    rec = state["records"][entity_id]
    path = rec.get("archive_path") or rec.get("path_or_root") or ""
    return {
        "entity_id": entity_id,
        "path": os.path.realpath(path) if path else path,
        "evaluated_event_id": state["evaluated"].get(entity_id),
        "expected_source_sha256": rec.get("sha256"),
        "expected_size": rec.get("size"),
        "current_tier": rec.get("tier"),
        "proposed_action": "delete",
        "bytes": rec.get("size") or 0,
        "blockers": _delete_blockers(lib, state, rec, group_ids),
    }


def _frozen_remote_target(lib, require_credentials=True):
    """Resolve policy frozen_remote to a target descriptor:
    {"kind": "local", "dir": path} or {"kind": "s3", bucket,
    prefix, region, endpoint, endpoint_explicit}. Raises
    CliBlocked naming the exact precondition that fails;
    never guesses a destination. For S3 targets the
    credential presence precondition is enforced here too
    (names only), so dry-run create and execute refuse
    before consumption and no approval is burned."""
    try:
        remote = lib.policy().get("frozen_remote")
    except (OSError, ValueError):
        remote = None
    if not isinstance(remote, dict) or remote.get("enabled") \
            is not True:
        raise CliBlocked(
            ["frozen_remote.enabled is not true in the ACTIVE "
             "policy; Frozen transition blocked"])
    if remote.get("supports_checksum_verify") is not True:
        raise CliBlocked(
            ["frozen_remote.supports_checksum_verify is not "
             "true; a Frozen destination whose checksum cannot "
             "be verified is refused"])
    target = remote.get("target")
    if not target or not isinstance(target, str):
        raise CliBlocked(
            ["frozen_remote.target is null or not a string; "
             "Frozen transition blocked"])
    if target.startswith("s3://"):
        bucket, prefix = _s3_parse_target(target)
        desc = _s3_descriptor(bucket, prefix)
        if require_credentials:
            _require_s3_credentials()
        return desc
    if target.startswith("file://"):
        from urllib.parse import unquote, urlparse
        parsed = urlparse(target)
        if parsed.netloc not in ("", "localhost"):
            raise CliBlocked(
                [f"frozen_remote.target {target!r}: file:// "
                 "host other than localhost is unsupported; "
                 "network targets use s3://<bucket>/<prefix>"])
        path = unquote(parsed.path)
    elif "://" in target:
        scheme = target.split("://", 1)[0]
        raise CliBlocked(
            [f"frozen_remote.target scheme {scheme!r} is "
             "unsupported; implemented targets are a local "
             "directory (plain absolute path or file:// URI) "
             "and s3://<bucket>/<prefix>, no other network "
             "protocol is invented"])
    else:
        path = target
    if not os.path.isabs(path):
        raise CliBlocked(
            [f"frozen_remote.target {target!r} is not an "
             "absolute path; relative remote targets are "
             "ambiguous and refused"])
    path = os.path.realpath(path)
    if not os.path.isdir(path):
        raise CliBlocked(
            [f"frozen_remote.target directory does not exist: "
             f"{path}; the destination is operator-provisioned, "
             "the CLI does not create remote roots"])
    if _inside(path, lib.home) or path == os.path.realpath(
            lib.home):
        raise CliBlocked(
            ["frozen_remote.target is inside the library home; "
             "that is not a remote destination"])
    zone = _managed_zone(lib)
    if zone and (_inside(path, zone)
                 or path == os.path.realpath(zone)):
        raise CliBlocked(
            ["frozen_remote.target is inside the managed zone; "
             "that is not a remote destination"])
    return {"kind": "local", "dir": path}

def _deletion_precondition(lib):
    try:
        enabled = lib.policy().get("deletion_enabled")
    except (OSError, ValueError):
        enabled = None
    if enabled is not True:
        raise CliBlocked(
            ["deletion_enabled is not true in the ACTIVE "
             "policy; deletion blocked"])


def _backup_paths(lib, dry_run_id):
    base = os.path.join(lib.home, "backups")
    return (os.path.join(base, f"{dry_run_id}-journal.jsonl"),
            os.path.join(base, f"{dry_run_id}-catalog.jsonl"))


def _frozen_commits_by_dry_run(events):
    """Frozen transition_commit events grouped by dry-run ID,
    in journal order."""
    grouped = {}
    for ev in events:
        pay = ev.get("payload") or {}
        if ev.get("event_type") == "transition_commit" \
                and pay.get("to_tier") == "Frozen":
            grouped.setdefault(pay.get("dry_run_id"),
                               []).append(ev)
    return grouped


def _backup_coverage(lib, dry_run_id, commits):
    """Which halves of the backup snapshot for a Frozen
    dry-run actually cover its commit(s). Coverage requires
    BOTH halves; partial coverage is debt. The journal half
    covers when backups/<dry_run_id>-journal.jsonl is a
    regular file (not a symlink) containing every Frozen
    commit event ID for the dry-run. The catalog half covers
    when backups/<dry_run_id>-catalog.jsonl is a regular file
    (not a symlink) that parses as JSONL and carries a record
    for every entity named in those commits -- the checkable
    form of "contains the commit state" that stays true for a
    late completion taken after later lifecycle moves."""
    journal_snap, catalog_snap = _backup_paths(lib, dry_run_id)
    journal_covered = False
    if os.path.isfile(journal_snap) \
            and not os.path.islink(journal_snap):
        try:
            with open(journal_snap, "rb") as fh:
                data = fh.read()
            journal_covered = all(
                ev["event_id"].encode() in data for ev in commits)
        except OSError:
            journal_covered = False
    catalog_covered = False
    if os.path.isfile(catalog_snap) \
            and not os.path.islink(catalog_snap):
        try:
            with open(catalog_snap, encoding="utf-8") as fh:
                seen = set()
                for line in fh:
                    if not line.strip():
                        continue
                    obj = json.loads(line)
                    if isinstance(obj, dict) \
                            and obj.get("entity_id"):
                        seen.add(obj["entity_id"])
            wanted = {it["entity_id"] for ev in commits
                      for it in (ev.get("payload") or {}).get(
                          "items", [])}
            catalog_covered = wanted <= seen
        except (OSError, ValueError):
            catalog_covered = False
    return {"journal": journal_covered,
            "catalog": catalog_covered}


def _backup_missing_halves(lib, dry_run_id, commits):
    coverage = _backup_coverage(lib, dry_run_id, commits)
    return [name for name in ("journal", "catalog")
            if not coverage[name]]


def _frozen_backup_debt(lib, events=None):
    """Dry-run IDs whose Frozen transition_commit has no
    covering backup snapshot (pk-000415 row D2,
    frozen.after_commit_before_backup is
    BLOCKED_REQUIRES_OPERATOR). A snapshot covers only when
    BOTH the journal and catalog halves cover (see
    _backup_coverage); a crash between the two links leaves
    partial coverage, which is debt, never a completed
    backup."""
    if events is None:
        events = _journal_events(lib)
    debt = []
    for drid, commits in _frozen_commits_by_dry_run(
            events).items():
        if _backup_missing_halves(lib, drid, commits):
            debt.append(drid)
    return debt


def _frozen_backup_debt_detail(lib):
    """Human-readable debt entries naming the missing or
    non-covering snapshot half per dry-run, for doctor."""
    events = _journal_events(lib)
    grouped = _frozen_commits_by_dry_run(events)
    detail = []
    for drid in _frozen_backup_debt(lib, events):
        missing = _backup_missing_halves(
            lib, drid, grouped.get(drid) or [])
        detail.append(
            f"{drid} (missing/non-covering "
            + " and ".join(missing) + " half)")
    return detail


def _require_no_frozen_backup_debt(lib):
    debt = _frozen_backup_debt(lib)
    if debt:
        raise CliBlocked(
            ["a Frozen commit has no complete backup snapshot "
             "(both journal and catalog halves required; "
             "partial coverage is debt) "
             "(BLOCKED_REQUIRES_OPERATOR): " + ", ".join(debt)
             + "; complete the snapshot explicitly before new "
               "Frozen work, it is never completed silently"],
            next_action="backup complete")


def _write_snapshot_half(source, snap, replace=False):
    """Write one snapshot half atomically: temp file in the
    backups directory, fsync, then publish by hard link (which
    refuses an existing path, dangling symlink included) or,
    only under explicit operator confirmation, by atomic
    rename replacing a non-covering half. Caller holds L1."""
    with open(source, "rb") as fh:
        data = fh.read()
    tmp = f"{snap}.tmp.{os.getpid()}.{os.urandom(6).hex()}"
    try:
        with open(tmp, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        if replace:
            os.replace(tmp, snap)
        else:
            os.link(tmp, snap)
    finally:
        try:
            os.remove(tmp)
        except OSError:
            pass
    fsync_dir(os.path.dirname(snap))


def _stamp_snapshots(lib, snaps):
    """Snapshot mtimes strictly newer than the journal and
    catalog writes they capture."""
    newest = max(os.stat(lib.journal_path).st_mtime_ns,
                 os.stat(lib.catalog_path).st_mtime_ns)
    stamp = max(time.time_ns(), newest + 1_000_000)
    for snap in snaps:
        os.utime(snap, ns=(stamp, stamp))


def _snapshot_backup(lib, dry_run_id):
    """Snapshot journal.jsonl + catalog.jsonl into backups/,
    atomically, fsynced, mtime strictly newer than the journal
    and catalog writes they capture. Caller holds L1. Refuses
    to overwrite an existing snapshot half; a crash between
    the journal and catalog links leaves partial coverage,
    which is backup debt completed explicitly by backup
    complete, never silently. Returns [paths]."""
    journal_snap, catalog_snap = _backup_paths(lib, dry_run_id)
    os.makedirs(os.path.dirname(journal_snap), exist_ok=True)
    for snap in (journal_snap, catalog_snap):
        if os.path.lexists(snap):
            raise ValueError(
                f"backup snapshot already exists: {snap}; "
                "refusing to overwrite")
    written = []
    for source, snap in ((lib.journal_path, journal_snap),
                         (lib.catalog_path, catalog_snap)):
        _write_snapshot_half(source, snap)
        written.append(snap)
    _stamp_snapshots(lib, written)
    return written


def _complete_backup_snapshot(lib, dry_run_id, commits):
    """Complete a Frozen backup snapshot under the operator's
    explicit confirmation (backup complete): a missing half
    is written, a present but non-covering half is replaced
    atomically, a covering half is left untouched. Returns
    ([journal_snap, catalog_snap], [action strings naming
    each half completed or replaced]). Raises ValueError if
    coverage still does not hold afterwards, naming the
    remedy, so no debt is permanent without an operator
    path."""
    journal_snap, catalog_snap = _backup_paths(lib, dry_run_id)
    os.makedirs(os.path.dirname(journal_snap), exist_ok=True)
    coverage = _backup_coverage(lib, dry_run_id, commits)
    actions, written = [], []
    for name, source, snap in (
            ("journal", lib.journal_path, journal_snap),
            ("catalog", lib.catalog_path, catalog_snap)):
        if coverage[name]:
            continue
        existed = os.path.lexists(snap)
        _write_snapshot_half(source, snap, replace=existed)
        written.append(snap)
        actions.append(
            ("replaced non-covering " if existed
             else "completed missing ")
            + f"{name} backup snapshot half: {snap}")
    if written:
        _stamp_snapshots(lib, written)
    missing = _backup_missing_halves(lib, dry_run_id, commits)
    if missing:
        raise ValueError(
            "backup snapshot still does not cover its Frozen "
            "commit (missing/non-covering "
            + " and ".join(missing)
            + " half); remedy: remove or repair the "
              "obstructing snapshot path under backups/ for "
              f"dry-run {dry_run_id}, then re-run backup "
              "complete with explicit confirmation")
    return [journal_snap, catalog_snap], actions


def _pending_deletions(lib, events, state):
    """Consumed deletion dry-run candidates with neither a
    tombstone nor a transition_fail closing them: the crash
    window of pk-000415 row D4 (delete.after_removal_before_
    tombstone) and its neighbours. Each entry: {dry_run_id,
    candidate, absent, governing_match}. Read-only."""
    tombstoned, failed = set(), set()
    for ev in events:
        pay = ev.get("payload") or {}
        if ev.get("event_type") == "tombstone":
            tombstoned.add((pay.get("dry_run_id"),
                            ev.get("entity_id")))
        elif ev.get("event_type") == "transition_fail":
            for it in pay.get("items", []):
                failed.add((pay.get("dry_run_id"),
                            it["entity_id"]))
    pending = []
    dry_dir = os.path.join(lib.home, "dry-runs")
    if not os.path.isdir(dry_dir):
        return pending
    for name in sorted(os.listdir(dry_dir)):
        if not name.endswith(".json"):
            continue
        doc, error = _read_dry_run_doc(lib, name[:-5])
        if error or not doc.get("consumed"):
            continue
        for cand in doc["candidates"]:
            if cand["proposed_action"] != "delete":
                continue
            key = (doc["dry_run_id"], cand["entity_id"])
            if key in tombstoned or key in failed:
                continue
            rec = state["records"].get(cand["entity_id"])
            pending.append({
                "dry_run_id": doc["dry_run_id"],
                "candidate": cand,
                "absent": not os.path.exists(cand["path"]),
                "governing_match": rec is not None
                and not rec.get("deleted")
                and state["evaluated"].get(cand["entity_id"])
                == cand["evaluated_event_id"]})
    return pending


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
    """C1/D3 dry-run create: freeze expectations under L1, write
    the dry-run atomically, append nothing. Any candidate may be
    listed with its blockers, including inferred and unverified
    entries; a dry-run authorizes nothing. Frozen creation is
    blocked named unless the frozen_remote preconditions hold
    and no Frozen backup debt is outstanding; deletion creation
    is blocked named unless deletion_enabled is true in the
    ACTIVE policy (D3 G1 precondition)."""
    if args.action == "delete":
        require_capability("deletion")  # G1
        target_tier = None
    else:
        target_tier = ACTION_TIER[args.action]
        require_capability(TIER_GATE[target_tier])  # G1
    require_active(lib, "dry-run create")
    if args.action == "frozen":
        _frozen_remote_target(lib)
        _require_no_frozen_backup_debt(lib)
    elif args.action == "delete":
        _deletion_precondition(lib)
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
        if args.action == "delete":
            candidates = [
                _evaluate_delete_candidate(
                    lib, state, eid, set(entity_ids))
                for eid in entity_ids]
        else:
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
        shared_notes = []
        if args.action == "frozen":
            for cand in candidates:
                rec = state["records"].get(cand["entity_id"]) \
                    or {}
                archive = rec.get("archive_path")
                if not archive:
                    continue
                sharers = {other for other, orec
                           in state["records"].items()
                           if orec.get("archive_path") == archive
                           and not orec.get("deleted")}
                if sharers - set(entity_ids):
                    shared_notes.append(
                        f"{cand['entity_id']}: source archive "
                        "is shared by entities outside this "
                        "dry-run; the eligible member will be "
                        "repackaged into a dedicated archive "
                        "and the shared bundle retained intact")
        atomic_write(_dry_run_path(lib, dry_run_id),
                     (dump_compact(doc) + "\n").encode("utf-8"),
                     fp_after_fsync="dryrun.after_write_before_fsync")
    blocked = [c["entity_id"] for c in candidates if c["blockers"]]
    risks = list(shared_notes)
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
        if action not in ACTION_GATE:
            raise CliBlocked(
                [f"dry-run action {action!r} is not a known "
                 "action in this CLI build and this dry-run "
                 "was not consumed"])
        require_capability(ACTION_GATE[action])  # G2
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
            own_dry_run_id=own_dry_run_id,
            allow_shared=(cand["proposed_action"] == "Frozen")))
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
        # Frozen builds a Cold-format archive; its local copy is
        # published under frozen/ and retained after the cold
        # source is removed (SKILL.md steps 5 and 8).
        sub = {"Warm": "warm", "Cold": "cold",
               "Frozen": "frozen"}[to_tier]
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



def _revalidate_plan(lib, plan, doc, state):
    """C5/D2 revalidation under L1: policy identity, the dry-run
    still the consumed one, prepare still the latest word,
    governing events, blockers, source checksums against the
    prepare record, final path still free. Returns problem
    strings; empty means publish may proceed."""
    dry_run_id = plan["dry_run_id"]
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
            own_dry_run_id=dry_run_id,
            allow_shared=(plan["to_tier"] == "Frozen"))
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
    return problems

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
        problems = _revalidate_plan(lib, plan, doc, state)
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



def _upload_frozen(lib, plan):
    """D1 under the entity lease, no journal writes: copy the
    built+verified Cold-format archive to the remote target
    under a temp name, verify remote identity AND checksum by
    re-reading the uploaded bytes, then publish the remote
    object by atomic link (an existing remote object is never
    overwritten). The verified result is held in memory only.
    Raises ValueError on any failure; a partial temp object is
    removed, and nothing is published under the final remote
    name until its bytes verify. A crash mid-upload can leave
    a .<name>.tmp.* orphan in the target directory; it is never
    mistaken for the published object."""
    try:
        desc = _frozen_remote_target(lib)
    except CliBlocked as exc:
        raise ValueError("; ".join(exc.risks))
    if desc["kind"] == "s3":
        return _upload_frozen_s3(lib, plan, desc)
    target_dir = desc["dir"]
    remote_name = os.path.basename(plan["final_path"])
    remote_path = os.path.join(target_dir, remote_name)
    if os.path.exists(remote_path):
        raise ValueError(
            f"remote object already exists: {remote_path}; "
            "refusing to overwrite a remote archive")
    temp_remote = os.path.join(
        target_dir,
        f".{remote_name}.tmp.{os.getpid()}."
        + os.urandom(6).hex())
    try:
        with open(plan["temp_path"], "rb") as src, \
                open(temp_remote, "wb") as sink:
            first = True
            while True:
                chunk = src.read(1024 * 256)
                if not chunk:
                    break
                sink.write(chunk)
                if first:
                    FP.hit("frozen.during_upload")
                    first = False
            sink.flush()
            os.fsync(sink.fileno())
        fsync_dir(target_dir)
        FP.hit("frozen.after_upload_before_remote_verification")
        remote_sha, done = _streaming_hash(temp_remote,
                                           _hash_budget(lib))
        if not done:
            raise ValueError(
                "remote checksum verification inconclusive "
                "(streaming budget)")
        local_sha, done = _streaming_hash(plan["temp_path"],
                                          _hash_budget(lib))
        if not done:
            raise ValueError(
                "local archive checksum verification "
                "inconclusive (streaming budget)")
        if remote_sha != local_sha:
            raise ValueError(
                "remote checksum mismatch: uploaded bytes hash "
                f"{remote_sha}, local archive hashes "
                f"{local_sha}; no remote_verify will be "
                "appended and the source is untouched")
        try:
            os.link(temp_remote, remote_path)
        except FileExistsError:
            raise ValueError(
                f"remote object already exists: {remote_path}; "
                "refusing to overwrite a remote archive")
        os.remove(temp_remote)
        fsync_dir(target_dir)
    except BaseException:
        try:
            if os.path.exists(temp_remote):
                os.remove(temp_remote)
                fsync_dir(target_dir)
        except OSError:
            pass
        raise
    from urllib.parse import quote
    return {"kind": "local", "remote_path": remote_path,
            "remote_uri": "file://" + quote(remote_path),
            "remote_sha256": remote_sha}


def _upload_frozen_s3(lib, plan, desc):
    """D1 for an S3 target, under the entity lease, no
    journal writes. The object key is
    <prefix>/<dry_run_id>-cold-to-frozen.tar.xz -- unique per
    dry-run, which is what makes direct conditional
    publication honest: HEAD first (existing object is a
    named collision), then one PUT with If-None-Match: * and
    the actual payload sha256 signed, then GET read-back
    streamed and hashed against the local archive. There is
    no temp key: the CLI never deletes remote objects, so a
    temp object would be a permanent orphan on every Frozen
    transition; instead a checksum mismatch leaves the final
    object in place, named in the failure, unjournaled, and
    never overwritten -- the operator removes it and retries
    under a new dry-run with a new key. Residual race, named
    honestly: a provider that ignores If-None-Match could
    overwrite an object created between the HEAD and the
    PUT; conforming S3 conditional writes refuse with 412.
    Raises ValueError on any failure; nothing is appended."""
    remote_name = os.path.basename(plan["final_path"])
    key = (desc["prefix"] + "/" + remote_name
           if desc["prefix"] else remote_name)
    uri = f"s3://{desc['bucket']}/{key}"
    local_sha, done = _streaming_hash(plan["temp_path"],
                                      _hash_budget(lib))
    if not done:
        raise ValueError(
            "local archive checksum verification inconclusive "
            "(streaming budget); nothing uploaded")
    size = os.path.getsize(plan["temp_path"])
    if _s3_head(desc, key):
        raise ValueError(
            f"remote object already exists: {uri}; "
            "refusing to overwrite a remote archive")
    FP.hit("frozen.during_upload")
    import http.client
    try:
        with open(plan["temp_path"], "rb") as body:
            response = _s3_open(
                desc, "PUT", key, local_sha, body=body,
                body_len=size,
                extra_headers={"If-None-Match": "*"})
        try:
            # Drain bounded, then check against the declared
            # length: read(amt) alone reports a clean EOF on
            # a truncated body, so the comparison is what
            # detects it. A PUT success body is empty or a
            # small XML document; anything larger is refused
            # named rather than buffered.
            declared = response.headers.get(
                "Content-Length") if getattr(
                    response, "headers", None) else None
            total = 0
            while total <= 65536:
                chunk = response.read(
                    min(8192, 65537 - total))
                if not chunk:
                    break
                total += len(chunk)
            if total > 65536:
                raise ValueError(
                    f"remote S3 PUT "
                    f"s3://{desc['bucket']}/{key} failed: "
                    "response body larger than 65536 bytes; "
                    "refusing to buffer it")
            if declared is not None:
                try:
                    declared_len = int(declared)
                except (TypeError, ValueError):
                    declared_len = -1
                if declared_len != total:
                    raise ValueError(
                        f"remote S3 PUT "
                        f"s3://{desc['bucket']}/{key} "
                        f"failed: truncated response body "
                        f"({total} of {declared} declared "
                        "bytes)")
        finally:
            try:
                response.close()
            except Exception:
                pass
    except (OSError, http.client.HTTPException,
            UnicodeError) as exc:
        # A truncated/garbage PUT response body raises
        # HTTPException on read, not OSError; name it as an
        # upload failure so the lease closes with a
        # transition_fail instead of a traceback.
        creds = _s3_credentials() or ()
        raise ValueError(
            _s3_redact(
                f"remote S3 PUT s3://{desc['bucket']}/{key} "
                f"failed reading the response: "
                f"{type(exc).__name__}: {exc}",
                creds)) from None
    except _S3HttpError as exc:
        if exc.status == 412:
            raise ValueError(
                f"remote object already exists: {uri}; "
                "conditional PUT refused to overwrite a "
                "remote archive") from None
        raise
    FP.hit("frozen.after_upload_before_remote_verification")
    remote_sha, done, remote_size = _s3_get_hash(
        desc, key, _hash_budget(lib), expected_size=size)
    if not done:
        raise ValueError(
            "remote checksum verification inconclusive "
            f"(streaming budget); uploaded object left in "
            f"place at {uri} (orphan, named, not deleted), "
            "no remote_verify will be appended and the "
            "source is untouched")
    if remote_sha != local_sha or remote_size != size:
        raise ValueError(
            "remote checksum mismatch: uploaded bytes hash "
            f"{remote_sha}, local archive hashes "
            f"{local_sha}; object left in place at {uri} "
            "(named, not deleted, never overwritten), no "
            "remote_verify will be appended and the source "
            "is untouched")
    return {"kind": "s3", "remote_uri": uri,
            "remote_sha256": remote_sha,
            "bucket": desc["bucket"], "key": key,
            "prefix": desc["prefix"],
            "endpoint": desc["endpoint"],
            "endpoint_explicit": desc["endpoint_explicit"],
            "region": desc["region"]}


def _frozen_commit_guard(lib, dry_run_id, final_path,
                         archive_sha):
    """A Frozen transition_commit is INVALID unless the
    immediately preceding valid transition state for that
    dry-run includes a remote_verify with verified true and a
    non-null remote_sha256 (SKILL.md step 4). Enforced here
    against the journal, not merely by construction: the
    latest prepare for this dry-run naming this final archive
    must be followed by a remote_verify for the same archive
    whose remote_sha256 equals the archive checksum being
    committed. Returns an error string or None."""
    events = _journal_events(lib)
    prepare_at = None
    for index, ev in enumerate(events):
        pay = ev.get("payload") or {}
        if ev.get("event_type") == "transition_prepare" \
                and pay.get("dry_run_id") == dry_run_id \
                and pay.get("final_archive_path") == final_path:
            prepare_at = index
    if prepare_at is None:
        return ("no transition_prepare for this dry-run names "
                "the final archive; Frozen commit refused")
    for ev in events[prepare_at + 1:]:
        pay = ev.get("payload") or {}
        if ev.get("event_type") == "remote_verify" \
                and pay.get("archive_path") == final_path \
                and pay.get("verified") is True \
                and pay.get("remote_sha256") \
                and pay.get("remote_sha256") == archive_sha:
            return None
    return ("no verified remote_verify with matching "
            "remote_sha256 precedes this Frozen commit; the "
            "commit would be invalid and is refused")


def _publish_frozen(lib, plan, doc, remote):
    """D2 under one L1 hold, exact spec order: revalidate
    (including destination identity and the D1 remote
    checksum, re-read now); append remote_verify; rebuild and
    verify it appears; publish the local archive; guard, then
    append transition_commit; rebuild and verify; snapshot
    journal+catalog into backups/ strictly newer than the
    commit; remove the cold source archive under the
    shared-archive rule; verify absence; append
    transition_source_removed; rebuild. Returns
    (group_result, events)."""
    dry_run_id = plan["dry_run_id"]
    events = []
    group = {"from_tier": plan["from_tier"],
             "to_tier": plan["to_tier"],
             "entities": [c["entity_id"]
                          for c in plan["candidates"]],
             "prepare_event_id": plan["prepare_event_id"],
             "remote_uri": remote["remote_uri"],
             "remote_sha256": remote["remote_sha256"],
             "result": "failed"}
    commit_items = [{
        "entity_id": c["entity_id"],
        "source_sha256": c["expected_source_sha256"],
        "original_path": c["path"],
    } for c in plan["candidates"]]

    def fail(phase, reason, result="failed"):
        _discard_temp(plan)
        items = [{"entity_id": c["entity_id"], "reason": reason}
                 for c in plan["candidates"]]
        ev = _append_transition_fail(
            lib, dry_run_id, items, phase, reason)
        events.append(ev["event_id"])
        lib.rebuild_catalog()
        group["result"] = result
        group["reason"] = reason
        return group, events

    with lib.lock():
        state = lib.replay()
        if state["incomplete"]:
            group["reason"] = ("catalog "
                               "incomplete_unsupported_schema; "
                               "source untouched, temp archive "
                               "left for recovery")
            return group, events
        problems = _revalidate_plan(lib, plan, doc, state)
        # Destination identity: policy identity is already
        # revalidated, so the target cannot have changed; the
        # remote object itself is re-read and re-hashed now.
        # For S3 the endpoint/region are environment
        # configuration, so the descriptor resolved at D1 is
        # compared field by field against a fresh resolution:
        # an environment change mid-execution refuses here,
        # under L1, before remote_verify. The GET read-back
        # runs under the lock, bounded by the streaming
        # budget and socket timeouts (mirrors the local
        # re-hash under L1 reading).
        try:
            desc = _frozen_remote_target(lib)
        except CliBlocked as exc:
            desc = None
            problems.extend(exc.risks)
        if remote.get("kind") == "s3":
            if desc is not None and (
                    desc["kind"] != "s3"
                    or desc["bucket"] != remote["bucket"]
                    or desc["prefix"] != remote["prefix"]
                    or desc["endpoint"] != remote["endpoint"]
                    or desc["endpoint_explicit"]
                    != remote["endpoint_explicit"]
                    or desc["region"] != remote["region"]):
                problems.append(
                    "remote destination identity changed since "
                    "upload (endpoint, region, bucket, or "
                    "prefix)")
                desc = None
            if desc is not None:
                try:
                    remote_sha, done, _size = _s3_get_hash(
                        desc, remote["key"],
                        _hash_budget(lib))
                except ValueError as exc:
                    problems.append(
                        "remote object re-verification failed "
                        f"at revalidation: {exc}")
                    remote_sha, done = None, False
                if done and remote_sha \
                        != remote["remote_sha256"]:
                    problems.append(
                        "remote checksum changed since D1 "
                        "verification")
                elif not done and not any(
                        "re-verification failed" in problem
                        for problem in problems):
                    problems.append(
                        "remote checksum verification "
                        "inconclusive at revalidation "
                        "(streaming budget)")
        else:
            if desc is not None and (
                    desc["kind"] != "local"
                    or os.path.dirname(remote["remote_path"])
                    != desc["dir"]):
                problems.append(
                    "remote destination identity changed since "
                    "upload")
            remote_sha, done = _streaming_hash(
                remote["remote_path"], _hash_budget(lib)) \
                if os.path.isfile(remote["remote_path"]) \
                else (None, False)
            if not done:
                problems.append(
                    "remote object missing or checksum "
                    "verification inconclusive at revalidation")
            elif remote_sha != remote["remote_sha256"]:
                problems.append(
                    "remote checksum changed since D1 "
                    "verification")
        temp_sha, done = _streaming_hash(plan["temp_path"],
                                         _hash_budget(lib))
        if not done or temp_sha != remote["remote_sha256"]:
            problems.append(
                "local archive checksum does not match the "
                "verified remote checksum")
        if problems:
            return fail(
                "revalidation",
                "; ".join(problems)
                + "; uploaded remote object left in place at "
                + (remote.get("remote_path")
                   or remote["remote_uri"])
                + " (orphan, named, not deleted)")
        # G3: frozen_transition gate at the D2 point.
        require_capability("frozen_transition")
        FP.hit("frozen.after_remote_verification_before_remote_verify_event")
        ev = lib._append_unlocked(
            "remote_verify", _transition_envelope(commit_items),
            {"archive_path": plan["final_path"],
             "remote_uri": remote["remote_uri"],
             "remote_sha256": remote["remote_sha256"],
             "verified": True})
        events.append(ev["event_id"])
        group["remote_verify_event_id"] = ev["event_id"]
        state2 = lib.rebuild_catalog()
        verified = not state2["incomplete"] and (
            (state2.get("remote_verified") or {}).get(
                plan["final_path"]) or {}).get(
                    "verified") is True
        if not verified:
            group["result"] = "partial"
            group["reason"] = ("remote_verify not visible in "
                               "rebuilt catalog; source not "
                               "removed, local archive not "
                               "published")
            return group, events
        FP.hit("frozen.after_remote_verify_before_commit")
        os.rename(plan["temp_path"], plan["final_path"])
        fsync_dir(os.path.dirname(plan["final_path"]))
        FP.hit("transition.after_publication_before_commit")
        archive_sha = sha256_file(plan["final_path"])
        guard = _frozen_commit_guard(
            lib, dry_run_id, plan["final_path"], archive_sha)
        if guard:
            return fail("commit", guard, result="partial")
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
        state3 = lib.rebuild_catalog()
        verified = not state3["incomplete"] and all(
            (state3["records"].get(c["entity_id"]) or {}).get(
                "archive_path") == plan["final_path"]
            and (state3["records"].get(c["entity_id"]) or {}).get(
                "tier") == "Frozen"
            for c in plan["candidates"])
        if not verified:
            group["result"] = "partial"
            group["reason"] = ("committed Frozen transition not "
                               "visible in rebuilt catalog; "
                               "source not removed")
            return group, events
        FP.hit("frozen.after_commit_before_backup")
        try:
            backup_paths = _snapshot_backup(lib, dry_run_id)
        except (ValueError, OSError) as exc:
            # Commit without snapshot is BLOCKED_REQUIRES_
            # OPERATOR; source removal does not proceed and
            # the snapshot is completed explicitly, never
            # silently (doctor names the state).
            group["result"] = "partial"
            group["reason"] = (
                f"Frozen commit durable but backup snapshot "
                f"failed: {exc}; BLOCKED_REQUIRES_OPERATOR, "
                "complete it with backup complete before new "
                "Frozen work; cold source retained")
            group["classification"] = \
                "BLOCKED_REQUIRES_OPERATOR"
            return group, events
        group["backup_paths"] = backup_paths
        FP.hit("transition.after_rebuild_before_source_removal")
        # Cold source removal under the shared-archive rule:
        # a bundle whose sharers are not all in this group is
        # retained intact (the eligible members were repackaged
        # into the dedicated Frozen archive); a bundle fully
        # covered is removed.
        state4 = lib.replay()
        removal_problems = []
        delete_paths = []
        retained = []
        for pit in plan["prepare_items"]:
            src = pit["source_path"]
            sharers = {eid for eid, rec
                       in state4["records"].items()
                       if rec.get("archive_path") == src
                       and not rec.get("deleted")}
            if sharers - plan["group_ids"]:
                if src not in retained:
                    retained.append(src)
                continue
            if src not in delete_paths:
                delete_paths.append(src)
        removed_paths = []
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
            if os.path.exists(src) and src not in removed_paths:
                removal_problems.append(
                    f"source still present after removal: {src}")
        if removal_problems:
            reason = ("Frozen archive published, verified "
                      "remote, and committed; cold source "
                      "retained: "
                      + "; ".join(removal_problems))
            items = [{"entity_id": c["entity_id"],
                      "reason": reason}
                     for c in plan["candidates"]]
            ev = _append_transition_fail(
                lib, dry_run_id, items, "source_removal", reason)
            events.append(ev["event_id"])
            lib.rebuild_catalog()
            group["result"] = "partial"
            group["reason"] = reason
            group["removed_paths"] = removed_paths
            group["retained_shared_archives"] = retained
            return group, events
        FP.hit("transition.after_removal_before_source_"
               "removed_event")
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
        group["retained_shared_archives"] = retained
        lib.rebuild_catalog()
        group["result"] = "completed"
        return group, events


def _execute_deletion_locked(lib, doc, args):
    """D4 execute deletion. Caller holds L1 and has just consumed
    the dry-run. Every item is revalidated against the frozen
    expectations before anything is removed (all verdicts
    before any deletion, as in B4); skipped items are closed
    with transition_fail so recovery never has to guess. G3
    (deletion capability + deletion_enabled) is enforced
    immediately before physical removal. Removal is verified
    absent, then one tombstone per entity is appended and the
    catalog rebuilt. Deletion is never silent and never a side
    effect; a reheat since dry-run creation changes the
    governing event and stale-skips the item -- the earlier
    approval never carries across reheat."""
    dry_run_id = doc["dry_run_id"]
    candidates = doc["candidates"]
    group_ids = {c["entity_id"] for c in candidates}
    state = lib.replay()
    events = _journal_events(lib)
    latest_state_defining = {}
    for ev in events:
        if ev.get("event_type") in (
                "create", "update", "reheat", "checksum_backfill",
                "transition_commit", "suspect_clear", "pin",
                "unpin"):
            latest_state_defining[ev.get("entity_id")] = \
                ev.get("event_type")
        if ev.get("event_type") == "transition_commit":
            for it in (ev.get("payload") or {}).get("items", []):
                latest_state_defining[it["entity_id"]] = \
                    "transition_commit"
    eligible, skipped = [], []
    for cand in candidates:
        eid = cand["entity_id"]
        rec = state["records"].get(eid)
        reasons = []
        if rec is None:
            reasons.append("no catalog record")
            skipped.append({"entity_id": eid,
                            "reason": "; ".join(reasons)})
            continue
        if state["evaluated"].get(eid) != \
                cand["evaluated_event_id"]:
            if latest_state_defining.get(eid) == "reheat":
                reasons.append(
                    "entity was reheated after this deletion "
                    "dry-run was created; the approval does not "
                    "carry across reheat and a new deletion "
                    "dry-run is required")
            else:
                reasons.append(
                    "governing event changed since dry-run")
        if rec.get("sha256") != cand["expected_source_sha256"]:
            reasons.append("recorded checksum differs from "
                           "frozen expectation")
        if rec.get("size") != cand["expected_size"]:
            reasons.append("recorded size differs from frozen "
                           "expectation")
        physical = rec.get("archive_path") or \
            rec.get("path_or_root") or ""
        if os.path.realpath(physical) != cand["path"]:
            reasons.append("physical path differs from frozen "
                           "expectation")
        reasons.extend(_delete_blockers(
            lib, state, rec, group_ids,
            own_dry_run_id=dry_run_id))
        if not reasons:
            # Current verified checksum, against the bytes
            # themselves: zone file directly, archived member
            # through hostile-archive validation first.
            archive = rec.get("archive_path")
            try:
                if archive:
                    manifest, kind, members = _read_manifest(
                        lib, archive)
                    entry = next(
                        (e for e in manifest["entries"]
                         if e.get("entity_id") == eid), None)
                    member = next(
                        (m for m in members
                         if entry is not None and m["name"]
                         == entry.get("archive_member")), None)
                    if entry is None or member is None:
                        reasons.append(
                            "archive manifest has no member "
                            "for this entity")
                    else:
                        size, sha = _stream_member(
                            lib, archive, kind, member, None)
                        if size != cand["expected_size"] or \
                                sha != cand[
                                    "expected_source_sha256"]:
                            reasons.append(
                                "archived member checksum "
                                "differs from frozen "
                                "expectation")
                else:
                    sha, done = _streaming_hash(
                        cand["path"], _hash_budget(lib))
                    if not done:
                        reasons.append(
                            "checksum verification "
                            "inconclusive (streaming budget)")
                    elif sha != cand["expected_source_sha256"]:
                        reasons.append(
                            "file checksum changed since "
                            "dry-run")
            except (ValueError, OSError) as exc:
                reasons.append(f"verification refused: {exc}")
        if reasons:
            skipped.append({"entity_id": eid,
                            "reason": "; ".join(reasons)})
        else:
            eligible.append(cand)
    appended = []
    if skipped:
        ev = _append_transition_fail(
            lib, dry_run_id, skipped, "revalidation",
            "deletion candidate stale or blocked at execution")
        appended.append(ev["event_id"])
    deletions = []
    removal_failed = []
    if eligible:
        # G3 immediately before physical removal.
        require_capability("deletion")
        _deletion_precondition(lib)
        delete_paths = []
        for cand in eligible:
            if cand["path"] not in delete_paths:
                delete_paths.append(cand["path"])
        removed_paths = []
        failed_paths = {}
        for path in delete_paths:
            try:
                os.remove(path)
                _fsync_parent(path)
                removed_paths.append(path)
            except OSError as exc:
                failed_paths[path] = str(exc)
        for path in delete_paths:
            if os.path.exists(path) and \
                    path not in failed_paths:
                failed_paths[path] = "still present after removal"
        FP.hit("delete.after_removal_before_tombstone")
        reason_text = args.reason or (
            "operator-approved deletion under dry-run "
            + dry_run_id)
        for cand in eligible:
            if cand["path"] in failed_paths:
                removal_failed.append({
                    "entity_id": cand["entity_id"],
                    "reason": "physical removal failed: "
                              + failed_paths[cand["path"]]})
                continue
            ev = lib._append_unlocked(
                "tombstone", cand["entity_id"],
                {"reason": reason_text,
                 "dry_run_id": dry_run_id,
                 "removed_path": cand["path"]})
            appended.append(ev["event_id"])
            deletions.append({
                "entity_id": cand["entity_id"],
                "tombstone_event_id": ev["event_id"],
                "removed_path": cand["path"]})
        if removal_failed:
            ev = _append_transition_fail(
                lib, dry_run_id, removal_failed, "deletion",
                "physical removal failed; no tombstone "
                "appended for these items")
            appended.append(ev["event_id"])
    lib.rebuild_catalog()
    risks = [f"skipped {item['entity_id']}: {item['reason']}"
             for item in skipped]
    risks += [f"removal failed {item['entity_id']}: "
               f"{item['reason']}" for item in removal_failed]
    if deletions and not skipped and not removal_failed:
        result = "completed"
    elif deletions:
        result = "partial"
    else:
        result = "blocked"
    return envelope(
        result, "execute", events=appended,
        entities=[d["entity_id"] for d in deletions],
        risks=risks,
        next_action=("dry-run create" if result == "blocked"
                     else None),
        **{"dry_run_id": dry_run_id, "consumed": True,
           "approved_by": args.approved_by,
           "deletions": deletions,
           "removed_paths": sorted(
               {d["removed_path"] for d in deletions}),
           "skipped": skipped})


def cmd_backup_complete(lib, args):
    """Explicit operator completion of a Frozen backup snapshot
    (pk-000415 row D2): a Frozen commit without its complete
    snapshot (both journal and catalog halves; partial
    coverage is debt) is BLOCKED_REQUIRES_OPERATOR and blocks
    new Frozen work until the operator completes it here, with
    confirmation naming the dry-run and the approver. Under
    that confirmation a missing half is written and a
    non-covering half is replaced atomically, each named in
    the envelope risks; a covering half is never overwritten.
    Never completed silently by recovery or by the next Frozen
    transition."""
    missing = [name for name, value in (
        ("--confirm-dry-run", args.confirm_dry_run),
        ("--approved-by", args.approved_by)) if not value]
    if missing:
        raise CliBlocked(
            ["backup complete requires explicit confirmation "
             "naming the dry-run ID and the approver; missing: "
             + ", ".join(missing)],
            next_action="backup complete")
    if args.confirm_dry_run != args.dry_run:
        raise CliBlocked(
            ["--confirm-dry-run does not name the dry-run "
             "whose backup is being completed"])
    require_capability("frozen_transition")
    require_active(lib, "backup complete")

    def body(lib, state):
        events = _journal_events(lib)
        commits = _frozen_commits_by_dry_run(events).get(
            args.dry_run) or []
        if not commits:
            raise CliBlocked(
                [f"no Frozen transition_commit for dry-run "
                 f"{args.dry_run}; nothing to complete"])
        commit = commits[-1]
        if args.dry_run not in _frozen_backup_debt(lib, events):
            raise CliBlocked(
                [f"backup snapshot for dry-run {args.dry_run} "
                 "already covers its Frozen commit (journal "
                 "and catalog halves); refusing to overwrite "
                 "it"])
        try:
            paths, actions = _complete_backup_snapshot(
                lib, args.dry_run, commits)
        except (ValueError, OSError) as exc:
            raise CliBlocked(
                [f"backup snapshot failed: {exc}; remedy: "
                 "remove or repair the obstructing snapshot "
                 "path under backups/ for dry-run "
                 f"{args.dry_run}, then re-run backup complete "
                 "with the same explicit confirmation"],
                next_action="backup complete")
        return {"events": [], "entities": [],
                "risks": ["late backup completion: snapshot "
                          "taken by explicit operator action "
                          "after the Frozen commit, not inside "
                          "the transition"] + actions,
                "extra": {"dry_run_id": args.dry_run,
                          "commit_event_id":
                              commit["event_id"],
                          "backup_paths": paths,
                          "approved_by": args.approved_by}}

    return transact(lib, "backup complete", body,
                    gate="frozen_transition")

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
    actions = {c["proposed_action"] for c in doc["candidates"]}
    for action in sorted(actions):
        if action not in ACTION_GATE:
            raise CliBlocked(
                [f"dry-run action {action!r} is not a known "
                 "action in this CLI build and this dry-run "
                 "was not consumed"])
        require_capability(ACTION_GATE[action])  # G2, pre-lock
    if len(actions) != 1:
        raise CliBlocked(
            ["dry-run mixes actions "
             + ", ".join(sorted(actions))
             + "; one approval authorizes one action and this "
               "dry-run was not consumed"])
    action = next(iter(actions))
    require_active(lib, "execute")
    # Release D preconditions are checked before consumption so
    # a refused execution never burns the approval.
    if action == "Frozen":
        _frozen_remote_target(lib)
        _require_no_frozen_backup_debt(lib)
    elif action == "delete":
        _deletion_precondition(lib)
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
        if action == "delete":
            return _execute_deletion_locked(lib, doc, args)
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
            remote = None
            if plan["to_tier"] == "Frozen":
                # D1 under the lease: upload + remote verify,
                # nothing appended.
                remote = _upload_frozen(lib, plan)
        except (ValueError, OSError) as exc:
            if plan["to_tier"] == "Frozen" and \
                    "remote" in str(exc):
                phase = "remote_upload"
                reason = f"Frozen upload/verification failed: {exc}"
            else:
                phase = "build"
                reason = (f"archive build/verification failed: "
                          f"{exc}")
            events.extend(_fail_plan(lib, plan, phase, reason))
            group_results.append({
                "from_tier": key[1], "to_tier": key[0],
                "entities": [c["entity_id"]
                             for c in plan["candidates"]],
                "prepare_event_id": plan["prepare_event_id"],
                "result": "failed", "reason": reason})
            continue
        if plan["to_tier"] == "Frozen":
            group, group_events = _publish_frozen(
                lib, plan, doc, remote)
        else:
            group, group_events = _publish_commit_remove(
                lib, plan, doc)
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

# ---------------------------------------------------------------------
# A21 intake survey / A22 intake wave / A23 checkpoint write
# (deferred Release A rows, implemented after Release D)
# ---------------------------------------------------------------------

def _policy_int_map(policy, field, required):
    value = policy.get(field)
    if not isinstance(value, dict):
        raise CliBlocked([f"policy {field} is missing or not an "
                          "object; refusing to guess intake limits"])
    out = {}
    for key in required:
        item = value.get(key)
        if not isinstance(item, int) or isinstance(item, bool) \
                or item < 0:
            raise CliBlocked([f"policy {field}.{key} is missing or "
                              "not a non-negative integer; refusing "
                              "to guess intake limits"])
        out[key] = item
    return out


def _registered_project_roots(state):
    roots = {}
    for eid, rec in state["records"].items():
        if rec.get("kind") == "project" and not rec.get("deleted") \
                and rec.get("path_or_root"):
            roots[os.path.realpath(rec["path_or_root"])] = eid
    return roots


def _scan_intake_tree(root, policy, registered_roots,
                      apply_file_limits, exclude_project_like):
    """Bounded read-only walk of one intake/survey root.

    Returns {files[{path,size,mtime}], trees_not_entered[{path,
    reason}], project_like_trees[{path,evidence,registered}],
    partial, limit_hit}. Honours scan_exclusions, staging
    exclusion, scan_limits.max_depth and max_seconds; survey also
    honours max_files/max_bytes (apply_file_limits), wave
    enumeration does not -- its cap is max_per_wave and the
    remainder count must be honest. Symlinks are never followed.
    Project-like trees (a .git entry or a lorekeeper shard) are
    named, never registered; wave excludes their files from the
    intake population, survey counts them."""
    limits = _policy_int_map(
        policy, "scan_limits",
        ("max_depth", "max_files", "max_bytes", "max_seconds"))
    exclusions = set(policy.get("scan_exclusions") or [])
    root_real = os.path.realpath(root)
    files, not_entered, project_like = [], [], []
    state = {"bytes": 0, "partial": False, "limit_hit": None,
             "started": time.monotonic()}

    def note(path, reason):
        not_entered.append({"path": path, "reason": reason})

    def project_evidence(dirpath):
        if os.path.lexists(os.path.join(dirpath, ".git")):
            return "git"
        if os.path.isdir(os.path.join(
                dirpath, ".artifact-lorekeeper")):
            return "lorekeeper_shard"
        return None

    def walk(dirpath, depth):
        if state["limit_hit"]:
            return
        if time.monotonic() - state["started"] \
                > limits["max_seconds"]:
            state["partial"] = True
            state["limit_hit"] = "max_seconds"
            note(dirpath, "scan_limit_max_seconds")
            return
        evidence = project_evidence(dirpath)
        is_root = os.path.realpath(dirpath) == root_real
        if evidence or os.path.realpath(dirpath) in registered_roots:
            project_like.append({
                "path": dirpath,
                "evidence": evidence or "registered_project",
                "registered": os.path.realpath(dirpath)
                in registered_roots})
            if exclude_project_like and not is_root:
                note(dirpath, "project_like_tree_not_intake")
                return
        try:
            with os.scandir(dirpath) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError:
            state["partial"] = True
            note(dirpath, "unreadable")
            return
        for entry in entries:
            if state["limit_hit"]:
                return
            path = os.path.join(dirpath, entry.name)
            if entry.name in exclusions:
                note(path, "scan_exclusion")
                continue
            if entry.name.startswith(sweep_mod.STAGING_PREFIX):
                note(path, "staging_excluded")
                continue
            try:
                is_link = entry.is_symlink()
                is_dir = entry.is_dir(follow_symlinks=False)
                is_file = entry.is_file(follow_symlinks=False)
            except OSError:
                state["partial"] = True
                note(path, "stat_error")
                continue
            if is_link:
                note(path, "symlink_not_followed")
                continue
            if is_dir:
                if depth + 1 > limits["max_depth"]:
                    state["partial"] = True
                    note(path, "depth_limit")
                    continue
                walk(path, depth + 1)
                continue
            if not is_file:
                state["partial"] = True
                note(path, "not_regular_file")
                continue
            if depth > limits["max_depth"]:
                state["partial"] = True
                note(path, "depth_limit")
                continue
            try:
                st = entry.stat(follow_symlinks=False)
            except OSError:
                state["partial"] = True
                note(path, "stat_error")
                continue
            if apply_file_limits:
                if len(files) >= limits["max_files"]:
                    state["partial"] = True
                    state["limit_hit"] = "max_files"
                    note(path, "scan_limit_max_files")
                    return
                if state["bytes"] + st.st_size > limits["max_bytes"]:
                    state["partial"] = True
                    state["limit_hit"] = "max_bytes"
                    note(path, "scan_limit_max_bytes")
                    return
            state["bytes"] += st.st_size
            files.append({"path": path, "size": st.st_size,
                          "mtime": st.st_mtime})

    walk(root_real, 0)
    return {"files": files, "trees_not_entered": not_entered,
            "project_like_trees": project_like,
            "partial": state["partial"],
            "limit_hit": state["limit_hit"]}


def _intake_roots(lib, state, explicit):
    zone = _managed_zone(lib)
    registered = _registered_project_roots(state)
    if explicit:
        roots = explicit
    else:
        if not zone:
            raise CliBlocked(["policy managed_zone is not set"],
                             next_action="policy approve")
        roots = [zone] + sorted(registered)
    home_real = os.path.realpath(lib.home)
    candidates = []
    for root in roots:
        real = os.path.realpath(root)
        if not os.path.isdir(real):
            raise CliBlocked([f"intake root is not a directory: "
                              f"{root}"])
        if real == home_real or _inside(real, home_real) \
                or _inside(home_real, real):
            raise CliBlocked(
                [f"intake root overlaps the library home: {root}; "
                 "the library home is never surveyed or intaken"])
        candidates.append(real)
    # Order-independent containment dedupe: keep each ancestor root
    # and drop roots nested under ANY other candidate, whether the
    # descendant was listed before or after its ancestor. Keeping a
    # child-first root as well would count its files twice.
    out = []
    for real in candidates:
        if real in out:
            continue
        if any(other != real and _inside(real, other)
               for other in candidates):
            continue
        out.append(real)
    return out, registered


def cmd_intake_survey(lib, args):
    """A21 intake survey: read-only cold-start survey.

    No lock, no journal append, no access events, no zone
    touching; the only write is the survey report in reports/,
    atomically. ACTIVE policy is a spec precondition. On an
    incomplete_unsupported_schema journal the survey refuses
    (fail-closed): cataloged/uncataloged derivation and the
    registered-project set cannot be trusted, and intake itself
    is blocked until a supporting runtime takes over."""
    require_initialized(lib, "intake survey")
    act = require_active(lib, "intake survey")
    policy = act["policy"]
    state = lib.replay()
    if state["incomplete"]:
        return envelope(
            "blocked", "intake survey",
            risks=["catalog incomplete_unsupported_schema at "
                   f"journal line {state['unsupported_at']}; "
                   "survey refused rather than deriving counts "
                   "from an untrusted catalog"],
            next_action="doctor")
    roots, registered = _intake_roots(lib, state, args.roots)
    events = sweep_mod._effective_events(lib)
    cataloged_paths = sweep_mod._create_paths(lib, events)
    for rec in state["records"].values():
        if rec.get("kind") == "artifact" and rec.get("path_or_root"):
            cataloged_paths.add(rec["path_or_root"])
    now = datetime.now(timezone.utc)
    hot = policy.get("hot_days", 30)
    warm = policy.get("warm_days", 90)
    cold = policy.get("cold_days", 365)
    if not all(isinstance(v, int) and not isinstance(v, bool)
               and v >= 0 for v in (hot, warm, cold)):
        raise CliBlocked(["policy hot_days/warm_days/cold_days "
                          "are not non-negative integers; refusing "
                          "to guess age bands"])
    counts = {"total_files": 0, "total_bytes": 0,
              "cataloged_files": 0, "uncataloged_files": 0,
              "per_folder": {}, "per_type": {},
              "per_age_band": {"hot": 0, "warm": 0, "cold": 0,
                               "frozen": 0},
              "future_mtime_files": 0}
    trees_not_entered, project_like = [], []
    partial, limit_hit = False, None
    for root in roots:
        scan = _scan_intake_tree(root, policy, registered,
                                 apply_file_limits=True,
                                 exclude_project_like=False)
        trees_not_entered.extend(scan["trees_not_entered"])
        project_like.extend(scan["project_like_trees"])
        partial = partial or scan["partial"]
        limit_hit = limit_hit or scan["limit_hit"]
        for item in scan["files"]:
            path, size = item["path"], item["size"]
            counts["total_files"] += 1
            counts["total_bytes"] += size
            if path in cataloged_paths:
                counts["cataloged_files"] += 1
            else:
                counts["uncataloged_files"] += 1
            folder = os.path.dirname(path)
            slot = counts["per_folder"].setdefault(
                folder, {"files": 0, "bytes": 0})
            slot["files"] += 1
            slot["bytes"] += size
            ext = os.path.splitext(path)[1].lower() or "(none)"
            slot = counts["per_type"].setdefault(
                ext, {"files": 0, "bytes": 0})
            slot["files"] += 1
            slot["bytes"] += size
            age_days = (now.timestamp() - item["mtime"]) / 86400.0
            if age_days < 0:
                counts["future_mtime_files"] += 1
                band = "hot"
            elif age_days < hot:
                band = "hot"
            elif age_days < warm:
                band = "warm"
            elif age_days < cold:
                band = "cold"
            else:
                band = "frozen"
            counts["per_age_band"][band] += 1
    reports_dir = os.path.join(lib.home, "reports")
    os.makedirs(reports_dir, exist_ok=True)
    stamp = now.strftime("%Y%m%dT%H%M%SZ")
    report_path = os.path.join(
        reports_dir,
        f"intake-survey-{stamp}-{os.urandom(3).hex()}.json")
    report = {
        "generated_utc": iso(now),
        "roots": roots,
        "counts": counts,
        "age_band_thresholds_days": {"hot": hot, "warm": warm,
                                     "cold": cold},
        "trees_not_entered": trees_not_entered,
        "project_like_trees": project_like,
        "partial": partial,
        "limit_hit": limit_hit,
        "note": "maintenance survey: no access events, no "
                "activity refresh, no journal append; "
                "project-like trees are named, never registered "
                "by intake",
    }
    atomic_write(report_path,
                 (json.dumps(report, indent=1, sort_keys=True)
                  + "\n").encode("utf-8"))
    risks = []
    if partial:
        risks.append(
            "survey coverage is partial"
            + (f" (limit {limit_hit})" if limit_hit else "")
            + "; trees_not_entered names what was not counted")
    unregistered = [p["path"] for p in project_like
                    if not p["registered"]]
    if unregistered:
        risks.append("project-like trees not registered (intake "
                     "never registers silently): "
                     + ", ".join(unregistered))
    return envelope(
        "partial" if partial else "read-only", "intake survey",
        risks=risks,
        next_action="intake wave" if counts["uncataloged_files"]
        else None,
        **{"counts": counts,
               "trees_not_entered": trees_not_entered,
               "project_like_trees": project_like,
               "roots": roots,
               "partial": partial,
               "limit_hit": limit_hit,
               "report_path": report_path})


def _sanitize_summary(name):
    cleaned = "".join(ch if ch.isprintable() else " "
                      for ch in name).strip()
    return (cleaned or "unnamed")[:200]


def cmd_intake_wave(lib, args):
    """A22 intake wave: catalog one wave of legacy entries.

    Population: uncataloged regular files under the root (the
    managed zone by default; an explicit root must lie inside
    it -- project roots are registered, never intaken as loose
    artifacts). Wave floor per policy: at least all files
    modified within min_recent_days or the min_recent_count most
    recent, whichever is larger, capped at max_per_wave. Legacy
    creates carry no hash and filename-inferred summaries;
    content is never read. The remainder is journaled as exactly
    one intake_backlog; a wave that drains the population on a
    COMPLETE enumeration journals count 0, returning the root (and
    any descendant roots its enumeration covered) to the sweep. A
    partial enumeration never journals a clearing count 0: the
    uncounted population may still hold files, so the backlog
    stays outstanding until a complete enumeration proves the
    population drained. No restructuring, no project
    registration."""
    require_initialized(lib, "intake wave")
    require_capability("catalog")

    def body(lib, state):
        policy = lib.policy()
        wave_cfg = _policy_int_map(
            policy, "wave",
            ("min_recent_days", "min_recent_count", "max_per_wave"))
        if wave_cfg["max_per_wave"] < 1:
            raise CliBlocked(["policy wave.max_per_wave must be "
                              "at least 1"])
        zone = _managed_zone(lib)
        if not zone or not os.path.isdir(zone):
            raise CliBlocked(["managed zone is not a directory: "
                              f"{zone}"])
        root = os.path.realpath(args.root) if args.root \
            else os.path.realpath(zone)
        zone_real = os.path.realpath(zone)
        if root != zone_real and not _inside(root, zone_real):
            raise CliBlocked(
                [f"intake wave root {root} is outside the managed "
                 "zone; project roots are registered (project "
                 "register), never intaken as loose artifacts"])
        if not os.path.isdir(root):
            raise CliBlocked([f"intake wave root is not a "
                              f"directory: {root}"])
        registered = _registered_project_roots(state)
        scan = _scan_intake_tree(root, policy, registered,
                                 apply_file_limits=False,
                                 exclude_project_like=True)
        root_project_like = [p for p in scan["project_like_trees"]
                             if os.path.realpath(p["path"]) == root]
        if root_project_like:
            raise CliBlocked(
                [f"intake wave root {root} is itself a "
                 "project-like tree ("
                 + root_project_like[0]["evidence"]
                 + "); register it as a project instead of "
                   "intaking its files as loose artifacts"],
                next_action="project register")
        events = sweep_mod._effective_events(lib)
        cataloged_paths = sweep_mod._create_paths(lib, events)
        for rec in state["records"].values():
            if rec.get("kind") == "artifact" \
                    and rec.get("path_or_root"):
                cataloged_paths.add(rec["path_or_root"])
        population = [f for f in scan["files"]
                      if f["path"] not in cataloged_paths]
        population.sort(key=lambda f: (-f["mtime"], f["path"]))
        now_ts = time.time()
        recent = sum(
            1 for f in population
            if now_ts - f["mtime"]
            <= wave_cfg["min_recent_days"] * 86400)
        floor = max(recent,
                    min(wave_cfg["min_recent_count"],
                        len(population)))
        take = min(floor, wave_cfg["max_per_wave"],
                   len(population))
        prior_backlogs = [
            ev for ev in events
            if ev.get("event_type") == "intake_backlog"
            and isinstance(ev.get("payload"), dict)
            and os.path.realpath(ev["payload"].get("root") or "")
            == root]
        outstanding_map = sweep_mod._outstanding_backlogs(events)
        exact_outstanding = outstanding_map.get(root)
        descendant_outstanding = {
            r: pay for r, pay in outstanding_map.items()
            if r != root and sweep_mod._under(r, root)}
        wave_number = len(prior_backlogs) + 1
        appended, entities, vanished = [], [], 0
        for item in population[:take]:
            path = item["path"]
            try:
                size = os.path.getsize(path)
            except OSError:
                vanished += 1
                continue
            entity_id = new_entity_id("art")
            ev = lib._append_unlocked(
                "create", entity_id,
                {"path": path, "size": size, "sha256": None,
                 "hash_status": "legacy_unverified",
                 "summary": _sanitize_summary(
                     os.path.basename(path)),
                 "summary_evidence": "filename_inferred",
                 "refs": [], "legacy": True, "origin": "legacy"},
                evidence="inferred")
            appended.append(ev["event_id"])
            entities.append(entity_id)
        cataloged = len(entities)
        remainder = len(population) - cataloged - vanished
        # Journal exactly one intake_backlog whenever the wave
        # leaves work outstanding or clears a prior backlog:
        # - remainder > 0: the measured remainder (a lower bound
        #   when enumeration was partial);
        # - remainder == 0 but enumeration partial: NEVER a
        #   clearing count 0. The enumerated population drained,
        #   but trees not entered may still hold uncataloged
        #   files, so the backlog stays outstanding. The recorded
        #   count carries the prior exact-root backlog forward, or
        #   1 as an outstanding-coverage marker when there was no
        #   prior backlog; the reason says it is not a measured
        #   exact file count.
        # - remainder == 0 on a complete enumeration: count 0,
        #   clearing this root and, by the derivation rule, every
        #   descendant backlog this enumeration covered.
        journaled_count = None
        if remainder > 0:
            journaled_count = remainder
        elif scan["partial"]:
            journaled_count = max(
                1,
                exact_outstanding["unprocessed_count"]
                if exact_outstanding else 0)
        elif exact_outstanding or descendant_outstanding:
            journaled_count = 0
        backlog_event = None
        if journaled_count is not None:
            if remainder > 0:
                reason = (
                    f"wave {wave_number} cataloged {cataloged} of "
                    f"{len(population)} uncataloged files; "
                    f"{remainder} remain for later waves")
                if scan["partial"]:
                    reason += ("; enumeration was partial, "
                               "remainder is a lower bound")
            elif scan["partial"]:
                reason = (
                    f"wave {wave_number} cataloged all "
                    f"{len(population)} enumerated uncataloged "
                    "files, but enumeration was partial; the "
                    "uncounted population may still hold files, "
                    "so the backlog is NOT cleared and stays "
                    "outstanding until a complete enumeration "
                    "proves the population drained; recorded "
                    f"count {journaled_count} is "
                    + ("the prior backlog carried forward, not a "
                       "newly measured exact count"
                       if exact_outstanding else
                       "an outstanding-coverage marker, not a "
                       "measured exact file count"))
            else:
                reason = (
                    f"wave {wave_number} drained the intake "
                    "population on a complete enumeration; "
                    "backlog cleared, root returns to the sweep")
                if descendant_outstanding:
                    reason += (
                        "; descendant backlog root(s) covered by "
                        "this enumeration are cleared too: "
                        + ", ".join(sorted(descendant_outstanding)))
            ev = lib._append_unlocked(
                "intake_backlog", "sys_journal",
                {"root": root,
                 "unprocessed_count": journaled_count,
                 "reason": reason},
                evidence="read")
            appended.append(ev["event_id"])
            backlog_event = ev["event_id"]
        backlog_count = journaled_count or 0
        # Crash boundary: wave appends durable, rebuild not yet
        # run. The next wave continues from journal state --
        # created paths are excluded, the backlog count shrinks.
        FP.hit("intake.between_waves")
        risks = []
        if remainder > 0:
            risks.append(
                f"{remainder} uncataloged files remain under "
                f"{root}; journaled as one intake_backlog and "
                "deferred from the sweep to intake")
        if scan["partial"]:
            risks.append(
                "intake enumeration was partial"
                + (f" (limit {scan['limit_hit']})"
                   if scan["limit_hit"] else "")
                + ("; remainder is a lower bound, trees_not_"
                   "entered names the rest"
                   if remainder > 0 else
                   "; enumerated population drained but the "
                   "backlog was NOT cleared -- it stays "
                   "outstanding until a complete enumeration "
                   "proves the population drained"))
        unregistered = [p["path"]
                        for p in scan["project_like_trees"]
                        if not p["registered"]]
        if unregistered:
            risks.append(
                "project-like trees excluded from intake and "
                "not registered silently: "
                + ", ".join(unregistered))
        if vanished:
            risks.append(f"{vanished} population files vanished "
                         "before cataloging and were skipped")
        return {
            "events": appended,
            "entities": entities,
            "risks": risks,
            "next_action": "intake wave" if backlog_count > 0
            else None,
            "result": "partial" if (backlog_count > 0
                                    or scan["partial"])
            else "completed",
            "extra": {
                "cataloged_count": cataloged,
                "backlog_count": backlog_count,
                "wave": wave_number,
                "root": root,
                "population_count": len(population),
                "floor": floor,
                "backlog_event_id": backlog_event,
                "trees_not_entered": scan["trees_not_entered"],
                "project_like_trees":
                    scan["project_like_trees"],
                "partial": scan["partial"],
                "limit_hit": scan["limit_hit"],
            }}

    return transact(lib, "intake wave", body, gate="catalog")


def cmd_checkpoint_write(lib, args):
    """A23 checkpoint write: snapshot + checkpoint event.

    The snapshot (backups/, atomic) carries the replay records
    exactly as core.write_checkpoint has always written them,
    including origin, _legacy, evaluated and activity bookkeeping;
    the checkpoint event names it with its sha256 and the journal
    position it covers. Replay consumption is core's hardened
    _checkpoint_start: any doubt falls closed to full replay.
    The write refuses, publishing neither snapshot nor event,
    when the checkpoint it would record could not be used: a
    malformed final journal line (up_to_line_number would point
    at it and up_to_event_id could not match it) or a snapshot
    record replay would reject (an artifact without a valid
    origin, as a dangling supersede derives). Publishing an
    unusable checkpoint risk-free would pretend coverage."""
    require_initialized(lib, "checkpoint write")
    require_capability("catalog")

    def body(lib, state):
        snap = {"records": {}}
        for eid, rec in state["records"].items():
            keep = {k: v for k, v in rec.items()
                    if not k.startswith("_")}
            keep["_legacy"] = bool(rec.get("_legacy"))
            keep["_evaluated"] = state["evaluated"].get(eid)
            keep["_activity_max"] = state["activity"].get(eid)
            snap["records"][eid] = keep
        lines = lib._read_journal_lines()
        up_to_line = len(lines)
        up_to_event = lib._last_event_id()
        if up_to_line < 1 or not up_to_event:
            raise CliBlocked(["journal is empty; nothing to "
                              "checkpoint"])
        problems = []
        _idx, _raw, last_obj, last_bad = \
            _parse_journal_lines(lib)[-1]
        if last_bad or last_obj is None:
            problems.append(
                f"final journal line {up_to_line} is malformed; "
                "up_to_line_number would point at it and "
                f"up_to_event_id {up_to_event!r} cannot match it")
        elif last_obj.get("event_id") != up_to_event:
            problems.append(
                f"final journal line {up_to_line} event "
                f"{last_obj.get('event_id')!r} does not match "
                f"up_to_event_id {up_to_event!r}")
        problems.extend(_checkpoint_snapshot_problems(snap))
        if problems:
            raise CliBlocked(
                ["checkpoint write refused: the checkpoint "
                 "would be unusable by replay; no snapshot or "
                 "checkpoint event was published"]
                + problems,
                next_action="doctor")
        backups_dir = os.path.join(lib.home, "backups")
        os.makedirs(backups_dir, exist_ok=True)
        rel = (f"backups/checkpoint-{up_to_line + 1}-"
               f"{os.urandom(4).hex()}.json")
        data = dump_compact(snap).encode("utf-8")
        atomic_write(os.path.join(lib.home, rel), data)
        # Crash boundary: orphan snapshot, no checkpoint event;
        # replay never references it.
        FP.hit("checkpoint.after_snapshot_before_append")
        ev = lib._append_unlocked(
            "checkpoint", "sys_journal",
            {"snapshot_path": rel,
             "catalog_sha256": sha256_bytes(data),
             "up_to_event_id": up_to_event,
             "up_to_line_number": up_to_line},
            evidence="read")
        return {"events": [ev["event_id"]],
                "extra": {"snapshot_path": rel,
                          "catalog_sha256": sha256_bytes(data),
                          "up_to_event_id": up_to_event,
                          "up_to_line_number": up_to_line}}

    return transact(lib, "checkpoint write", body, gate="catalog")


def build_parser():
    p = argparse.ArgumentParser(
        prog=CLI_NAME,
        description="Artifact Lorekeeper v2 CLI (Release A+B+C+D). "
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
    sp2.add_argument("--action",
                     choices=["warm", "cold", "frozen", "delete"],
                     required=True)
    sp2.add_argument("entity_ids", nargs="+")

    sp = sub.add_parser("execute")
    sp.add_argument("--dry-run", required=True)
    sp.add_argument("--confirm-dry-run", default=None)
    sp.add_argument("--approved-by", default=None)
    sp.add_argument("--reason", default=None,
                    help="deletion reason recorded in the "
                         "tombstone (delete dry-runs only)")

    sp = sub.add_parser("backup")
    bsub = sp.add_subparsers(dest="backup_command", required=True)
    sp2 = bsub.add_parser("complete")
    sp2.add_argument("--dry-run", required=True)
    sp2.add_argument("--confirm-dry-run", default=None)
    sp2.add_argument("--approved-by", default=None)

    sp = sub.add_parser("reheat")
    sp.add_argument("entity_id")
    sp.add_argument("--destination", default=None)
    sp.add_argument("--confirm-entity", default=None)
    sp.add_argument("--approved-by", default=None)

    sp = sub.add_parser("intake")
    isub = sp.add_subparsers(dest="intake_command", required=True)
    sp2 = isub.add_parser("survey")
    sp2.add_argument("roots", nargs="*",
                     help="user-confirmed roots to survey "
                          "(default: managed zone + registered "
                          "project roots)")
    sp2 = isub.add_parser("wave")
    sp2.add_argument("--root", default=None,
                     help="intake root inside the managed zone "
                          "(default: the managed zone)")

    sp = sub.add_parser("checkpoint")
    csub = sp.add_subparsers(dest="checkpoint_command",
                             required=True)
    csub.add_parser("write")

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
    if cmd == "backup":
        return cmd_backup_complete(lib, args)
    if cmd == "reheat":
        return cmd_reheat(lib, args)
    if cmd == "search":
        return cmd_search(lib, args)
    if cmd == "intake":
        if args.intake_command == "survey":
            return cmd_intake_survey(lib, args)
        return cmd_intake_wave(lib, args)
    if cmd == "checkpoint":
        return cmd_checkpoint_write(lib, args)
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
