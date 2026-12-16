"""NON-AUTHORITATIVE pre-CLI spec-mechanics reference.

This module preserves lifecycle mechanics (dry-runs, transitions,
reheating, deletion, and crash recovery) for conformance fixtures.
It is NOT an authority and must not be used to mutate a library.
Per pk-000414 D2 there are no dual authorities: cli.py is the sole
writer, and Release C lifecycle semantics live there. Where this
module and cli.py diverge, cli.py governs.
"""

import io
import json
import os
import shutil
import tarfile
import zipfile
from datetime import datetime, timedelta, timezone

from .core import (
    BlockedError, LeaseError, Library, StaleError, atomic_write,
    dump_compact, fsync_dir, iso, parse_iso, sha256_bytes, sha256_file,
)


def _now():
    return datetime.now(timezone.utc)


# ---------------- dry-runs ----------------

def dry_run_path(lib, dry_run_id):
    return os.path.join(lib.home, "dry-runs", f"{dry_run_id}.json")


def read_dry_run(lib, dry_run_id):
    path = dry_run_path(lib, dry_run_id)
    if not os.path.exists(path):
        return None
    with open(path, "rb") as fh:
        return json.loads(fh.read().decode("utf-8"))


def create_dry_run(lib, items, now=None):
    """items: list of (entity_id, proposed_action). Expectations are frozen
    from a fresh replay, per SKILL.md Stage 1."""
    now = now or _now()
    if not lib.is_active():
        raise BlockedError("policy not ACTIVE")
    state = lib.replay(now=now)
    if state["incomplete"]:
        raise BlockedError("catalog incomplete_unsupported_schema")
    policy = lib.policy()
    candidates = []
    for entity_id, action in items:
        rec = state["records"].get(entity_id)
        if rec is None:
            raise KeyError(f"unknown entity {entity_id}")
        blockers = []
        if rec["trust_state"] != "ok":
            blockers.append("suspect")
        if rec["pinned"]:
            blockers.append("pinned")
        if rec["kind"] == "project":
            blockers.append("project_file")
        if rec["temperature_inferred"]:
            blockers.append("temperature_inferred")
        if rec["hash_status"] not in ("baseline_recorded", "matched"):
            blockers.append(f"hash_status:{rec['hash_status']}")
        if rec["deleted"]:
            blockers.append("deleted")
        candidates.append({
            "entity_id": entity_id,
            "path": rec["path_or_root"],
            "evaluated_event_id": state["evaluated"].get(entity_id),
            "expected_source_sha256": rec["sha256"],
            "expected_size": rec["size"],
            "current_tier": rec["tier"],
            "proposed_action": action,
            "bytes": rec["size"] or 0,
            "blockers": blockers,
        })
    dry_run_id = f"DR-{now.strftime('%Y%m%dT%H%M%SZ')}-" \
                 f"{lib.rng.getrandbits(64):016x}"
    doc = {
        "dry_run_id": dry_run_id,
        "created_ts": iso(now),
        "expires_ts": iso(now + timedelta(
            seconds=policy["dry_run_ttl_seconds"])),
        "policy_sha256": lib.policy_sha256(),
        "consumed": False,
        "candidates": candidates,
    }
    atomic_write(dry_run_path(lib, dry_run_id),
                 (dump_compact(doc) + "\n").encode("utf-8"))
    return dry_run_id


def consume_dry_run(lib, dry_run_id, now=None):
    """Atomic consumption under the global lock (SKILL.md Stage 2):
    validate -> temp-write consumed:true -> fsync -> rename -> fsync dir
    -> read-back verify. A consumed dry-run can never execute twice."""
    now = now or _now()
    with lib.lock():
        return _consume_unlocked(lib, dry_run_id, now)


def _consume_unlocked(lib, dry_run_id, now):
    path = dry_run_path(lib, dry_run_id)
    if not os.path.exists(path):
        raise BlockedError(f"dry-run {dry_run_id} missing")
    try:
        with open(path, "rb") as fh:
            doc = json.loads(fh.read().decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise BlockedError(f"dry-run {dry_run_id} malformed")
    if doc.get("dry_run_id") != dry_run_id:
        raise BlockedError("dry-run ID mismatch")
    if doc.get("consumed"):
        raise BlockedError(f"dry-run {dry_run_id} already consumed")
    if parse_iso(doc["expires_ts"]) <= now:
        raise BlockedError(f"dry-run {dry_run_id} expired")
    if doc.get("policy_sha256") != lib.policy_sha256():
        raise BlockedError("policy identity changed since dry-run")
    doc["consumed"] = True
    data = (dump_compact(doc) + "\n").encode("utf-8")
    tmp = f"{path}.tmp.{os.getpid()}.{lib.rng.getrandbits(48):012x}"
    with open(tmp, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    os.rename(tmp, path)
    fsync_dir(os.path.dirname(path))
    with open(path, "rb") as fh:
        back = json.loads(fh.read().decode("utf-8"))
    if back.get("consumed") is not True:
        raise BlockedError("dry-run consumption read-back failed")
    return back


# ---------------- archives ----------------

def _member_name(entity_id):
    return entity_id.replace("_", "-") + ".bin"


def build_archive(lib, archive_path, tier, dry_run_id, entries, now):
    """entries: [{entity_id, original_path, data(bytes), sha256}].
    Returns (manifest_dict, manifest_sha256)."""
    manifest = {
        "schema_version": 1,
        "archive_id": os.path.basename(archive_path),
        "tier": tier,
        "created_ts": iso(now),
        "dry_run_id": dry_run_id,
        "tool": {"name": "zipfile" if tier == "Warm" else "tarfile+lzma",
                 "version": "stdlib", "args": []},
        "entries": [{
            "entity_id": e["entity_id"],
            "archive_member": _member_name(e["entity_id"]),
            "original_path": e["original_path"],
            "size": len(e["data"]),
            "sha256": e["sha256"],
        } for e in entries],
    }
    manifest_bytes = dump_compact(manifest).encode("utf-8")
    if tier == "Warm":
        with zipfile.ZipFile(archive_path, "w", zipfile.ZIP_DEFLATED) as z:
            for e in entries:
                z.writestr(_member_name(e["entity_id"]), e["data"])
            z.writestr("manifest.json", manifest_bytes)
    else:
        with tarfile.open(archive_path, "w:xz") as t:
            for e in entries:
                info = tarfile.TarInfo(_member_name(e["entity_id"]))
                info.size = len(e["data"])
                t.addfile(info, io.BytesIO(e["data"]))
            info = tarfile.TarInfo("manifest.json")
            info.size = len(manifest_bytes)
            t.addfile(info, io.BytesIO(manifest_bytes))
    return manifest, sha256_bytes(manifest_bytes)


def read_archive_manifest(archive_path):
    if zipfile.is_zipfile(archive_path):
        with zipfile.ZipFile(archive_path) as z:
            return json.loads(z.read("manifest.json").decode("utf-8"))
    with tarfile.open(archive_path, "r:*") as t:
        return json.loads(t.extractfile("manifest.json").read()
                          .decode("utf-8"))


def extract_member(archive_path, member):
    if zipfile.is_zipfile(archive_path):
        with zipfile.ZipFile(archive_path) as z:
            return z.read(member)
    with tarfile.open(archive_path, "r:*") as t:
        return t.extractfile(member).read()


def test_extract(archive_path, dest_dir):
    """Extract everything into dest_dir; return {member: sha256}."""
    os.makedirs(dest_dir, exist_ok=True)
    out = {}
    if zipfile.is_zipfile(archive_path):
        with zipfile.ZipFile(archive_path) as z:
            names = z.namelist()
            for name in names:
                data = z.read(name)
                with open(os.path.join(dest_dir, name), "wb") as fh:
                    fh.write(data)
                out[name] = sha256_bytes(data)
        return out
    with tarfile.open(archive_path, "r:*") as t:
        for member in t.getmembers():
            data = t.extractfile(member).read()
            with open(os.path.join(dest_dir, member.name), "wb") as fh:
                fh.write(data)
            out[member.name] = sha256_bytes(data)
    return out


def archive_members(archive_path):
    manifest = read_archive_manifest(archive_path)
    return manifest["entries"]


def entities_sharing_archive(lib, archive_path, state=None):
    state = state or lib.replay()
    return sorted(eid for eid, rec in state["records"].items()
                  if rec.get("archive_path") == archive_path)


# ---------------- transitions ----------------

def _archive_paths(lib, to_tier, dry_run_id):
    if to_tier == "Warm":
        final = os.path.join(lib.home, "warm", f"{dry_run_id}.zip")
    else:
        final = os.path.join(lib.home, "cold", f"{dry_run_id}.tar.xz")
    temp = final + f".tmp.{os.getpid()}"
    return temp, final


def _check_frozen_expectations(lib, cand, state):
    rec = state["records"].get(cand["entity_id"])
    if rec is None:
        raise StaleError(f"{cand['entity_id']}: no catalog record")
    if state["evaluated"].get(cand["entity_id"]) != \
            cand["evaluated_event_id"]:
        raise StaleError(f"{cand['entity_id']}: governing event changed")
    if rec["trust_state"] != "ok":
        raise StaleError(f"{cand['entity_id']}: suspect")
    if rec["pinned"]:
        raise StaleError(f"{cand['entity_id']}: pinned")
    return rec


def transition_prepare_only(lib, dry_run_id, group, now=None):
    """Step 1 of the two-level protocol, exposed for lease tests: under the
    global lock, revalidate + journal-scan for an unpaired prepare, then
    append transition_prepare. `group` is a list of candidate dicts sharing
    one target tier. Returns (prepare_event, plan)."""
    now = now or _now()
    to_tier = group[0]["proposed_action"]
    with lib.lock():
        state = lib.replay(now=now)
        if state["incomplete"]:
            raise BlockedError("catalog incomplete_unsupported_schema")
        plan_items = []
        for cand in group:
            rec = _check_frozen_expectations(lib, cand, state)
            for (drid, eid) in state["pending_prepares"]:
                if eid == cand["entity_id"]:
                    raise LeaseError(
                        f"{eid}: unpaired transition_prepare exists "
                        f"(dry-run {drid})")
            source_path, source_sha, member = _source_for(lib, cand, rec,
                                                          state)
            plan_items.append({
                "cand": cand, "rec": rec, "source_path": source_path,
                "source_sha256": source_sha, "archive_member": member,
            })
        temp_path, final_path = _archive_paths(lib, to_tier, dry_run_id)
        entries = []
        for pi in plan_items:
            if pi["rec"]["tier"] in ("Warm", "Cold") \
                    and pi["rec"].get("archive_path"):
                data = extract_member(pi["rec"]["archive_path"],
                                      pi["archive_member"])
                member_sha = pi["rec"]["sha256"]
            else:
                with open(pi["source_path"], "rb") as fh:
                    data = fh.read()
                member_sha = sha256_bytes(data)
            entries.append({
                "entity_id": pi["cand"]["entity_id"],
                "original_path": pi["cand"]["path"],
                "data": data, "sha256": member_sha,
            })
        manifest, manifest_sha = build_archive(
            lib, temp_path + ".probe", to_tier, dry_run_id, entries, now)
        os.remove(temp_path + ".probe")
        payload = {
            "dry_run_id": dry_run_id,
            "items": [{
                "entity_id": pi["cand"]["entity_id"],
                "source_path": pi["source_path"],
                "source_sha256": pi["source_sha256"],
                "archive_member": pi["archive_member"],
            } for pi in plan_items],
            "temp_archive_path": temp_path,
            "final_archive_path": final_path,
            "manifest_sha256": manifest_sha,
            "tool": manifest["tool"],
        }
        envelope = (plan_items[0]["cand"]["entity_id"]
                    if len(plan_items) == 1 else "sys_journal")
        event = lib._append_unlocked("transition_prepare", envelope, payload)
        plan = {"items": plan_items, "temp_path": temp_path,
                "final_path": final_path, "manifest": manifest,
                "entries": entries, "to_tier": to_tier}
        return event, plan


def _source_for(lib, cand, rec, state):
    """Resolve (source_path, source_sha256, archive_member) for a candidate,
    applying the shared-archive all-or-repackage rule for Cold->Frozen."""
    if rec["tier"] in ("Warm", "Cold") and rec.get("archive_path"):
        archive = rec["archive_path"]
        member = rec.get("archive_member") or _member_name(cand["entity_id"])
        return archive, sha256_file(archive), member
    path = cand["path"]
    return path, sha256_file(path), _member_name(cand["entity_id"])


def execute_transition(lib, dry_run_id, now=None, crash_at=None):
    """Full Stage-2 execution for every candidate in the dry-run, grouped
    by target tier. crash_at is a test hook: one of 'after_consume',
    'after_prepare', 'after_upload', 'after_remote_verify', 'after_commit',
    'after_removal'; at the named boundary the process exits abruptly."""
    now = now or _now()
    doc = consume_dry_run(lib, dry_run_id, now=now)
    if crash_at == "after_consume":
        os._exit(70)
    groups = {}
    for cand in doc["candidates"]:
        groups.setdefault(cand["proposed_action"], []).append(cand)
    results = {}
    for to_tier, group in groups.items():
        results[to_tier] = _execute_group(lib, dry_run_id, group, now,
                                          crash_at)
    lib.rebuild(now=now)
    return results


def _execute_group(lib, dry_run_id, group, now, crash_at):
    to_tier = group[0]["proposed_action"]
    from_tier = group[0]["current_tier"]
    prepare_event, plan = transition_prepare_only(lib, dry_run_id, group,
                                                  now)
    if crash_at == "after_prepare":
        os._exit(70)
    # Step 2 (lease held, no global lock): build + test-extract + upload.
    manifest, _ = build_archive(lib, plan["temp_path"], to_tier, dry_run_id,
                                plan["entries"], now)
    probe_dir = plan["temp_path"] + ".probe-dir"
    extracted = test_extract(plan["temp_path"], probe_dir)
    for e in plan["entries"]:
        member = _member_name(e["entity_id"])
        if extracted.get(member) != e["sha256"]:
            raise StaleError(f"test extraction checksum mismatch: {member}")
    shutil.rmtree(probe_dir, ignore_errors=True)
    remote_result = None
    policy = lib.policy()
    if to_tier == "Frozen":
        target = policy["frozen_remote"]["target"]
        os.makedirs(target, exist_ok=True)
        remote_path = os.path.join(target, os.path.basename(
            plan["final_path"]))
        shutil.copyfile(plan["temp_path"], remote_path)
        if crash_at == "after_upload":
            os._exit(70)
        remote_sha = sha256_file(remote_path)
        if remote_sha != sha256_file(plan["temp_path"]):
            with lib.lock():
                lib._append_unlocked("transition_fail", "sys_journal", {
                    "dry_run_id": dry_run_id, "phase": "remote_verify",
                    "reason": "remote checksum mismatch",
                    "items": [{"entity_id": pi["cand"]["entity_id"],
                               "phase": "remote_verify",
                               "reason": "remote checksum mismatch"}
                              for pi in plan["items"]]})
            raise StaleError("remote checksum mismatch")
        remote_result = {"remote_uri": f"file://{remote_path}",
                         "remote_sha256": remote_sha}
    # Step 3+: reacquire the global lock and revalidate.
    with lib.lock():
        state = lib.replay(now=now)
        doc = read_dry_run(lib, dry_run_id)
        if not doc or not doc.get("consumed"):
            raise StaleError("dry-run no longer the consumed one")
        if lib.policy_sha256() != doc["policy_sha256"]:
            _fail_group(lib, dry_run_id, plan, "policy changed")
            raise StaleError("policy identity changed")
        for pi in plan["items"]:
            cand = pi["cand"]
            if state["evaluated"].get(cand["entity_id"]) != \
                    cand["evaluated_event_id"]:
                _fail_group(lib, dry_run_id, plan, "governing event changed")
                raise StaleError("governing event changed")
            if os.path.exists(pi["source_path"]) and \
                    sha256_file(pi["source_path"]) != pi["source_sha256"]:
                _fail_group(lib, dry_run_id, plan, "source changed")
                raise StaleError("source checksum changed")
        envelope = (plan["items"][0]["cand"]["entity_id"]
                    if len(plan["items"]) == 1 else "sys_journal")
        # Step 4 (Frozen): remote_verify first, rebuild, verify.
        if to_tier == "Frozen":
            lib._append_unlocked("remote_verify", envelope, {
                "archive_path": plan["final_path"],
                "remote_uri": remote_result["remote_uri"],
                "remote_sha256": remote_result["remote_sha256"],
                "verified": True})
            state = lib.rebuild(now=now)
            if plan["final_path"] not in state["remote_verified"]:
                raise StaleError("remote_verify missing after rebuild")
            if crash_at == "after_remote_verify":
                os._exit(70)
        # Step 5: publish.
        os.rename(plan["temp_path"], plan["final_path"])
        fsync_dir(os.path.dirname(plan["final_path"]))
        # Step 6: commit, rebuild, verify.
        commit_items = [{
            "entity_id": pi["cand"]["entity_id"],
            "source_sha256": pi["cand"]["expected_source_sha256"],
            "original_path": pi["cand"]["path"],
        } for pi in plan["items"]]
        lib._append_unlocked("transition_commit", envelope, {
            "dry_run_id": dry_run_id, "from_tier": from_tier,
            "to_tier": to_tier, "archive_path": plan["final_path"],
            "archive_sha256": sha256_file(plan["final_path"]),
            "items": commit_items})
        state = lib.rebuild(now=now)
        for pi in plan["items"]:
            rec = state["records"].get(pi["cand"]["entity_id"])
            if not rec or rec.get("archive_path") != plan["final_path"]:
                raise StaleError("transition_commit missing after rebuild")
        if crash_at == "after_commit":
            os._exit(70)
        # Step 7 (Frozen): backup snapshot strictly after the commit.
        if to_tier == "Frozen":
            stamp = now.strftime("%Y%m%dT%H%M%SZ")
            for src, name in ((lib.journal_path, "journal"),
                              (lib.catalog_path, "catalog")):
                shutil.copyfile(src, os.path.join(
                    lib.home, "backups", f"{stamp}-{name}.jsonl"))
        # Step 8: remove sources.
        removed = _remove_sources(lib, plan, state)
        if crash_at == "after_removal":
            os._exit(70)
        lib._append_unlocked("transition_source_removed", envelope, {
            "archive_path": plan["final_path"],
            "removed_paths": removed,
            "items": [{"entity_id": pi["cand"]["entity_id"],
                       "original_path": pi["cand"]["path"]}
                      for pi in plan["items"]]})
        lib.rebuild(now=now)
    return {"archive_path": plan["final_path"], "removed": removed}


def _remove_sources(lib, plan, state):
    removed = []
    to_tier = plan["to_tier"]
    for pi in plan["items"]:
        rec = pi["rec"]
        if rec["tier"] == "Hot":
            if os.path.exists(pi["source_path"]):
                os.remove(pi["source_path"])
                removed.append(pi["source_path"])
        elif rec["tier"] in ("Warm", "Cold") and to_tier == "Frozen":
            archive = rec["archive_path"]
            sharers = entities_sharing_archive(lib, archive, state)
            group_ids = {p["cand"]["entity_id"] for p in plan["items"]}
            if set(sharers) <= group_ids:
                if os.path.exists(archive):
                    os.remove(archive)
                    removed.append(archive)
            else:
                # Repackage: the dedicated archive was published at
                # final_path; for Frozen it was offloaded, so remove the
                # local dedicated copy. The shared bundle stays intact.
                if os.path.exists(plan["final_path"]):
                    os.remove(plan["final_path"])
                    removed.append(plan["final_path"])
    return removed


def _fail_group(lib, dry_run_id, plan, reason):
    envelope = (plan["items"][0]["cand"]["entity_id"]
                if len(plan["items"]) == 1 else "sys_journal")
    lib._append_unlocked("transition_fail", envelope, {
        "dry_run_id": dry_run_id, "phase": "revalidation",
        "reason": reason,
        "items": [{"entity_id": pi["cand"]["entity_id"],
                   "phase": "revalidation", "reason": reason}
                  for pi in plan["items"]]})


# ---------------- reheat ----------------

def reheat(lib, entity_id, destination=None, now=None):
    now = now or _now()
    with lib.lock():
        state = lib.replay(now=now)
        rec = state["records"].get(entity_id)
        if rec is None or not rec.get("archive_path"):
            raise BlockedError(f"{entity_id}: not archived")
        archive = rec["archive_path"]
        if not os.path.exists(archive):
            raise BlockedError(f"{entity_id}: archive missing (remote-only "
                               "Frozen archives are out of refimpl scope)")
        manifest = read_archive_manifest(archive)
        entry = next(e for e in manifest["entries"]
                     if e["entity_id"] == entity_id)
        policy = lib.policy()
        zone = policy["managed_zone"]
        staging = os.path.join(
            zone, f".artifact-lorekeeper-staging-{lib.rng.getrandbits(48):012x}")
        os.makedirs(staging)
        try:
            data = extract_member(archive, entry["archive_member"])
            staged = os.path.join(staging, entry["archive_member"])
            with open(staged, "wb") as fh:
                fh.write(data)
            if sha256_file(staged) != entry["sha256"]:
                raise StaleError("reheat member checksum mismatch")
            dest = destination or entry["original_path"]
            overridden = destination is not None
            if os.path.exists(dest):
                raise BlockedError("reheat destination occupied")
            os.rename(staged, dest)
        finally:
            shutil.rmtree(staging, ignore_errors=True)
        event = lib._append_unlocked("reheat", entity_id, {
            "from_tier": rec["tier"], "archive_path": archive,
            "restored_path": dest, "sha256": entry["sha256"],
            "destination_overridden": overridden})
        lib.rebuild(now=now)
        return event


# ---------------- deletion ----------------

def execute_deletion(lib, dry_run_id, now=None):
    now = now or _now()
    policy = lib.policy()
    if not policy.get("deletion_enabled"):
        raise BlockedError("deletion not enabled by policy")
    doc = consume_dry_run(lib, dry_run_id, now=now)
    results = {}
    removed_archives = set()
    with lib.lock():
        state = lib.replay(now=now)
        for cand in doc["candidates"]:
            entity_id = cand["entity_id"]
            rec = state["records"].get(entity_id)
            if rec is None:
                raise StaleError(f"{entity_id}: no record")
            # Reheat boundary: a reheat (or any state-defining change)
            # after the dry-run was created makes it stale.
            if state["evaluated"].get(entity_id) != \
                    cand["evaluated_event_id"]:
                raise StaleError(
                    f"{entity_id}: governing event changed since dry-run "
                    "(reheat invalidates deletion dry-runs)")
            if rec["pinned"]:
                raise BlockedError(f"{entity_id}: pinned")
            if rec["trust_state"] != "ok":
                raise BlockedError(f"{entity_id}: suspect")
            archive = rec.get("archive_path")
            if archive and (os.path.exists(archive)
                            or archive in removed_archives):
                if archive in removed_archives:
                    # Already removed with an earlier candidate of this
                    # same dry-run (full-bundle deletion).
                    removed_path = archive
                else:
                    members = archive_members(archive)
                    if len(members) > 1:
                        approved = {c["entity_id"]
                                    for c in doc["candidates"]}
                        if not {m["entity_id"] for m in members} <= approved:
                            raise BlockedError(
                                f"{entity_id}: member of a shared archive; "
                                "partial deletion blocked (reheat first)")
                    # Delete the archive itself.
                    os.remove(archive)
                    removed_archives.add(archive)
                    removed_path = archive
            else:
                path = cand["path"]
                if not os.path.exists(path):
                    raise StaleError(f"{entity_id}: file missing")
                if cand["expected_source_sha256"] is not None and \
                        sha256_file(path) != cand["expected_source_sha256"]:
                    raise StaleError(f"{entity_id}: checksum changed")
                os.remove(path)
                removed_path = path
            if os.path.exists(removed_path):
                raise StaleError("removal could not be verified")
            lib._append_unlocked("tombstone", entity_id, {
                "reason": "user-approved deletion",
                "dry_run_id": dry_run_id, "removed_path": removed_path})
            results[entity_id] = removed_path
        lib.rebuild(now=now)
    return results


# ---------------- recovery ----------------

def recover(lib, now=None):
    """Reconcile incomplete transitions against the filesystem, per
    SKILL.md 'Recovery'. Returns a list of action strings."""
    now = now or _now()
    actions = []
    with lib.lock():
        raw_events = []
        for raw in lib._read_journal_lines():
            try:
                obj = json.loads(raw.decode("utf-8"))
                if isinstance(obj, dict):
                    raw_events.append(obj)
            except (ValueError, UnicodeDecodeError):
                continue
        prepares = {}
        commits = {}
        removed_for = set()
        failed_for = set()
        for ev in raw_events:
            pay = ev.get("payload") or {}
            if "sidecar" in pay:
                resolved, err = lib._resolve_sidecar(pay)
                if err is None:
                    pay = resolved
                    ev = {**ev, "payload": pay}
            if ev["event_type"] == "transition_prepare":
                for item in pay["items"]:
                    prepares[(pay["dry_run_id"], item["entity_id"])] = ev
            elif ev["event_type"] == "transition_commit":
                commits[pay["dry_run_id"]] = ev
            elif ev["event_type"] == "transition_source_removed":
                removed_for.add(pay.get("dry_run_id"))
            elif ev["event_type"] == "transition_fail":
                failed_for.add(pay.get("dry_run_id"))
        committed_archives = {
            (ev.get("payload") or {}).get("archive_path")
            for ev in commits.values()}
        # Prepares with no commit and no fail: discard + fail.
        handled_dry_runs = set()
        for (drid, eid), ev in list(prepares.items()):
            if drid in commits or drid in failed_for:
                continue
            if drid in handled_dry_runs:
                continue
            handled_dry_runs.add(drid)
            pay = ev["payload"]
            for path in (pay.get("temp_archive_path"),
                         pay.get("final_archive_path")):
                if path and os.path.exists(path) \
                        and path not in committed_archives:
                    os.remove(path)
                    actions.append(f"discarded orphan archive {path}")
            items = [{"entity_id": it["entity_id"], "phase": "recovery",
                      "reason": "prepare without commit"}
                     for it in pay["items"]]
            envelope = ev["entity_id"]
            lib._append_unlocked("transition_fail", envelope, {
                "dry_run_id": drid, "phase": "recovery",
                "reason": "prepare without commit", "items": items})
            actions.append(f"transition_fail(recovery) for {drid}")
        # Commits with no source_removed: verify, then complete or refuse.
        for drid, ev in commits.items():
            if drid in removed_for:
                continue
            pay = ev["payload"]
            removed_paths = []
            items_out = []
            refused = False
            for item in pay["items"]:
                src = item["original_path"]
                expected = item.get("source_sha256")
                if pay["from_tier"] in ("Warm", "Cold"):
                    src = None  # source was an archive; handled below
                if src and os.path.exists(src):
                    if expected is not None and \
                            sha256_file(src) != expected:
                        lib._append_unlocked("audit_suspect", item["entity_id"], {
                            "reason": "checksum_mismatch",
                            "observed_sha256": sha256_file(src),
                            "report_path": None})
                        refused = True
                        actions.append(
                            f"refused to delete changed source {src}")
                        continue
                    os.remove(src)
                    removed_paths.append(src)
                items_out.append({"entity_id": item["entity_id"],
                                  "original_path": item["original_path"]})
            if refused:
                lib._append_unlocked("transition_fail", ev["entity_id"], {
                    "dry_run_id": drid, "phase": "recovery",
                    "reason": "committed source changed after crash",
                    "items": [{"entity_id": it["entity_id"],
                               "phase": "recovery",
                               "reason": "source changed"}
                              for it in pay["items"]]})
                actions.append(f"transition_fail(recovery) for {drid}")
                continue
            if pay["from_tier"] in ("Warm", "Cold") and \
                    pay["to_tier"] == "Frozen":
                # Source was an archive named by the prepare event. Remove
                # it only in the in-place case (every sharer committed);
                # in the repackage case the shared bundle stays intact.
                prep = next((ev for (d, _e), ev in prepares.items()
                             if d == drid), None)
                if prep is not None:
                    state = lib.replay(now=now)
                    commit_ids = {it["entity_id"] for it in pay["items"]}
                    for pit in prep["payload"]["items"]:
                        src_archive = pit["source_path"]
                        sharers = entities_sharing_archive(
                            lib, src_archive, state)
                        if src_archive != pay["archive_path"] and \
                                set(sharers) <= commit_ids and \
                                os.path.exists(src_archive):
                            os.remove(src_archive)
                            removed_paths.append(src_archive)
            lib._append_unlocked("transition_source_removed",
                                 ev["entity_id"], {
                                     "archive_path": pay["archive_path"],
                                     "removed_paths": removed_paths,
                                     "items": items_out})
            actions.append(f"completed source removal for {drid}")
        lib.rebuild(now=now)
    return actions
