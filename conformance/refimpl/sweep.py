"""Reconciliation sweep for the artifact-lorekeeper reference implementation.

Implements SKILL.md 'Reconciliation sweep' (items 1-10) on top of
``refimpl.core``'s lock / journal / replay primitives. Python standard
library only; deterministic fixtures only need the ``stability_interval``
and ``now`` parameters plus the ``on_first_size_read`` test seam.

Rules honoured (spec item numbers in brackets):
[1] bounded guarantee -- every stable zone file scanned is cataloged by
    sweep end; hitting ``scan_limits`` makes coverage partial and the
    unscanned tail is reported; [2] ACTIVE policy only, run at session
    start and before every discovery query; [3] zone only, under the
    library lock, within ``scan_limits`` / ``scan_exclusions``, in path
    order rotating across sweeps, with path containment; staging
    directories and archives are never entered / extracted; [4] a file
    is cataloged only if its size is identical at two reads separated by
    ``stability_interval`` (a heuristic, not proof), re-checked at
    append time under the lock; [5] orphans get ``create`` with
    ``origin: swept``, ``legacy: false``, a baseline hash (oversized:
    ``sha256: null``, ``hash_status: oversized``), a filename-derived
    summary with ``summary_evidence: filename_inferred``; idempotence is
    checked against journal ``create`` events for the path; [6] known
    entries whose file is gone take the existing missing-file path
    (``audit_suspect`` reason ``missing_file``), except entities named by
    an unpaired ``transition_prepare``; the sweep never tombstones,
    deletes, or drops entries; [7] qualifying swept-entry drift emits
    exactly one ``update`` ``{path, size, sha256, hash_status:
    baseline_recorded}`` (plus the schema-required ``new_path: null``),
    never a mismatched backfill or ``audit_suspect``; [8] a swept
    entry's clock starts at discovery (the ``create`` event timestamp);
    [9] reporting: no findings, no report; the two orphan metrics --
    trigger-orphan rate per sweep run and unswept-orphan backlog -- are
    separate keys; [10] files covered by an outstanding
    ``intake_backlog`` event are intake's, not the sweep's; the sweep
    never tombstones, deletes, drops entries, reads content for a
    summary, extracts anything, or catalogs outside the zone.

Deliberate readings where the spec leaves the mechanism open:
- ``scan_limits.max_bytes`` is read as a cumulative budget on the bytes
  of files scanned in one sweep; ``max_depth`` counts path components
  below the zone (a file directly in the zone is depth 0).
- ``intake_backlog`` coverage is its ``root``: a path under an
  outstanding backlog event's root is deferred to intake. (The event
  carries no per-file list, so the root is the only coverage signal.)
  A later count-0 event for an ancestor root clears outstanding
  backlogs at that root and below it, because the ancestor wave's
  complete enumeration covered the descendant population; a count-0
  event for a descendant never clears an ancestor backlog.
- Drift in a swept entry that has already derived ``matched``, and drift
  in a born entry, are NOT the sweep's to repair: item 7 defines the
  sweep's drift action exhaustively for qualifying cases, so anything
  else is left for pointer verification / audit (the normal path).
- ``trigger_orphan_rate`` is orphans cataloged / files scanned in this
  run; ``unswept_orphan_backlog`` is orphans observed but not cataloged
  this run (unstable / deferred to intake) plus files left in the
  unscanned tail.
- Rotation is an in-memory cursor on the Library instance
  (``lib._sweep_cursor``): consecutive sweeps start after the last path
  scanned, wrapping to the start, so a truncated sweep's tail is
  covered by the next sweep. The v2 CLI wraps this with
  ``run_sweep_persistent`` below, which stores the cursor in the
  derived ``sweep-state.json`` file so rotation survives process
  boundaries (pk-000415 K-3, pk-000414 D7); the in-memory behaviour of
  ``run_sweep`` itself is unchanged.
"""

import json
import os
import time
from datetime import datetime, timezone

from .core import sha256_file

STAGING_PREFIX = ".artifact-lorekeeper-staging-"
DEFAULT_STABILITY_INTERVAL = 0.25


def _now():
    return datetime.now(timezone.utc)


def _resolve_payload(lib, payload):
    """Resolve a sidecar payload the way core.replay does."""
    if set(payload or {}) == {"sidecar"}:
        resolved, err = lib._resolve_sidecar(payload)
        if err is None:
            return resolved
    return payload


def _effective_events(lib):
    """Journal events with supersede corrections applied, in order.

    Mirrors the correction pass in ``Library.replay``: a supersede's
    ``corrected_payload`` replaces its target's payload, and a second
    supersede of the same target is a fork (the first correction wins
    here; replay derives ``suspect`` for the fork separately).
    """
    raw_events = []
    for raw in lib._read_journal_lines():
        try:
            obj = json.loads(raw.decode("utf-8"))
            if isinstance(obj, dict):
                raw_events.append(obj)
        except (ValueError, UnicodeDecodeError):
            continue
    known_ids = {ev["event_id"]: ev for ev in raw_events
                 if "event_id" in ev}
    corrections = {}
    superseded_once = set()
    for ev in raw_events:
        if ev.get("event_type") != "supersede":
            continue
        pay = _resolve_payload(lib, ev.get("payload") or {})
        target = pay.get("supersedes_event_id")
        if target not in known_ids or target in superseded_once:
            continue
        superseded_once.add(target)
        corrected = pay.get("corrected_payload")
        # SKILL.md:75 -- same origin carry-through as Library.replay:
        # a supersede's corrected_payload carries the target's origin
        # verbatim whenever the target carries one.
        target_obj = known_ids.get(target)
        if target_obj is not None \
                and target_obj.get("event_type") == "create" \
                and isinstance(corrected, dict) \
                and "origin" not in corrected:
            target_pay = _resolve_payload(
                lib, target_obj.get("payload") or {})
            if isinstance(target_pay, dict) and "origin" in target_pay:
                corrected = dict(corrected)
                corrected["origin"] = target_pay["origin"]
        corrections[target] = corrected
    out = []
    for ev in raw_events:
        if ev.get("event_id") in corrections:
            ev = {**ev, "payload": corrections[ev["event_id"]]}
        else:
            ev = {**ev, "payload": _resolve_payload(
                lib, ev.get("payload") or {})}
        out.append(ev)
    return out


def _create_paths(lib, events):
    """Paths named by an (effective) journal ``create`` event."""
    return {ev["payload"].get("path") for ev in events
            if ev.get("event_type") == "create"
            and isinstance(ev.get("payload"), dict)
            and ev["payload"].get("path")}


def _outstanding_backlogs(events):
    """Outstanding intake backlogs by root, in journal order.

    A positive count makes its root outstanding. A later count-0
    event clears that root and every descendant root: it is only
    journaled after a complete enumeration of the named root, so
    its coverage includes descendant populations that an earlier,
    narrower wave left outstanding. The converse is not true -- a
    descendant count-0 event says nothing about the rest of an
    ancestor root and therefore never clears the ancestor. Without
    clearing, one cold-start backlog would defer its root to intake
    forever."""
    outstanding = {}
    for ev in events:
        if ev.get("event_type") != "intake_backlog":
            continue
        pay = ev.get("payload")
        if not isinstance(pay, dict) or not pay.get("root"):
            continue
        count = pay.get("unprocessed_count")
        if not isinstance(count, int) or isinstance(count, bool) \
                or count < 0:
            continue
        root = os.path.realpath(pay["root"])
        if count > 0:
            outstanding[root] = pay
        else:
            for existing in list(outstanding):
                if existing == root or _under(existing, root):
                    del outstanding[existing]
    return outstanding


def _backlog_roots(lib, events):
    """Roots with an OUTSTANDING intake backlog (see
    ``_outstanding_backlogs`` for the ancestor-clearing rule)."""
    return list(_outstanding_backlogs(events))


def _under(path, root):
    if not root:
        return False
    path = os.path.realpath(path)
    root = os.path.realpath(root)
    return path == root or path.startswith(root + os.sep)


def _is_stable(path, interval, on_first_size_read=None):
    """Size identical at two reads separated by ``interval``.

    Returns (stable, size_or_None). The optional hook runs after the
    first size read; it exists so tests can grow the file mid-interval
    deterministically (the staged-write gap of spec item 4 / pk-000413
    section 5.3). Production callers never pass it.
    """
    try:
        size1 = os.path.getsize(path)
    except OSError:
        return False, None
    if on_first_size_read is not None:
        on_first_size_read(path, size1)
    if interval:
        time.sleep(interval)
    try:
        size2 = os.path.getsize(path)
    except OSError:
        return False, None
    return size1 == size2, size2


def _scan_zone(zone, policy, cursor):
    """Ordered candidate files under the zone, honouring exclusions,
    depth, containment, and scan limits.

    Returns (files, partial, unscanned_tail, excluded_count,
    limit_hit). ``files`` is rotated to start after ``cursor`` (None:
    path order from the start) and truncated at ``scan_limits``;
    ``partial`` is True when a limit truncated the scan, and
    ``limit_hit`` names the first limit that truncated it
    (``max_files`` | ``max_bytes`` | ``max_seconds`` | None).
    """
    limits = policy.get("scan_limits") or {}
    max_depth = limits.get("max_depth", 8)
    max_files = limits.get("max_files", 2000)
    max_bytes = limits.get("max_bytes", 52428800)
    max_seconds = limits.get("max_seconds", 30)
    exclusions = set(policy.get("scan_exclusions") or [])
    zone_real = os.path.realpath(zone)
    found = []
    excluded = 0
    time_limit_hit = False
    started = time.monotonic()
    for dirpath, dirnames, filenames in os.walk(zone_real):
        dirnames[:] = sorted(
            d for d in dirnames
            if d not in exclusions and not d.startswith(STAGING_PREFIX))
        rel_dir = os.path.relpath(dirpath, zone_real)
        depth = 0 if rel_dir == "." else len(rel_dir.split(os.sep))
        if depth > max_depth:
            dirnames[:] = []
            continue
        for name in sorted(filenames):
            if depth > max_depth:
                excluded += 1
                continue
            full = os.path.join(dirpath, name)
            real = os.path.realpath(full)
            if not _under(real, zone_real):
                excluded += 1
                continue
            found.append(full)
            if time.monotonic() - started > max_seconds:
                time_limit_hit = True
                break
        if time.monotonic() - started > max_seconds:
            time_limit_hit = True
            break
    found.sort()
    if cursor and cursor in found:
        idx = found.index(cursor)
        found = found[idx + 1:] + found[:idx + 1]
    total_bytes = 0
    kept, tail = [], []
    limit_hit = None
    for path in found:
        try:
            size = os.path.getsize(path)
        except OSError:
            continue
        if len(kept) >= max_files:
            tail.append(path)
            if limit_hit is None:
                limit_hit = "max_files"
            continue
        if total_bytes + size > max_bytes:
            tail.append(path)
            if limit_hit is None:
                limit_hit = "max_bytes"
            continue
        kept.append(path)
        total_bytes += size
    if time_limit_hit and limit_hit is None:
        limit_hit = "max_seconds"
    partial = bool(tail) or time_limit_hit
    return kept, partial, tail, excluded, limit_hit


def _drift_qualifies(lib, events, entity_id, baseline_sha256):
    """Spec item 7: swept + baseline_recorded + never derived matched."""
    for ev in events:
        if ev.get("entity_id") != entity_id:
            continue
        pay = ev.get("payload") or {}
        if ev.get("event_type") == "checksum_backfill" \
                and pay.get("result") == "matched":
            return False
        if ev.get("event_type") == "access" \
                and pay.get("sha256_at_read") == baseline_sha256:
            return False
    return True


def run_sweep(lib, now=None, stability_interval=DEFAULT_STABILITY_INTERVAL,
              on_first_size_read=None, pure_rebuild=False):
    """Run one reconciliation sweep. Returns a report dict.

    The whole sweep runs under the library lock; journal appends use
    the unlocked primitives and one rebuild closes the sweep. When the
    policy is not ACTIVE, no sweep runs and the report says so
    (``ran`` is False). No findings means no report is *presented* by a
    caller -- this function always returns its report dict so callers
    and tests can inspect it; presenting it follows spec item 9.

    ``pure_rebuild`` selects the closing rebuild: False keeps the v9
    composite ``Library.rebuild()`` (catalog + card projection) the
    frozen suite was written against; True closes with the pure
    ``Library.rebuild_catalog()`` (pk-000414 D13), which is what the
    v2 CLI uses -- projection is a separate step there, never part of
    a sweep.
    """
    now = now or _now()
    if not lib.is_active():
        return {"ran": False, "reason": "policy_not_active",
                "scanned": 0, "created": [], "updated": [], "suspect": [],
                "skipped_unstable": [], "intake_deferred": [],
                "partial": False, "unscanned_tail": [],
                "trigger_orphans": 0, "trigger_orphan_rate": 0.0,
                "unswept_orphan_backlog": 0, "limit_hit": None,
                "excluded": 0}
    policy = lib.policy()
    zone = policy.get("managed_zone")
    report = {"ran": True, "reason": None, "scanned": 0, "created": [],
              "updated": [], "suspect": [], "skipped_unstable": [],
              "intake_deferred": [], "partial": False,
              "unscanned_tail": [], "trigger_orphans": 0,
              "trigger_orphan_rate": 0.0, "unswept_orphan_backlog": 0,
              "limit_hit": None, "excluded": 0}
    if not zone or not os.path.isdir(zone):
        report["partial"] = True
        return report
    with lib.lock():
        state = lib.replay(now=now)
        events = _effective_events(lib)
        created_paths = _create_paths(lib, events)
        backlog_roots = _backlog_roots(lib, events)
        leased = {eid for (_drid, eid) in state["pending_prepares"]}
        records = state["records"]
        by_path = {}
        for eid, rec in records.items():
            if rec.get("kind") == "artifact" and rec.get("path_or_root"):
                by_path.setdefault(rec["path_or_root"], []).append(
                    (eid, rec))
        files, partial, tail, excluded, limit_hit = _scan_zone(
            zone, policy, getattr(lib, "_sweep_cursor", None))
        report["partial"] = partial
        report["limit_hit"] = limit_hit
        report["excluded"] = excluded
        report["unscanned_tail"] = tail
        hash_cap = policy.get("hash_cap_bytes", 104857600)
        for path in files:
            report["scanned"] += 1
            lib._sweep_cursor = path
            if path not in created_paths and any(
                    _under(path, root) for root in backlog_roots):
                # Item 10: an uncataloged file covered by an
                # outstanding intake backlog is intake's, not the
                # sweep's. A known entry under the same root is
                # already cataloged and stays the sweep's business
                # (drift refresh below).
                report["intake_deferred"].append(path)
                continue
            known = by_path.get(path)
            if path in created_paths and known:
                # Known entry: only qualifying swept drift is the
                # sweep's to refresh (item 7).
                for eid, rec in known:
                    if rec.get("origin") != "swept":
                        continue
                    if rec.get("hash_status") != "baseline_recorded":
                        continue
                    if rec.get("deleted") or rec.get("trust_state") \
                            == "suspect":
                        continue
                    try:
                        cur_size = os.path.getsize(path)
                    except OSError:
                        continue
                    if cur_size == rec.get("size"):
                        continue
                    if cur_size > hash_cap:
                        continue  # needs the streaming-checksum path
                    if not _drift_qualifies(lib, events, eid,
                                            rec.get("sha256")):
                        continue  # already matched once: normal path
                    stable, size = _is_stable(
                        path, stability_interval, on_first_size_read)
                    if not stable:
                        report["skipped_unstable"].append(path)
                        continue
                    try:
                        if os.path.getsize(path) != size:
                            report["skipped_unstable"].append(path)
                            continue
                    except OSError:
                        report["skipped_unstable"].append(path)
                        continue
                    cur_sha = sha256_file(path)
                    if cur_sha == rec.get("sha256"):
                        continue
                    ev = lib._append_unlocked(
                        "update", eid,
                        {"path": path, "new_path": None, "size": size,
                         "sha256": cur_sha,
                         "hash_status": "baseline_recorded"},
                        evidence="read", ts=now)
                    report["updated"].append(ev["event_id"])
                continue
            if path in created_paths:
                continue  # cataloged path is never re-created (item 5)
            # Orphan: stability first (item 4), then catalog (item 5).
            stable, size = _is_stable(path, stability_interval,
                                      on_first_size_read)
            if not stable:
                report["skipped_unstable"].append(path)
                continue
            # Re-check size at append time under the lock (item 4).
            try:
                if os.path.getsize(path) != size:
                    report["skipped_unstable"].append(path)
                    continue
            except OSError:
                report["skipped_unstable"].append(path)
                continue
            if size > hash_cap:
                sha, status = None, "oversized"
            else:
                sha, status = sha256_file(path), "baseline_recorded"
            summary = os.path.basename(path)[:200]
            entity_id = "art_%016x" % lib.rng.getrandbits(64)
            ev = lib._append_unlocked(
                "create", entity_id,
                {"path": path, "size": size, "sha256": sha,
                 "hash_status": status, "summary": summary,
                 "summary_evidence": "filename_inferred", "refs": [],
                 "legacy": False, "origin": "swept"},
                evidence="inferred", ts=now)
            report["created"].append(ev["event_id"])
            report["trigger_orphans"] += 1
        # Known entries missing (item 6): the existing missing-file path.
        zone_real = os.path.realpath(zone)
        for eid, rec in sorted(records.items()):
            if rec.get("kind") != "artifact":
                continue
            if rec.get("deleted") or rec.get("source_removed"):
                continue
            if rec.get("tier") != "Hot":
                continue  # archived entries live outside the zone
            if rec.get("trust_state") == "suspect":
                continue  # already flagged; the sweep adds nothing
            path = rec.get("path_or_root") or ""
            if not _under(path, zone_real):
                continue
            if eid in leased:
                continue  # unpaired transition_prepare: never flag
            if os.path.exists(path):
                continue
            ev = lib._append_unlocked(
                "audit_suspect", eid,
                {"reason": "missing_file", "observed_sha256": None,
                 "report_path": None},
                evidence="read", ts=now)
            report["suspect"].append(ev["event_id"])
        if pure_rebuild:
            lib.rebuild_catalog(now=now)
        else:
            lib.rebuild(now=now)
    scanned = report["scanned"]
    report["trigger_orphan_rate"] = (
        report["trigger_orphans"] / scanned if scanned else 0.0)
    report["unswept_orphan_backlog"] = (
        len(report["skipped_unstable"]) + len(report["unscanned_tail"])
        + len(report["intake_deferred"]))
    return report


def session_start(lib, now=None, stability_interval=DEFAULT_STABILITY_INTERVAL,
                  on_first_size_read=None):
    """Session-start sweep (spec item 2): exactly ``run_sweep``."""
    return run_sweep(lib, now=now, stability_interval=stability_interval,
                     on_first_size_read=on_first_size_read)


def discover(lib, query, now=None, stability_interval=DEFAULT_STABILITY_INTERVAL,
             on_first_size_read=None):
    """Discovery over zone artifacts: the pre-search sweep runs first
    (spec item 2), so a file that exists in the zone is never answered
    as "not present" for want of registration.

    Returns {"matches": [...], "coverage": str, "sweep": report}.
    Matching is substring over the cataloged path and summary, on
    non-suspect, non-deleted artifact records only; the sweep, not a
    keyword index, is what this helper adds to a plain catalog read.
    """
    now = now or _now()
    sweep_report = run_sweep(lib, now=now,
                             stability_interval=stability_interval,
                             on_first_size_read=on_first_size_read)
    state = lib.replay(now=now)
    total = 0
    suspect = 0
    matches = []
    needle = query.lower()
    for eid, rec in sorted(state["records"].items()):
        if rec.get("kind") != "artifact" or rec.get("deleted"):
            continue
        total += 1
        if rec.get("trust_state") == "suspect":
            suspect += 1
            continue
        hay = f"{rec.get('path_or_root') or ''} " \
              f"{rec.get('summary') or ''}".lower()
        if needle in hay:
            matches.append(rec)
    coverage = (f"Coverage: searched {total} cataloged artifacts "
                f"({suspect} suspect entries excluded)")
    return {"matches": matches, "coverage": coverage, "sweep": sweep_report}


# ---------------------------------------------------------------------
# Persistent rotation state (pk-000415 K-3, pk-000414 D7)
#
# The CLI is one process per invocation, so the in-memory cursor above
# can never advance rotation across real invocations. The cursor and
# the last run's coverage summary therefore live in a DERIVED state
# file, ``sweep-state.json``, in the library home. Derived means: it is
# an optimization record, never a source of truth -- the journal alone
# decides what is cataloged. Losing the file restarts rotation from
# the beginning of the zone (safe: a full pass re-covers everything)
# and resets the epoch; nothing is ever cataloged or skipped *because*
# of this file. The manifest (D12) reads its sweep block from here.
# ---------------------------------------------------------------------

SWEEP_STATE_NAME = "sweep-state.json"


def sweep_state_path(lib):
    return os.path.join(lib.home, SWEEP_STATE_NAME)


def load_sweep_state(lib):
    """Read the derived sweep state; {} when absent or unreadable."""
    try:
        with open(sweep_state_path(lib), "rb") as fh:
            state = json.loads(fh.read().decode("utf-8"))
        return state if isinstance(state, dict) else {}
    except (OSError, ValueError):
        return {}


def store_sweep_state(lib, report, now=None):
    """Persist cursor + coverage after a sweep run. Returns the state
    written. A run that completed a full pass (not partial, at least
    one file scanned) closes a rotation: the epoch advances and the
    cursor resets to the start. A partial run stores the last scanned
    path so the next process resumes rotation after it."""
    from .core import atomic_write, dump_compact, iso
    now = now or _now()
    prev = load_sweep_state(lib)
    epoch = prev.get("cursor_epoch") or 0
    if not isinstance(epoch, int):
        epoch = 0
    state = {
        "cursor": prev.get("cursor"),
        "cursor_epoch": epoch,
        "last_completed_utc": prev.get("last_completed_utc"),
        "coverage": prev.get("coverage"),
        "backlog_estimate": prev.get("backlog_estimate", 0),
        "trigger_orphan_rate": prev.get("trigger_orphan_rate"),
        "files_scanned_last_run": prev.get("files_scanned_last_run"),
        "limit_hit_last_run": prev.get("limit_hit_last_run"),
    }
    if report.get("ran"):
        complete = not report.get("partial")
        if complete and report.get("scanned", 0) > 0:
            state["cursor_epoch"] = epoch + 1
            state["cursor"] = None
        else:
            cursor = getattr(lib, "_sweep_cursor", None)
            if cursor:
                state["cursor"] = cursor
        state["last_completed_utc"] = iso(now)
        state["coverage"] = "complete" if complete else "partial"
        state["backlog_estimate"] = report.get(
            "unswept_orphan_backlog", 0)
        state["trigger_orphan_rate"] = report.get("trigger_orphan_rate")
        state["files_scanned_last_run"] = report.get("scanned")
        state["limit_hit_last_run"] = report.get("limit_hit")
    atomic_write(sweep_state_path(lib),
                 (dump_compact(state) + "\n").encode("utf-8"))
    return state


def run_sweep_persistent(lib, now=None,
                         stability_interval=DEFAULT_STABILITY_INTERVAL,
                         on_first_size_read=None):
    """``run_sweep`` with the rotation cursor loaded from and stored
    to the derived sweep-state file, closing with a PURE rebuild
    (D13). This is the entry point the v2 CLI uses; the report gains a
    ``sweep_state`` key with the state as stored."""
    state = load_sweep_state(lib)
    if state.get("cursor"):
        lib._sweep_cursor = state["cursor"]
    report = run_sweep(lib, now=now,
                       stability_interval=stability_interval,
                       on_first_size_read=on_first_size_read,
                       pure_rebuild=True)
    if os.path.isdir(lib.home):
        report["sweep_state"] = store_sweep_state(lib, report, now=now)
    return report
