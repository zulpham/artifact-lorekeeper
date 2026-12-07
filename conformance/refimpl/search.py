"""Cross-project discovery for artifact-lorekeeper (pk-000414 D8/D10).

This is the real A18 implementation the transaction matrix calls for;
it replaces the zone-artifact substring helper in ``sweep.discover``
(a different population with different semantics -- pk-000415 K-5).

Population: the FEATURE MAPS of registered projects, read from a pure
replay. The managed zone enters only through the mandatory
pre-discovery sweep (D7), whose coverage is reported on its own axis.

Three axes are kept separate in the result (D8): pointer trust (per
hit: verified / claimed / inferred), search completeness (the
project_search counts), and reconciliation freshness (the
zone_reconciliation block). The outcome is exactly one of the six D8
classes. ``conclusive_miss`` is computed here, by the engine, only
when every one of its conditions holds; a caller (agent) never
infers it. The governing asymmetry: evidence can establish existence;
incomplete coverage cannot establish absence.

Retrieval is two-pass by design (D10): this module is pass 1,
deterministic recall -- canonical capabilities resolved by
``vocabulary`` (exact canonical / approved-alias match) plus
normalized free-form pattern tokens. Pass 2 (agent reranking of the
returned candidates) belongs to the skill layer; this module never
invents hits and exposes its full query plan so the agent's
expansions stay visible evidence.
"""

import os
from datetime import datetime, timezone

from . import sweep as sweep_mod
from . import vocabulary as vocab_mod
from .core import sha256_file


def _now():
    return datetime.now(timezone.utc)


def _verify_feature_files(lib, record, feature):
    """Verify a feature's file pointers against the project root.

    Returns a list of {"rel_path", "status"} where status is
    verified | mismatch | missing | unverified (no checksum recorded)
    | unverified_oversized | outside_root. Verification is a read of
    the pointed files only; it appends nothing.
    """
    root = record.get("path_or_root") or ""
    root_real = os.path.realpath(root)
    try:
        hash_cap = lib.policy().get("hash_cap_bytes", 104857600)
    except (OSError, ValueError):
        hash_cap = 104857600
    out = []
    for entry in feature.get("files", []):
        rel = entry.get("rel_path")
        path = os.path.join(root, rel) if rel else root
        real = os.path.realpath(path)
        status = {"rel_path": rel}
        if real != root_real and not real.startswith(root_real + os.sep):
            status["status"] = "outside_root"
        elif not os.path.isfile(real):
            status["status"] = "missing"
        elif entry.get("sha256") is None:
            status["status"] = "unverified"
        elif os.path.getsize(real) > hash_cap:
            status["status"] = "unverified_oversized"
        elif sha256_file(real) == entry["sha256"]:
            status["status"] = "verified"
        else:
            status["status"] = "mismatch"
        out.append(status)
    return out


def _feature_trust(feature, file_statuses):
    """Pointer trust for one hit (D8 axis 1)."""
    if any(s["status"] == "verified" for s in file_statuses):
        return "verified"
    if feature.get("evidence") == "filename_inferred":
        return "inferred"
    return "claimed"


def _intake_backlog_outstanding(lib):
    for raw in lib._read_journal_lines():
        try:
            import json
            obj = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            continue
        if isinstance(obj, dict) and obj.get("event_type") == \
                "intake_backlog":
            return True
    return False


def search_projects(lib, query_text="", capabilities=None, patterns=None,
                    expansion_author=None, now=None,
                    stability_interval=sweep_mod.DEFAULT_STABILITY_INTERVAL,
                    pre_sweep=True):
    """Deterministic discovery over registered projects' feature maps.

    ``capabilities`` / ``patterns`` are the caller's explicit query
    terms (the visible agent expansion of D10); ``expansion_author``
    names who proposed them and is recorded in the query plan.
    Returns the A18 result dict (the CLI wraps it in its envelope).
    """
    now = now or _now()
    sweep_report = None
    if pre_sweep:
        sweep_report = sweep_mod.run_sweep_persistent(
            lib, now=now, stability_interval=stability_interval)

    vocab, _ext_ids = vocab_mod.load_library_vocabulary(lib)
    canonicals, resolutions, ambiguous = vocab.resolve_query(
        query_text or "")
    proposed = []
    for cap in capabilities or []:
        res = vocab.resolve(cap)
        if res["status"] == "resolved":
            if res["canonical"] not in canonicals:
                canonicals.append(res["canonical"])
            resolutions.append({"term": cap, **res})
        elif res["status"] == "ambiguous":
            ambiguous[cap] = res["candidates"]
            resolutions.append({"term": cap, **res})
        else:
            proposed.append(vocab_mod.normalize(cap))
            resolutions.append({"term": cap, "status": "proposed",
                                "canonical": None, "basis": "agent",
                                "candidates": []})
    search_capabilities = list(canonicals) + proposed
    query_tokens = set(vocab_mod.tokenize(query_text or ""))
    for pat in patterns or []:
        query_tokens.update(vocab_mod.tokenize(pat))
    query_plan = {
        "user_text": query_text or "",
        "canonical_capabilities": search_capabilities,
        "patterns": sorted(query_tokens),
        "expansion_author": expansion_author,
        "vocabulary_versions": vocab.versions,
        "resolutions": resolutions,
        "ambiguous": ambiguous,
    }

    state = lib.replay(now=now)
    records = state["records"]
    projects = {eid: rec for eid, rec in records.items()
                if rec.get("kind") == "project"}
    registered = len(projects)
    searched = 0
    without_feature_map = 0
    suspect_excluded = 0
    permission_blocked = 0  # map search reads no project disks (pass 1)
    hits = []
    for eid in sorted(projects):
        rec = projects[eid]
        if rec.get("trust_state") == "suspect":
            suspect_excluded += 1
            continue
        searched += 1
        features = rec.get("features") or []
        if not features:
            without_feature_map += 1
            continue
        for feature in features:
            cap_norm = vocab_mod.normalize(feature.get("capability"))
            basis = None
            matched_tokens = []
            if cap_norm in search_capabilities:
                basis = "capability"
            else:
                hay_tokens = set(vocab_mod.tokenize(
                    feature.get("pattern")))
                hay_tokens |= vocab.capability_tokens(
                    feature.get("capability"))
                matched_tokens = sorted(query_tokens & hay_tokens)
                if matched_tokens:
                    basis = "pattern_token"
            if basis is None:
                continue
            files = _verify_feature_files(lib, rec, feature)
            hits.append({
                "project": eid,
                "project_name": rec.get("name"),
                "root": rec.get("path_or_root"),
                "capability": feature.get("capability"),
                "pattern": feature.get("pattern"),
                "evidence": feature.get("evidence"),
                "trust": _feature_trust(feature, files),
                "basis": basis,
                "matched_tokens": matched_tokens,
                "files": files,
            })

    if sweep_report is None:
        zone = {"coverage": "not_run", "files_scanned": None,
                "limit": None, "continuation_cursor": None,
                "known_backlog": None}
        sweep_complete = False
        no_inaccessible = False
    elif not sweep_report.get("ran"):
        zone = {"coverage": "not_run", "files_scanned": 0,
                "limit": None, "continuation_cursor": None,
                "known_backlog": None}
        sweep_complete = False
        no_inaccessible = False
    else:
        zone = {
            "coverage": "partial" if sweep_report["partial"]
                        else "complete",
            "files_scanned": sweep_report["scanned"],
            "limit": sweep_report["limit_hit"],
            "continuation_cursor": bool(sweep_report["partial"]),
            "known_backlog": sweep_report["unswept_orphan_backlog"],
        }
        sweep_complete = not sweep_report["partial"]
        no_inaccessible = sweep_report.get("excluded", 0) == 0

    conditions = {
        "replay_complete": not state["incomplete"],
        "all_projects_searched": suspect_excluded == 0,
        "feature_maps_complete": without_feature_map == 0
                                 and registered > 0,
        "no_permission_blocked": permission_blocked == 0,
        "intake_backlog_clear": not _intake_backlog_outstanding(lib),
        "sweep_rotation_complete": sweep_complete,
        "no_inaccessible_paths": no_inaccessible,
    }
    if hits:
        trusts = {h["trust"] for h in hits}
        if "verified" in trusts:
            outcome = "verified_hit"
        elif "claimed" in trusts:
            outcome = "claimed_hit"
        else:
            outcome = "inferred_hit"
    elif state["incomplete"]:
        outcome = "unknown"
    elif all(conditions.values()):
        outcome = "conclusive_miss"
    else:
        outcome = "bounded_miss"

    coverage_line = (
        f"Coverage: searched {searched} of {registered} registered "
        f"projects ({without_feature_map} have no feature map; "
        f"{suspect_excluded} suspect entries excluded).")
    return {
        "outcome": outcome,
        "hits": hits,
        "project_search": {
            "searched": searched,
            "registered": registered,
            "without_feature_map": without_feature_map,
            "permission_blocked": permission_blocked,
            "suspect_excluded": suspect_excluded,
        },
        "zone_reconciliation": zone,
        "query_plan": query_plan,
        "conclusive_conditions": conditions,
        "coverage_line": coverage_line,
        "sweep": sweep_report,
    }
