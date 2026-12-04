"""Shared fixtures for the conformance tests."""

import os
import shutil
import sys
import tempfile
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from refimpl import Library  # noqa: E402
from refimpl.core import sha256_file  # noqa: E402

FIXED_NOW = datetime(2026, 12, 4, 12, 0, 0, tzinfo=timezone.utc)


def make_library(test, seed=1234, deletion_enabled=False,
                 frozen_target=None):
    tmp = tempfile.mkdtemp(prefix="ourlib-test-")
    test.addCleanup(shutil.rmtree, tmp, True)
    home = os.path.join(tmp, "lib")
    zone = os.path.join(tmp, "zone")
    os.makedirs(zone)
    lib = Library(home, seed=seed)
    lib.initialize(zone)
    if deletion_enabled or frozen_target:
        policy = lib.policy()
        if deletion_enabled:
            policy["deletion_enabled"] = True
        if frozen_target:
            os.makedirs(frozen_target, exist_ok=True)
            policy["frozen_remote"] = {
                "enabled": True, "target": frozen_target,
                "supports_checksum_verify": True}
        import json
        with open(lib.policy_path, "w") as fh:
            json.dump(policy, fh, indent=1, sort_keys=True)
    lib.approve_policy()
    return lib, zone, tmp


def add_artifact(lib, zone, name, content, entity_id, legacy=False):
    path = os.path.join(zone, name)
    with open(path, "wb") as fh:
        fh.write(content)
    lib.append_event("create", entity_id, {
        "path": path, "size": len(content),
        "sha256": None if legacy else sha256_file(path),
        "hash_status": "legacy_unverified" if legacy
                       else "baseline_recorded",
        "summary": f"file {name}", "summary_evidence": "content_read",
        "refs": [], "legacy": legacy})
    lib.rebuild()
    return path


def journal_events(lib):
    import json
    out = []
    for raw in lib._read_journal_lines():
        try:
            obj = json.loads(raw.decode("utf-8"))
            if isinstance(obj, dict):
                out.append(obj)
        except (ValueError, UnicodeDecodeError):
            continue
    return out


def resolved_events(lib):
    """Journal events with sidecar payloads resolved."""
    out = []
    for ev in journal_events(lib):
        pay = ev.get("payload") or {}
        if set(pay) == {"sidecar"}:
            resolved, err = lib._resolve_sidecar(pay)
            if err is None:
                ev = {**ev, "payload": resolved}
        out.append(ev)
    return out
