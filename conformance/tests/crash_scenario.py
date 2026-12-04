"""Crash-injection scenario runner, executed as a subprocess by
tests/test_g4_crash.py. Usage:

    python3 crash_scenario.py <workdir> <boundary> [variant]

Builds a fresh library under <workdir>, then runs a transition that kills
itself (os._exit(70)) at the named boundary. Exit code 70 means the crash
was injected as planned.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from refimpl import Library  # noqa: E402
from refimpl import lifecycle as L  # noqa: E402
from refimpl.core import sha256_file  # noqa: E402

ART1 = "art_0000000000000001"


def main():
    workdir, boundary = sys.argv[1], sys.argv[2]
    variant = sys.argv[3] if len(sys.argv) > 3 else ""
    home = os.path.join(workdir, "lib")
    zone = os.path.join(workdir, "zone")
    remote = os.path.join(workdir, "remote")
    os.makedirs(zone, exist_ok=True)
    lib = Library(home, seed=777)
    lib.initialize(zone)
    if boundary in ("after_upload", "after_remote_verify"):
        policy = lib.policy()
        policy["frozen_remote"] = {"enabled": True, "target": remote,
                                   "supports_checksum_verify": True}
        import json
        with open(lib.policy_path, "w") as fh:
            json.dump(policy, fh, indent=1, sort_keys=True)
    lib.approve_policy()
    path = os.path.join(zone, "a.txt")
    with open(path, "wb") as fh:
        fh.write(b"alpha-content")
    lib.append_event("create", ART1, {
        "path": path, "size": 13, "sha256": sha256_file(path),
        "hash_status": "baseline_recorded", "summary": "a",
        "summary_evidence": "content_read", "refs": [], "legacy": False})
    lib.rebuild()
    target = "Frozen" if boundary in ("after_upload", "after_remote_verify") \
        else "Warm"
    drid = L.create_dry_run(lib, [(ART1, target)])
    with open(os.path.join(workdir, "drid.txt"), "w") as fh:
        fh.write(drid)
    crash_at = {
        "after_consume": "after_consume",
        "after_prepare": "after_prepare",
        "after_upload": "after_upload",
        "after_remote_verify": "after_remote_verify",
        "after_commit": "after_commit",
        "after_removal": "after_removal",
    }[boundary]
    L.execute_transition(lib, drid, crash_at=crash_at)
    print("ERROR: crash was not injected", file=sys.stderr)
    sys.exit(1)


if __name__ == "__main__":
    main()
