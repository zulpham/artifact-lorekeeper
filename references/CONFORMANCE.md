# Conformance suite

Run the packaged specification checks:

```bash
python3 scripts/conformance_suite.py
```

Audit a live library home:

```bash
python3 scripts/conformance_suite.py --library-home "$ARTIFACT_LOREKEEPER_HOME"
```

Test byte-deterministic replay with a reference implementation:

```bash
python3 scripts/conformance_suite.py \
  --library-home "$ARTIFACT_LOREKEEPER_HOME" \
  --replay-command "python3 /path/to/rebuild.py" \
  --replay-runs 100
```

Machine-readable results:

```bash
python3 scripts/conformance_suite.py --library-home "$ARTIFACT_LOREKEEPER_HOME" --json
```

Exit codes: `0` pass, `1` warnings only, `2` high or critical failure.

The runner uses only the Python standard library. It validates the skill's closed taxonomy and core invariants, journal syntax and event identity, exact-byte policy approval, sidecar containment and checksums, dry-run frozen fields, transition ordering, malformed-line derivation, and optional replay determinism.

It does not pretend to prove filesystem crash safety without a reference implementation. Crash injection and high-contention append testing require implementation entrypoints; supply the replay command now, and add implementation-specific mutation commands before enabling unattended destructive operations.
