# artifact-lorekeeper conformance suite

Executable conformance tests for the **artifact-lorekeeper** specification
(`../SKILL.md`, frozen at v9). The suite treats the spec text as ground
truth: it contains machine-readable schemas for the spec's data formats,
a small reference implementation of the spec's core mechanics, and five
test groups in the priority order fixed by the build record
(`../../suite-conformance-artifact-lorekeeper.md`, pk-000409).

Everything is Python standard library only — no pip installs, no
network. The reference implementation is a test harness for the spec,
not a product.

## Layout

```
conformance/
  README.md               this file
  schemas/
    event-registry.json   machine-readable source of truth for the
                          journal contract (generation-1 profile plus
                          the generation-2 writer_migration addition)
    registry.py           registry loader, registry field gate, and
                          registry/schema alignment checker
    event.schema.json     journal event envelope + the registry-governed
                          event_type enum + per-type payload shapes
                          (incl. success-only remote_verify, and the
                          optional `origin` field on `create` with enum
                          born|swept|legacy -- see ORIGIN-SCHEMA-SYNC.md)
    policy.schema.json    canonical policy document
    catalog.schema.json   one derived catalog record (carries optional
                          `origin` on artifact records only)
    dry-run.schema.json   persisted dry-run document (frozen candidate
                          expectations, consumed flag)
    manifest.schema.json  archive manifest embedded in bundles
    sidecar.schema.json   sidecar reference payload
    validate.py           dependency-free validator for the JSON-Schema
                          subset used here (type, const, enum, required,
                          properties, additionalProperties, items,
                          minItems, pattern, minLength/maxLength,
                          minimum, oneOf, allOf, $ref) plus the spec's
                          envelope rules (single-item vs sys_journal
                          multi-item transition envelopes)
  refimpl/
    core.py               library lock (.lock directory protocol),
                          journal append with sidecar substitution,
                          pure replay/rebuild (derived catalog, derived
                          malformed-lines report, checkpoints,
                          supersede, temperature, `origin` derivation)
    lifecycle.py          dry-runs with atomic consumption, transitions
                          (incl. the Frozen ordering and the
                          shared-archive all-or-repackage rule),
                          reheat, deletion, crash recovery
    sweep.py              reconciliation sweep (SKILL.md 'Reconciliation
                          sweep'): session-start and pre-discovery
                          orphan registration with `origin: swept`,
                          stability guard, qualifying swept-drift
                          refresh, missing-file path, intake-backlog
                          precedence
  tests/
    helpers.py            deterministic fixtures (seeded RNG, fixed clock)
    crash_scenario.py     subprocess scenario runner for G4 (kills itself
                          with os._exit at a named boundary)
    test_g1_schemas.py    G1 schema validation
    test_g2_replay.py     G2 replay determinism
    test_g3_concurrency.py  G3 concurrency
    test_g4_crash.py      G4 crash injection
    test_g5_shared.py     G5 shared-archive properties
    test_sweep.py         sweep tests (pk-000413 section 5.7 scenarios)
                          + origin schema-sync tests
    test_g6_registry.py   G6 Step 0 registry/schema/validator/replay
                          alignment fixtures
```

## Running

From this directory:

```
python3 -m unittest discover -s tests -t .
```

Single group, e.g. G3:

```
python3 -m unittest tests.test_g3_concurrency
```

Tests are deterministic (all randomness is seeded; wall-clock time is
never used for state) and the whole suite runs in seconds. G4 spawns
short-lived Python subprocesses that kill themselves at the six
spec-defined crash boundaries and then exercises recovery.

## Failure classification

Per the build record: a failing test is either an **implementation
bug** (the reference implementation deviates from the spec — fix the
implementation) or a **specification defect** (the v9 text cannot be
implemented as written, or two of its rules contradict — do NOT patch
the spec and do NOT force the test green; record the finding in
pk-000409 with the failing test name, the spec passages in conflict,
and a minimal reproduction).

Results are recorded in the `## Results` section of
`../../suite-conformance-artifact-lorekeeper.md` (pk-000409).
