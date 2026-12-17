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
    test_g7_cli.py        G7 the v2 CLI (Release A stage 1) as a real
                          subprocess: command surface, envelopes,
                          persistent sweep cursor, search classes
    test_g8_crash.py      G8 deterministic crash injection (D5 gate):
                          subprocess controller, pipe-announced D17
                          failpoints, SIGKILL at the ten append/
                          rebuild bounds of pk-000415 2.2, recovery
                          classification, negative controls
    test_g9_lock.py       G9 the fourteen-scenario lock matrix
                          (pk-000414 Step 3)
    test_g10_contention.py  G10 1,000-operation multi-process
                          contention + byte-identical rebuild (D5)
    test_g11_shadow.py    G11 writer-preflight shadow exercise over
                          fixture libraries + one synthetic library
                          built from real documents (D2)
    test_g12_migrate.py   G12 A6 writer migrate: cutover proof,
                          generation-1 reader halt, half-state
                          completion, idempotency
    test_g13_release_b.py G13 Release B audit and repair (B1-B5):
                          fixity audit, suspect clear, supersede,
                          transition recovery, card reproject,
                          crash fixtures at the three B failpoints
    test_g14_release_c.py G14 Release C lifecycle (C1-C7):
                          dry-run create, execute, reheat,
                          hostile-archive rules, capability
                          gates, crash fixtures composing with B4
    test_g15_release_d.py G15 Release D frozen + deletion
                          (D1-D4): remote upload/verify,
                          backup snapshot debt, shared-archive
                          repackage, tombstones, crash fixtures
    test_g16_intake_checkpoint.py
                          G16 deferred rows A21-A23: intake
                          survey, intake wave with floor and
                          backlog precedence, checkpoint write
                          and hardened replay consumption
    test_g17_s3_remote.py G17 S3-compatible Frozen remote:
                          SigV4 stdlib signing verified
                          server-side by a fake S3 fixture,
                          conditional PUT collision refusal,
                          read-back checksum verification,
                          credential preconditions, deletion
                          absence proof via HEAD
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
