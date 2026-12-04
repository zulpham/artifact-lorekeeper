# Artifact Lorekeeper

**Artifact Lorekeeper** is a journal-first artifact registry, provenance ledger, reuse index, and lifecycle guardian for multi-agent AI workspaces.

It gives AI agents a shared, verifiable memory of what was created, where it lives, how it changed, and whether it can still be trusted. Generated artifacts are cataloged with checksums and evidence, reusable capabilities can be discovered across registered projects, and aging work can move through controlled storage tiers without losing provenance or recoverability.

Every state change is recorded in an append-only journal. Searchable catalogs and project cards are derived from that record, while fail-closed authorization, bounded scans, fixity checks, deterministic replay, and crash-aware transitions protect managed artifacts from silent corruption and unsafe deletion.

> **Every artifact remembered. Every transition sworn. Every record kept.**

---

## Why Artifact Lorekeeper?

AI agents produce useful files, reports, designs, code, and other artifacts quickly. Without a shared discipline, that work becomes difficult to locate, is rebuilt unnecessarily, or survives without enough evidence to trust it.

Artifact Lorekeeper addresses that problem with four connected capabilities:

- **Artifact registry:** records managed artifacts when they are created or changed.
- **Provenance ledger:** preserves append-only evidence about identity, checksums, activity, trust, and lifecycle state.
- **Reuse index:** helps agents find existing capabilities before implementing duplicates.
- **Lifecycle governance:** moves eligible artifacts through controlled storage tiers using explicit policy, dry-runs, verification, and recovery rules.

The governing principle is simple:

> **The journal is truth. The catalog is derived.**

---

## Core guarantees

Artifact Lorekeeper is designed to fail closed.

- No destructive operation runs without an approved policy and an explicit, single-use dry-run.
- Every execution is bound to the exact path, entity, size, checksum, and state-defining event that the user approved.
- Registered-project files are never archived or deleted by the lifecycle engine.
- Maintenance reads do not masquerade as semantic use.
- A first checksum establishes a baseline; it does not pretend to be independent verification.
- Unknown schema versions or event types stop replay and block mutation.
- Archive members are validated before extraction, with limits on count, expanded size, compression ratio, and runtime.
- Frozen storage requires verified remote identity and checksum before local removal.
- The catalog can always be rebuilt from the journal; rebuilds never append to the journal.
- If a runtime lacks a required capability, the operation returns `blocked` rather than simulating success.

---

## How it works

### 1. Journal-first state

All durable changes are appended to `journal.jsonl` using a closed, versioned event taxonomy. Events are validated, durably written, read back, and parsed before success is reported.

### 2. Derived catalog

`catalog.jsonl` is rebuilt deterministically from the journal. Project cards are projections of journal state, not independent sources of truth.

### 3. Managed zone

Lifecycle operations apply only to artifacts inside the explicitly approved managed zone. Scratch files outside that zone and source files inside registered projects remain outside lifecycle control.

### 4. Registered projects

Projects can publish a local `.artifact-lorekeeper/card.json` containing their stack and reusable capabilities. The shard is protected from Git commits before it is created.

### 5. Verified transitions

Lifecycle operations use a durable state machine:

```text
transition_prepare
    -> build and validate
    -> test extraction and checksum comparison
    -> atomic publication
    -> remote_verify, when Frozen
    -> transition_commit
    -> catalog verification
    -> backup snapshot, when required
    -> source removal
    -> transition_source_removed
```

A partial outcome produces `transition_fail`; it never silently advances to a destructive phase.

---

## Lifecycle tiers

Temperature is derived from the latest semantic activity: creation, update, access, or reheat. Maintenance work such as surveys, fixity audits, and catalog rebuilds does not count as activity.

| Tier | Exact elapsed age | Storage behavior |
|---|---:|---|
| **Hot** | `[0, 30 days)` | Active managed-zone artifact |
| **Warm** | `[30, 90 days)` | Verified archive stored outside the managed zone |
| **Cold** | `[90, 365 days)` | Deterministic compressed archive in library storage |
| **Frozen** | `[365 days, ∞)` | Verified remote storage, when enabled by policy |

Pins, trust state, relation brakes, policy settings, fixity status, and dry-run approval can block a transition regardless of age.

---

## Package structure

```text
artifact-lorekeeper/
├── SKILL.md
├── README.md
├── AGENTS.md
├── CLAUDE.md
├── GEMINI.md
├── .hermes.md
│
├── .cursor/
│   └── rules/
│       └── artifact-lorekeeper.mdc
│
├── .kiro/
│   └── steering/
│       └── artifact-lorekeeper.md
│
├── agents/
│   └── ui_metadata.yaml
│
├── scripts/
│   └── conformance_suite.py
│
└── references/
    ├── CONFORMANCE.md
    └── HOST-COMPATIBILITY.md
```

### Authority order

1. `SKILL.md` is normative.
2. Native host-discovery files only point to `SKILL.md`.
3. Files under `references/` are explanatory.
4. `README.md` is introductory.

No discovery file or host integration may override `SKILL.md`.

---

## Installation

Install from skills.sh:

```bash
npx skills add zulpham/artifact-lorekeeper
```

Listing: [skills.sh/zulpham/artifact-lorekeeper](https://www.skills.sh/zulpham/artifact-lorekeeper)

Keep the package intact. Host-specific discovery varies, but every installation must retain the complete `SKILL.md`.

### Generic workspace installation

```bash
unzip artifact-lorekeeper.zip
cd artifact-lorekeeper
python3 scripts/conformance_suite.py
```

### Configure the library home

Configure the library home through its environment variable:

```bash
export ARTIFACT_LOREKEEPER_HOME="$HOME/artifact-lorekeeper"
```

The protocol identifiers follow the product name: `$ARTIFACT_LOREKEEPER_HOME` for the library home and `.artifact-lorekeeper/` for the project shard.

The first run remains inactive until the user:

1. confirms the library-home path;
2. confirms the proposed managed-zone path;
3. validates that the paths do not overlap forbidden roots; and
4. explicitly approves the exact bytes of `policy.json`.

---

## Host compatibility

Artifact Lorekeeper provides native or delegated discovery files for selected agent environments. Automatic discovery and tool access are host-dependent.

| Host family | Entry point |
|---|---|
| Microsoft Copilot Skills | `SKILL.md`, `agents/ui_metadata.yaml` |
| Claude Code | `CLAUDE.md` |
| Codex and AGENTS-compatible agents | `AGENTS.md` |
| Cursor | `.cursor/rules/artifact-lorekeeper.mdc`, `AGENTS.md` |
| Kiro | `.kiro/steering/artifact-lorekeeper.md`, `AGENTS.md` |
| Hermes Agent | `.hermes.md`, `AGENTS.md` |
| Gemini-oriented coding agents | `GEMINI.md` |
| Other chat and agent hosts | Attach or import the complete `SKILL.md` manually |

See [`references/HOST-COMPATIBILITY.md`](references/HOST-COMPATIBILITY.md) for capability requirements, installation patterns, and the distinction between discovery compatibility and execution compatibility.

---

## Conformance suite

Run the packaged specification checks:

```bash
python3 scripts/conformance_suite.py
```

Audit a configured library home:

```bash
python3 scripts/conformance_suite.py \
  --library-home "$ARTIFACT_LOREKEEPER_HOME"
```

Test deterministic replay with a reference rebuild implementation:

```bash
python3 scripts/conformance_suite.py \
  --library-home "$ARTIFACT_LOREKEEPER_HOME" \
  --replay-command "python3 /path/to/rebuild.py" \
  --replay-runs 100
```

Emit machine-readable results:

```bash
python3 scripts/conformance_suite.py \
  --library-home "$ARTIFACT_LOREKEEPER_HOME" \
  --json
```

Exit codes:

| Code | Meaning |
|---:|---|
| `0` | Pass |
| `1` | Warnings only |
| `2` | High or critical failure; release blocked |

The conformance runner validates the closed event taxonomy, journal structure, policy identity, sidecars, dry-runs, transition ordering, malformed-line derivation, and optional replay determinism. It does not claim to prove crash safety without implementation-level crash injection and concurrency testing.

See [`references/CONFORMANCE.md`](references/CONFORMANCE.md) for full usage and limitations.

---

## Measured results

Recorded 2026-12-05, from the published artifact at the commit current on that date. Every number below states what was actually measured and what it does not cover.

- **Packaged conformance runner:** `python3 scripts/conformance_suite.py` → **40 checks, 0 findings** (exit code 0), reproduced identically on three separate runs. Anyone can re-run this against the shipped files.
- **Modular conformance suite:** a separate, larger test suite (JSON schemas, a dependency-free validator, a reference implementation, and five test modules) passes **48 of 48 tests**: 17 schema validation, 12 replay determinism, 5 concurrency, 7 crash injection, 7 shared-archive properties. Scope, stated plainly: these 48 tests exercise a reference implementation built to the specification; they are not a test of this repository's files byte for byte.

No universal percentage claims are made. Retrieval and foreign-agent compliance measurements exist for this design, but they were earned against a pre-publication build of the specification, so they are not claimed for this published artifact until they are re-measured against it.

---

## Output modes

Artifact Lorekeeper uses two output forms.

### Compact mode

Single-file operations can end with one structured line:

```text
[artifact-lorekeeper: completed | events=<event_id[,event_id...]|none> | entity=<entity_id|none> | risks=none]
```

### Full mode

Discovery, registration, intake, lifecycle, reheat, deletion, and audit workflows report:

1. `Result`
2. `Scope`
3. `Evidence`
4. `Coverage`
5. `Changes`
6. `Risks or blockers`
7. `Next action`

Discovery places the searched-of-registered coverage line before `Result`, by design.

---

## Safety boundaries

Artifact Lorekeeper is not:

- a substitute for source control;
- a generic backup product;
- a database server;
- a remote-storage provider;
- a license to delete files based on age alone;
- proof that every host can perform durable filesystem operations.

A browser-only or sandboxed agent may review policies, inspect uploaded records, or perform read-only diagnostics while still being unable to satisfy the requirements for locks, `fsync`, atomic rename, Git inspection, safe extraction, or verified remote storage. Such operations must remain blocked.

---

## Current maturity

The skill specification and portable conformance runner are production-oriented, but unattended destructive deployment should require a reference implementation that also passes:

- schema tests for all 26 event types;
- golden journal replay fixtures;
- concurrent append and lock-reclamation tests;
- atomic dry-run consumption tests;
- crash injection at every transition boundary;
- hostile archive fixtures;
- shared-archive transition and deletion tests;
- full replay versus checkpoint replay comparisons; and
- byte-identical derived-output checks.

---

## Contributing

Changes should preserve one-source-of-truth discipline:

1. Update `SKILL.md` for normative behavior.
2. Do not copy normative rules into host-discovery files.
3. Update schemas, fixtures, and references as required.
4. Run the conformance suite.
5. Treat exit code `2` as a release blocker.
6. Include a failure trace for safety-sensitive changes.

Contributions that weaken authorization, permit simulated verification, or allow destructive operations to bypass the journal and dry-run state machine should not be accepted.

---

## License

Add the repository's chosen license in a root `LICENSE` file. Until a license is included, the repository should not imply that reuse, modification, or redistribution rights have been granted.

---

## Project identity

**Repository:** `artifact-lorekeeper`  
**Skill name:** `artifact-lorekeeper`  
**Library variable:** `$ARTIFACT_LOREKEEPER_HOME`  
**Project shard:** `.artifact-lorekeeper/`

> **Every artifact remembered. Every transition sworn. Every record kept.**
