# Artifact Lorekeeper

**Artifact Lorekeeper** is a journal-first artifact registry, provenance ledger, reuse index, and lifecycle guardian for multi-agent AI workspaces.

It gives AI agents a shared, verifiable memory of what was created, where it lives, how it changed, and whether it can still be trusted. Generated artifacts are cataloged with checksums and evidence, reusable capabilities can be discovered across registered projects, and aging work can move through controlled storage tiers without losing provenance or recoverability.

Every state change is recorded in an append-only journal. Searchable catalogs and project cards are derived from that record, while fail-closed authorization, bounded scans, fixity checks, deterministic replay, and crash-aware transitions protect managed artifacts from silent corruption and unsafe deletion.

> **Every artifact remembered. Every transition sworn. Every record kept.**

---

## Why Artifact Lorekeeper?

AI agents produce useful files, reports, designs, code, and other artifacts quickly. Without a shared discipline, that work becomes difficult to locate, is rebuilt unnecessarily, or survives without enough evidence to trust it.

Artifact Lorekeeper addresses that problem with four connected capabilities:

- **Artifact registry:** records managed artifacts when they are created or changed, and a reconciliation sweep bounds any miss — nothing in the managed zone stays unrecorded longer than one sweep.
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
- A file that slips past creation-time cataloging is caught by the reconciliation sweep. Swept entries are marked `swept`, carry only a baseline checksum and a filename-inferred summary, and are never presented as verified.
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

### 6. Reconciliation sweep

Cataloging at creation depends on the skill being triggered, and a trigger is a model's decision, not a guarantee. The sweep is the mechanism behind the promise: it compares the managed zone against the journal, under the same library lock and within the scan limits, and registers whatever was missed. It runs at session start and before every catalog search, so a search never answers "not present" for a file that exists but was never registered. Swept files enter at the lowest trust tier — origin `swept`, baseline checksum, summary inferred from the filename — and if a swept file later changes, that drift refreshes the entry instead of condemning it: the file was still being written, not tampered with.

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
│   ├── artifact-lorekeeper      (the deterministic CLI, sole writer after cutover)
│   └── conformance_suite.py
│
├── conformance/
│   └── (modular suite: schemas, validator, reference implementation, tests)
│
├── ORIGIN-SCHEMA-SYNC.md
│
└── references/
    ├── setup-policy.md
    ├── journal-contract.md
    ├── cataloging-sweep.md
    ├── projects-search.md
    ├── intake.md
    ├── lifecycle.md
    ├── audit-repair.md
    ├── CONFORMANCE.md
    └── HOST-COMPATIBILITY.md
```

### Authority order

1. `SKILL.md` (the compact core) plus the one-level `references/*.md` it routes to are normative.
2. Native host-discovery files only point to `SKILL.md`.
3. `README.md` is introductory.

No discovery file or host integration may override `SKILL.md` or its references.

---

## Installation

Install from skills.sh:

```bash
npx skills add zulpham/artifact-lorekeeper
```

Listing: [skills.sh/zulpham/artifact-lorekeeper](https://www.skills.sh/zulpham/artifact-lorekeeper)

Keep the package intact. Host-specific discovery varies, but every installation must retain the complete `SKILL.md` core and its `references/`.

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
| Other chat and agent hosts | Attach or import the complete `SKILL.md` core and its `references/` manually |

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

Recorded 2026-12-05. Every number below states what was actually measured, under what conditions, and what it does not cover.

### The published artifact

- **Packaged conformance runner:** `python3 scripts/conformance_suite.py` → **40 checks, 0 findings** at that date (exit code 0), reproduced identically on three separate runs. The runner has since grown with the CLI surface; re-running it today reports **49 checks, 0 findings**. Anyone can re-run this against the shipped files.
- **Modular conformance suite:** a separate, larger test suite (JSON schemas, a dependency-free validator, a reference implementation, and five test modules) passes **48 of 48 tests**: 17 schema validation, 12 replay determinism, 5 concurrency, 7 crash injection, 7 shared-archive properties. Scope, stated plainly: these 48 tests exercise a reference implementation built to the specification; they are not a test of this repository's files byte for byte.

### The retrieval method, on a large real corpus

The catalog's reason to exist is cheaper retrieval. That was measured on a corpus of 14 real study documents totalling **316,233 tokens** (the largest single file is 89,126 tokens), with a one-line-per-file catalog of **520 tokens** — about 0.16% of the corpus. Ten find-the-fact tasks (exact lookup, semantic lookup, cross-file synthesis, decoy resistance between a study book and its own extraction appendix, and questions whose answers are absent from the corpus) were run for **five rounds** with fresh agents each round, one group searching freely (crawl), one reading the catalog first and opening only what it points to (index-first). Cost is **TTOT — total tool-output tokens**: every tool output an agent receives, grep snippets included, counted from machine logs of an instrumented channel rather than from agent self-reports, because an earlier version of this measurement counted only files opened in full and thereby made the crawl method's main cost invisible.

| Measure (average of 5 rounds) | Crawl | Index-first |
|---|---|---|
| Tool calls per agent | 19.8 | **9.0** |
| Total tool-output tokens (TTOT) | 81,751 | **57,670 (−29.5%)** |
| Whole files opened | **0.4** | 5.6 |
| Correct answers | 10 of 10 | 10 of 10 |

Index-first wins on calls and on total tokens, and loses on whole files opened: crawling agents answer almost entirely from grep snippets and open nearly nothing in full, while index-first agents open the catalog and then the whole documents it names. The token total is the honest arbiter between those two styles, and it favours the catalog. Two qualitative observations from the same runs: no index-first agent ever opened an 89,126-token extraction appendix, and every agent of both methods reported absent information as absent instead of inventing it. Index-first cost was also the more predictable of the two (round range 46,220–79,134 tokens, against 50,022–141,770 for crawl), because its cost is bounded by construction: the catalog, plus exactly the documents the task needs.

### The retrieval method, on a small corpus

### Before / after: finding the right file

Measured on a cluttered 44-file test workspace, five "find the file that answers this" tasks, agents given the same workspace: one crawls the files directly (before), one reads the catalog first (after). The test was run for three rounds with fresh agents each round and averaged; counts are the agents' task-format self-reports, and correctness was checked against ground truth in every round.

| Round | Before (crawl): tool calls / files opened | After (index-first): tool calls / files opened | Correct |
|---|---|---|---|
| 1 | 11 / 5 | 1 / 1 | 5 of 5, both |
| 2 | 2 / 5 | 6 / 6 | 5 of 5, both |
| 3 | 2 / 5 | 6 / 6 | 5 of 5, both |
| **Average** | **5.0 / 5.0** | **4.3 / 4.3** | **5 of 5, both, all rounds** |

Reported plainly: the first round's dramatic gap (11 calls to 1) did not survive averaging. Later crawlers were more efficient, and later index-first agents opened one verification file per task instead of answering from summaries alone. The three-round average shows a modest index-first edge, not a dramatic one, and no universal percentage is derived from it.

### Context-window cost, measured in tokens

The comparison was also measured in tokens (cl100k counts of the full contents of every file opened) on a 59-file workspace: five scenarios, twelve tasks, five rounds with fresh agents each round, averaged. Accuracy was identical everywhere: every agent, both methods, answered all 12 tasks correctly in every round, including reporting absent information as absent instead of inventing it.

| Scenario (tasks) | Crawl: avg tokens read | Index-first: avg tokens read |
|---|---|---|
| Exact-term lookup (3) | 509 | 1,838 |
| Semantic lookup, no shared keywords (3) | 412 | 412 |
| Cross-file synthesis (2) | 519 | 519 |
| Decoy resistance: current vs superseded (2) | 379 | 194 |
| Absent information (2) | 0 | 0 |
| **Total (12 tasks)** | **1,819** | **2,963** |

The catalog's own 1,329 tokens are charged to the first scenario, where it is read. On this small corpus of small files, the catalog does not pay for itself in tokens: index-first cost **62.9% more** overall. Its one clear token win is decoy resistance, **48.7% fewer tokens**, because the catalog records which file is current — something text search cannot see, so crawling agents opened the superseded draft and the copied recipe to check their status while index-first agents did not need to. Whether the fixed catalog cost amortizes at larger scales is what the large-corpus battery above measures. One method limit: grep result snippets that entered the crawling agents' context were not counted, so the crawl figures are lower bounds.

### Limits

- A companion compliance test — two independent agents given only the specification, cataloging 20 of 20 files correctly at creation — was measured against a pre-publication build of this specification. The equivalent test against this published artifact has not been run, so that result is design evidence only and is not claimed for the shipped files.
- The retrieval batteries above measure the retrieval method — a static catalog over real documents — not this package operating end to end in foreign agents' hands.
- TTOT counts the instrumented channel's outputs; the small fixed envelope of each tool call itself is excluded, and it applies to both methods.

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

- schema tests for all 27 generation-2 event types;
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

1. Update `SKILL.md` or the routed `references/*.md` for normative behavior.
2. Do not copy normative rules into host-discovery files.
3. Update schemas, fixtures, and references as required.
4. Run the conformance suite.
5. Treat exit code `2` as a release blocker.
6. Include a failure trace for safety-sensitive changes.

Contributions that weaken authorization, permit simulated verification, or allow destructive operations to bypass the journal and dry-run state machine should not be accepted.

---

## License

Released under the [MIT License](LICENSE). Copyright (c) 2026 zulpham. You may use, copy, modify, merge, publish, and distribute this skill, subject to the license's conditions.

---

## Project identity

**Repository:** `artifact-lorekeeper`  
**Skill name:** `artifact-lorekeeper`  
**Library variable:** `$ARTIFACT_LOREKEEPER_HOME`  
**Project shard:** `.artifact-lorekeeper/`

> **Every artifact remembered. Every transition sworn. Every record kept.**
