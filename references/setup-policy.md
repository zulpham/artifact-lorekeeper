# Setup and policy

Normative reference for Artifact Lorekeeper, routed from the core `SKILL.md` (load the core first; its safety constraints and invariants bind here). Commands covered: `init`, `policy approve`, `status`, `doctor`, `writer preflight/migrate`. Steps below that say append, rebuild, or under the lock are executed by these CLI commands, never by hand.

## Policy

The policy is a canonical JSON object stored in `policy.json` with exactly these fields: `schema_version` (1), `status` (INACTIVE | ACTIVE), `managed_zone` (absolute path | null), `max_event_bytes` (65536), `hash_cap_bytes` (104857600), `streaming_hash_max_seconds` (60), `dry_run_ttl_seconds` (86400), `hot_days` (30), `warm_days` (90), `cold_days` (365), `wave` {min_recent_days 30, min_recent_count 50, max_per_wave 200}, `scan_limits` {max_depth 8, max_files 2000, max_bytes 52428800, max_seconds 30}, `scan_exclusions` [.git, node_modules, dist, build, .venv, vendor, target, __pycache__], `archive_limits` {max_members 1000, max_expanded_bytes 1073741824, max_compression_ratio 100, max_extract_seconds 30}, `cold_format` {tool: "tar+xz", level: 6}, `frozen_remote` {enabled: false, target: null, supports_checksum_verify: false}, `deletion_enabled` (false). (Values shown are the first-run defaults.) One further field appears only after cutover: optional `writer` {mode: "cli_required", ...}, written by `writer migrate`; its absence means the library is still in the pre-cutover prose regime.

**Policy identity.** `policy_sha256` is the SHA-256 of the exact bytes of `policy.json`. It is NEVER stored inside `policy.json` (a digest cannot contain itself). It is computed at approval time and recorded in the `policy_approve` event and in every dry-run file; execution compares a freshly computed digest of the current file against the recorded one.

**Activation gate.** The library is ACTIVE only when `policy.json` exists with `status: ACTIVE` and a matching `policy_approve` event is in the journal. Before ACTIVE: cataloging, registration, intake, and lifecycle actions are all blocked; a lookup against a half-initialized library gets the incomplete-setup line (First run), not results.

## First run

1. Confirm BOTH the library home and the proposed managed zone with the user, and validate both (Layout) WITHOUT writing anything.
2. Create the layout with empty `journal.jsonl`, `catalog.jsonl`, and `malformed_lines.jsonl`; append the journal's first event, `initialize` {home, managed_zone_proposed}.
3. Write the default `policy.json` with `status: INACTIVE` and the confirmed managed zone.
4. Wait for the user's explicit approval. On approval: set `status: ACTIVE`, compute `policy_sha256` over the final file bytes, append `policy_approve`, and rebuild.
5. Cut over to the CLI writer: run `artifact-lorekeeper writer migrate`. Until this step, the library is in the pre-cutover prose regime — `status` reports writer mode `prose` and `writer preflight` says so — and the CLI is not yet the sole writer. Done when `status` reports writer mode `cli_required` and a `writer_migration` event is in the journal.
6. Uninitialized and half-initialized lookups: if no `policy.json` exists, answer exactly one line — `artifact-lorekeeper is not initialized at <path>; say "initialize artifact-lorekeeper" to set it up.` If setup exists but is not ACTIVE, answer one line saying setup is incomplete and policy approval is pending. Both fast-paths are EXEMPT from the Output contract. Do not crawl the disk.

## Status, doctor, writer

`status` reports library state and the capability table read-only. `doctor` diagnoses without mutating: it names each failed invariant and the safe operation that remains (for example outstanding intake backlog, an unusable or orphan checkpoint snapshot, Frozen backup debt, deletion recovery state, and whether failpoint hooks are armed in a test build). `writer preflight` checks writer mode and minimum version before mutation; `writer migrate` records a writer migration as its own `writer_migration` event — there is never a period with two active writers.
