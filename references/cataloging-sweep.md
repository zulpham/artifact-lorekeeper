# Cataloging and the reconciliation sweep

Normative reference for Artifact Lorekeeper, routed from the core `SKILL.md` (load the core first; its safety constraints and invariants bind here). Commands covered: `artifact register/update/access/pin/unpin/refs/refs-update/checksum-backfill`, `sweep`. Steps below that say append, rebuild, or under the lock are executed by these CLI commands, never by hand.

## Cataloging, editing, moving (managed zone)

Requires ACTIVE policy. Steps:
1. Resolve the final path canonically; it must remain inside the managed zone (Path containment).
2. Finish writing and close the file FIRST. Only then compute size and SHA-256 from the final bytes; "at creation" means at the creation step of your workflow, never of a partial file. Files above the hash cap: `sha256: null`, `hash_status: oversized`. An oversized file is not exempt from fixity forever: it becomes eligible for lifecycle execution or deletion only after a deferred streaming checksum (a maintenance operation bounded by `streaming_hash_max_seconds`) records its baseline via `checksum_backfill`. If the streaming checksum exceeds its time budget, abort it, leave `hash_status: oversized` (never store a partial hash), and append `operation_fail`.
3. Set `summary_evidence` honestly: `content_read` only if you actually read the content; hashing alone never licenses it. Summaries are one line, at most 200 characters, stripped of newlines and control characters.
4. Append the event (`create`, or `update` for edits/moves — with the new summary whenever it changed) under the lock, then rebuild. If cataloging fails, report the artifact as created-but-uncataloged; do not claim silent completion.

## Reconciliation sweep

Requires ACTIVE policy. A swept entry repairs missed born-cataloging; it is not an alternative intake path.
1. **Guarantee, bounded.** Every stable zone file scanned is cataloged by sweep end; if `scan_limits` are hit, coverage is partial, this guarantee excludes the unscanned tail, and partial coverage is reported.
2. **Timing.** No ACTIVE policy, no sweep; First-run fast paths are unchanged. Run at session start and before every discovery query; write-hooks are optional accelerators only.
3. **Scope.** Zone only, under the library lock, within `scan_limits` and `scan_exclusions`, in path order rotating across sweeps; respect Path containment. Exclude `.artifact-lorekeeper-staging-<rand>`; archives and bundles are opaque files, never extracted.
4. **Stability.** Catalog only if size is identical at two reads separated by a generous interval — a heuristic, not proof. Re-check size at append time under the lock; if changed, skip this sweep. The drift rule (item 7) is the backstop.
5. **Orphans.** Append `create` (`origin: swept`, `legacy: false`, baseline hash; oversized: `sha256: null`, `hash_status: oversized`), summary from the filename, `summary_evidence: filename_inferred`; never read content for a summary. Swept entries are presented at the lowest trust tier, never as the equals of born-registered entries. Idempotence is checked against journal `create` events for the path; a cataloged path is never re-created. An `origin`-rejected append is blocked / created-but-uncataloged, never retried without `origin`.
6. **Known entries missing.** Use the existing missing-file path, except entities named by an unpaired `transition_prepare`; the sweep never tombstones, deletes, or drops entries.
7. **Drift in swept entries.** A qualifying case is sweep-detected drift in an entity with `origin: swept` and `hash_status: baseline_recorded` that has never derived `matched` — no `checksum_backfill` with result `matched`, and no `access` event whose `sha256_at_read` equalled the baseline, in its history. Emit exactly one `update` `{path, size, sha256, hash_status: baseline_recorded}`; no mismatched backfill, no `audit_suspect`. It lapses permanently at the first derivation to `matched`. Drift detected by pointer verification, audit, or access takes the normal path.
8. **Temperature.** A swept entry's clock starts at discovery.
9. **Reporting.** No findings, no report. Findings preceding a Compact-mode operation ride in that operation's Compact line, event IDs listable; a Full-mode sweep report appears only when the sweep is itself the invoked operation or precedes a Full-mode operation. Report the trigger-orphan rate per session and the unswept-orphan backlog as separate metrics. The Risks line names outstanding dry-runs for an entity as stale whenever a refresh `update` is emitted; orphan creates cannot stale a dry-run.
10. **Precedence and never.** Files covered by an outstanding `intake_backlog` event are intake's, not the sweep's; a cold-start survey population is not swept before the survey reports. The sweep never tombstones, deletes, drops entries, reads content for a summary, extracts anything, or catalogs outside the zone.

## Path containment, commands, and scans

Resolve every candidate path to its canonical form before reading or writing. Reject any path whose resolved target leaves its approved root (managed zone, registered project root, library home). Never follow a symlink that resolves outside the root being scanned. Execute every external command (git, zip, tar, 7z, xz, sha256 tools) as an argument list with no shell interpolation of paths or user strings — filenames are untrusted data. Scans exclude the policy exclusion list plus binary files by default, honour `scan_limits`, and report skipped and inaccessible paths. Do not guess at the contents of paths you could not read.
