# Trust, audit, repair, recovery

Normative reference for Artifact Lorekeeper, routed from the core `SKILL.md` (load the core first; its safety constraints and invariants bind here). Commands covered: `audit`, `suspect clear`, `repair supersede`, `recover transitions`. Steps below that say append, rebuild, or under the lock are executed by these CLI commands, never by hand.

## Trust, provenance, and the audit

Every entry carries provenance (author, timestamp, evidence type) and two separate fixity facts: `hash_status` (what the checksum record actually proves) and `summary_evidence` (how the summary was earned). Conflating them launders guesses into facts; keep them separate in every record and every answer. Provenance is agent-attested until audited — say so. The periodic fixity audit (under the lock) samples entries against reality WITHOUT emitting access events; on a mismatch it appends `checksum_backfill` (result: mismatched) AND `audit_suspect`, on a missing file `audit_suspect` — the ENTRY is marked `suspect` and excluded from answers; the file is never touched — and writes a report (checked, verified, mismatched, newly suspect, unverified percentage) into `reports/`. A `suspect` state is cleared only by `suspect_clear` after a fresh verification and explicit user confirmation.

## Audit, repair, and recovery commands

`audit` checks fixity over every non-deleted artifact whose source was not transition-removed: already-suspect entries are reported, never re-audited as new; a mismatch journals `checksum_backfill` (mismatched) then `audit_suspect`; a missing file journals `audit_suspect` (missing_file); drift in a swept entry refreshes its provisional baseline by `update` instead. Unverified entries are counted checked-but-unverified, never silently baselined. The report is written atomically to `reports/`; audited files are untouched and no access events are emitted.

`suspect clear` is the only way back from `suspect`, and its confirmation flags naming the entity, approver, resolution reason, and expected checksum are a precondition enforced in the command. Clearing to bytes that differ from the pre-suspect baseline requires an explicit accept-new-baseline flag, and the envelope names the previous and new baselines — blessing changed bytes is a human decision recorded in the journal, never a silent default. A missing file cannot be cleared; an entity whose source was transition-removed can be cleared against its verified transition archive.

`repair supersede` appends a `supersede` whose corrected payload is validated complete against the target type's registry schema before appending; it refuses unknown targets, wrong-entity targets, supersede-of-supersede, and forks.

`recover transitions` reconciles incomplete transitions before new lifecycle work, per the recovery contract routed from the core: uncommitted archives are discarded only when no commit references them, protected paths are never deleted, changed sources are conflicts for the operator, and a consumed deletion dry-run left unclosed by a crash is completed with a recovery `tombstone` only when the path is verified absent and the governing event is unchanged. Recovery never guesses and never completes a Frozen backup silently.
