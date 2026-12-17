# Cold-start intake

Normative reference for Artifact Lorekeeper, routed from the core `SKILL.md` (load the core first; its safety constraints and invariants bind here). Commands covered: `intake survey`, `intake wave`. Steps below that say append, rebuild, or under the lock are executed by these CLI commands, never by hand.

## Cold start: the amnesty protocol

Requires ACTIVE policy.
1. **Survey first, touch nothing.** Read-only walk of the managed zone and user-confirmed project roots only; report counts by folder, type, and age band, plus the trees NOT entered. Save the report into `reports/`.
2. **Wave intake with a floor.** Wave 1 catalogs at least the policy minimum (all files modified in the last `min_recent_days`, or the `min_recent_count` most recent, whichever is larger; cap `max_per_wave`). Legacy entries: `legacy: true`, `hash_status: legacy_unverified`, `sha256: null`, `summary_evidence: filename_inferred` unless the content is actually read. Report exact cataloged vs backlog counts; the remainder is journaled as ONE `intake_backlog` event, never pretended coverage.
3. **No restructuring during intake.** If intake registers a project, follow Registering a project in full — protection before shard — and offer the bounded feature scan subject to its scan permission.

## Intake commands and honest coverage

`intake survey [roots...]` touches nothing: no lock, no journal append, no access events; its only write is the survey report, atomically, into `reports/`. Default roots are the managed zone plus registered project roots; explicit roots are the user's confirmation. Roots overlapping the library home are refused; nested roots are deduplicated order-independently, keeping the ancestor, so counts never double. Trees not entered are named with reasons (exclusion, symlink not followed, depth limit, unreadable, scan limit); project-like trees are named, never registered. A survey against an `incomplete_unsupported_schema` journal is refused without a report: counts derived from an untrusted catalog are not coverage.

`intake wave` catalogs legacy entries in waves under the lock. It runs only inside the managed zone: an explicit root outside the zone is refused by name (projects are registered, not intaked as loose artifacts), a project-like root is refused with direction to `project register`, and project-like trees inside the zone are excluded from the population, named, and not counted in the backlog. Wave enumeration is not bound by the survey's `max_files`/`max_bytes` (the cap is `max_per_wave`; the remainder count must stay honest), but depth, exclusions, and time limits still apply. A partial enumeration never clears a backlog: the prior backlog is carried forward with a journal reason stating explicitly that it is not cleared and the count is not a newly measured exact count. An ancestor wave that completely drains its population clears descendant backlogs it covers with one count-0 event at the ancestor root; a descendant count-0 never clears an ancestor. Later waves continue from journal state without duplicate creates, and the root returns to the sweep only when the backlog is truly cleared.
