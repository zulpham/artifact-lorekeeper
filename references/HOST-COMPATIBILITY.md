# Host Compatibility

`SKILL.md` is Artifact Lorekeeper's sole normative specification. Host-specific files only help runtimes discover it. They cannot modify authorization, safety gates, schemas, or success criteria.

## Authority order

1. `SKILL.md`
2. Native host-discovery files
3. `references/` documentation
4. `README.md`

## Compatibility matrix

| Host | Entry point | Loading model |
|---|---|---|
| Microsoft Copilot Skills | `SKILL.md`, `agents/ui_metadata.yaml` | Import the complete package. |
| Claude Code | `CLAUDE.md` | Workspace discovery bridge. |
| Codex and AGENTS-compatible agents | `AGENTS.md` | Workspace discovery bridge. |
| Cursor | `.cursor/rules/artifact-lorekeeper.mdc`, `AGENTS.md` | Native project rule or workspace bridge. |
| Kiro | `.kiro/steering/artifact-lorekeeper.md`, `AGENTS.md` | Native steering or workspace bridge. |
| Hermes Agent | `.hermes.md`, `AGENTS.md` | Native project context or workspace bridge. |
| Gemini-oriented coding agents | `GEMINI.md` | Workspace discovery bridge where supported. |
| Google Antigravity | `AGENTS.md`, `GEMINI.md`, or installed `SKILL.md` | Workspace instructions or skill install. |
| OpenClaw | `SKILL.md`, `AGENTS.md` | Install the complete directory in a supported skill location. |
| ChatGPT, Grok, Muse, other chat hosts | `SKILL.md` | Attach or import manually; automatic discovery is not claimed. |

## Runtime capability rule

Discovery does not prove execution support. A host must report `blocked` whenever it lacks a required capability, including canonical path resolution, atomic rename, durable file and directory sync, exclusive locks, process-liveness checks, SHA-256, Git inspection, hostile-archive validation, or remote checksum verification. It must never simulate success.

## Manual-loading instruction

```text
Read the attached SKILL.md in full before acting. Treat it as the sole normative Artifact Lorekeeper specification. Apply its triggers to this request. Do not invent unavailable tools or simulate filesystem, lock, checksum, archive, Git, journal, or remote-verification success.
```

## Conformance

Before unattended lifecycle execution, run:

```bash
python3 scripts/conformance_suite.py
python3 scripts/conformance_suite.py --library-home "$OUR_LIBRARY_HOME"
```

For deterministic replay testing:

```bash
python3 scripts/conformance_suite.py \
  --library-home "$OUR_LIBRARY_HOME" \
  --replay-command "python3 /path/to/rebuild.py" \
  --replay-runs 100
```

Exit code `2` is a release blocker.

## Adding another host

Add a host-specific file only when the host officially recognizes the exact filename or path, the file changes discovery without manual loading, and it remains a short pointer to `SKILL.md`. Otherwise update this matrix instead of creating decorative adapters.

## Compatibility identifiers retained

The product name is Artifact Lorekeeper. Existing protocol identifiers `$OUR_LIBRARY_HOME` and `.our-library/` remain unchanged to avoid a destructive storage migration.
