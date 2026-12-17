# Host Compatibility

The core `SKILL.md` plus the `references/*.md` it routes to are Artifact Lorekeeper's normative specification: load the core first, then route. Host-specific files only help runtimes discover the core. They cannot modify authorization, safety gates, schemas, or success criteria.

## Authority order

1. Core `SKILL.md` plus the routed `references/*.md` for the task
2. Native host-discovery files
3. `README.md`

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
Read the attached core SKILL.md in full before acting, then load the references/*.md it routes to for the task. Treat the core plus its routed references as the normative Artifact Lorekeeper specification; if the core or a required reference cannot be read in full, report blocked. Apply its triggers to this request. Do not invent unavailable tools or simulate filesystem, lock, checksum, archive, Git, journal, or remote-verification success.
```

## Conformance

Before unattended lifecycle execution, run:

```bash
python3 scripts/conformance_suite.py
python3 scripts/conformance_suite.py --library-home "$ARTIFACT_LOREKEEPER_HOME"
```

For deterministic replay testing:

```bash
python3 scripts/conformance_suite.py \
  --library-home "$ARTIFACT_LOREKEEPER_HOME" \
  --replay-command "python3 /path/to/rebuild.py" \
  --replay-runs 100
```

Exit code `2` is a release blocker.

## Adding another host

Add a host-specific file only when the host officially recognizes the exact filename or path, the file changes discovery without manual loading, and it remains a short pointer to `SKILL.md`. Otherwise update this matrix instead of creating decorative adapters.

## Compatibility identifiers retained

The product name is Artifact Lorekeeper, and its protocol identifiers follow the name: `$ARTIFACT_LOREKEEPER_HOME` and `.artifact-lorekeeper/`.
