# Artifact Lorekeeper

Artifact Lorekeeper is a governed artifact registry, provenance journal, reuse index, and lifecycle controller for multi-agent workspaces.

`SKILL.md` is the sole normative specification. Native discovery files only point to it and may never override it.

## Package structure

```text
artifact-lorekeeper/
├── SKILL.md
├── README.md
├── AGENTS.md
├── CLAUDE.md
├── GEMINI.md
├── .hermes.md
├── .cursor/rules/artifact-lorekeeper.mdc
├── .kiro/steering/artifact-lorekeeper.md
├── agents/ui_metadata.yaml
├── scripts/conformance_suite.py
└── references/
    ├── CONFORMANCE.md
    └── HOST-COMPATIBILITY.md
```

## Compatibility

See `references/HOST-COMPATIBILITY.md`. Compatibility means portable instructions and verified discovery bridges, not identical runtime capabilities across vendors.

## Validation

```bash
python3 scripts/conformance_suite.py
```

For a configured library:

```bash
python3 scripts/conformance_suite.py --library-home "$OUR_LIBRARY_HOME"
```

## Stable protocol identifiers

The product name is Artifact Lorekeeper. `$OUR_LIBRARY_HOME` and `.our-library/` remain unchanged for backward compatibility with existing journals, policies, project shards, and tooling.
