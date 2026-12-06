# Origin Schema Sync — Follow-up

Gap: The conformance suite and its schemas do not yet validate the `origin` field on `create` events (`born|swept|legacy`).

Interim behaviour: Fail-closed, per the Conformance schema note in SKILL.md. An append rejected for `origin` is reported blocked / created-but-uncataloged, never retried with `origin` omitted, and never treated as corruption.

Owner: Next conformance-suite update.

## Sync — DONE 2026-12-07

Semantics decision (from SKILL.md, all `origin` mentions grepped):
`origin` is OPTIONAL on `create`, validated against the enum
`["born", "swept", "legacy"]` when present. SKILL.md lists `origin` in
the `create` payload shape AND states a replay default — "an explicit
`origin` always wins; the default (absent → `born`; `legacy: true` →
`legacy`) applies only when `origin` is absent from every version of
the `create`" — so requiring it would contradict the default rule and
invalidate every pre-existing `create` event (which omits it). The
fail-closed rule therefore bites on an INVALID `origin` value, never on
an omitted one: an invalid value fails schema validation at append
time (blocked, nothing journaled), and is never retried with `origin`
omitted. The catalog record carries `origin` (artifact records only);
it is optional in the catalog schema because project records do not
carry it.

Files changed:
- `conformance/schemas/event.schema.json` — new `origin` definition
  (enum `born|swept|legacy`); `p_create` gains the optional `origin`
  property (NOT added to `required`).
- `conformance/schemas/catalog.schema.json` — optional `origin`
  property with the same enum (NOT added to `required`).
- `conformance/refimpl/core.py` — replay derives `origin` per the
  default rule (explicit wins; absent → `born`, `legacy: true` →
  `legacy`); `default_record` carries `origin: None`; `rebuild` omits
  the key when no `create` was ever seen (origin is artifact records
  only, and the catalog schema leaves it optional).
- `conformance/schemas/validate.py` — NO change: it enforces no
  payload fields beyond the schemas (its only extra check is the
  transition-envelope rule).
- `conformance/tests/test_sweep.py` (new) — `TestOriginSchemaSync`
  covers enum acceptance, invalid-value rejection, absent-origin
  validity, replay defaults, catalog-record validation, and the
  fail-closed invalid-origin append.

Nothing in this sync weakens a normative rule: no `required` list was
relaxed, and no SKILL.md text was changed.
