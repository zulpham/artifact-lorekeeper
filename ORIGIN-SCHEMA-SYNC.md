# Origin Schema Sync — Follow-up

Gap: The conformance suite and its schemas do not yet validate the `origin` field on `create` events (`born|swept|legacy`).

Interim behaviour: Fail-closed, per the Conformance schema note in SKILL.md. An append rejected for `origin` is reported blocked / created-but-uncataloged, never retried with `origin` omitted, and never treated as corruption.

Owner: Next conformance-suite update.
