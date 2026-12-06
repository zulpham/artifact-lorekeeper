"""Dependency-free JSON-Schema (draft-07 subset) validator for the
artifact-lorekeeper conformance suite. Python standard library only.

Supported keywords: $ref (internal '#/definitions/...' and sibling schema
files such as 'sidecar.schema.json'), type (incl. lists and 'null'),
const, enum, required, properties, additionalProperties (bool or schema),
items, minItems, pattern, minLength, maxLength, minimum, oneOf, allOf.
"""

import json
import os
import re

try:
    from . import registry as _registry
except ImportError:  # pragma: no cover - direct module loading
    import registry as _registry

SCHEMA_DIR = os.path.dirname(os.path.abspath(__file__))
_cache = {}


def load_schema(name):
    if name not in _cache:
        with open(os.path.join(SCHEMA_DIR, name), "r", encoding="utf-8") as fh:
            _cache[name] = json.load(fh)
    return _cache[name]


def _type_ok(instance, tname):
    if tname == "object":
        return isinstance(instance, dict)
    if tname == "array":
        return isinstance(instance, list)
    if tname == "string":
        return isinstance(instance, str)
    if tname == "integer":
        return isinstance(instance, int) and not isinstance(instance, bool)
    if tname == "number":
        return (isinstance(instance, (int, float))
                and not isinstance(instance, bool))
    if tname == "boolean":
        return isinstance(instance, bool)
    if tname == "null":
        return instance is None
    return False


def _resolve(ref, root, current_file_schema):
    if ref.startswith("#/"):
        node = root
        for part in ref[2:].split("/"):
            node = node[part]
        return node, root
    # sibling schema file
    return load_schema(ref), load_schema(ref)


def validate(instance, schema, root=None, path="$"):
    """Return a list of error strings; empty means valid."""
    if root is None:
        root = schema
    errors = []
    if "$ref" in schema:
        target, target_root = _resolve(schema["$ref"], root, schema)
        return validate(instance, target, target_root, path)
    if "const" in schema and instance != schema["const"]:
        errors.append(f"{path}: expected const {schema['const']!r}, got {instance!r}")
        return errors
    if "enum" in schema and instance not in schema["enum"]:
        errors.append(f"{path}: {instance!r} not in enum {schema['enum']!r}")
        return errors
    if "allOf" in schema:
        for sub in schema["allOf"]:
            errors.extend(validate(instance, sub, root, path))
    if "oneOf" in schema:
        matches = 0
        sub_errors = []
        for sub in schema["oneOf"]:
            errs = validate(instance, sub, root, path)
            if not errs:
                matches += 1
            else:
                sub_errors.extend(errs)
        if matches != 1:
            errors.append(f"{path}: oneOf matched {matches} branches (need 1)")
            errors.extend(sub_errors[:4])
        return errors
    t = schema.get("type")
    if t is not None:
        types = t if isinstance(t, list) else [t]
        if not any(_type_ok(instance, tn) for tn in types):
            errors.append(f"{path}: expected type {t}, got {type(instance).__name__}")
            return errors
    if isinstance(instance, str):
        if "pattern" in schema and not re.search(schema["pattern"], instance):
            errors.append(f"{path}: {instance!r} does not match {schema['pattern']!r}")
        if "minLength" in schema and len(instance) < schema["minLength"]:
            errors.append(f"{path}: shorter than minLength {schema['minLength']}")
        if "maxLength" in schema and len(instance) > schema["maxLength"]:
            errors.append(f"{path}: longer than maxLength {schema['maxLength']}")
    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if "minimum" in schema and instance < schema["minimum"]:
            errors.append(f"{path}: {instance} below minimum {schema['minimum']}")
    if isinstance(instance, list):
        if "minItems" in schema and len(instance) < schema["minItems"]:
            errors.append(f"{path}: fewer than minItems {schema['minItems']}")
        if "items" in schema:
            for i, item in enumerate(instance):
                errors.extend(validate(item, schema["items"], root, f"{path}[{i}]"))
    if isinstance(instance, dict):
        for key in schema.get("required", []):
            if key not in instance:
                errors.append(f"{path}: missing required key {key!r}")
        props = schema.get("properties", {})
        addl = schema.get("additionalProperties", True)
        for key, value in instance.items():
            if key in props:
                errors.extend(validate(value, props[key], root, f"{path}.{key}"))
            elif addl is False:
                errors.append(f"{path}: additional property {key!r} not allowed")
            elif isinstance(addl, dict):
                errors.extend(validate(value, addl, root, f"{path}.{key}"))
    return errors


TRANSITION_TYPES = (
    "transition_prepare", "transition_commit",
    "transition_source_removed", "transition_fail",
)


def check_envelope_rules(event):
    """Semantic envelope rules from SKILL.md that JSON Schema cannot state:
    for transition events, the envelope entity_id is the single item's
    artifact id for a one-item transition, else sys_journal."""
    errors = []
    if event.get("event_type") in TRANSITION_TYPES:
        items = (event.get("payload") or {}).get("items") or []
        if len(items) == 1:
            want = items[0].get("entity_id")
            if event.get("entity_id") != want:
                errors.append(
                    f"envelope: single-item {event['event_type']} must carry "
                    f"entity_id {want!r}, got {event.get('entity_id')!r}")
        elif len(items) > 1:
            if event.get("entity_id") != "sys_journal":
                errors.append(
                    f"envelope: multi-item {event['event_type']} must carry "
                    f"entity_id 'sys_journal', got {event.get('entity_id')!r}")
    return errors


def validate_event(event):
    schema = load_schema("event.schema.json")
    return (_registry.validate_registry_event(event)
            + validate(event, schema)
            + check_envelope_rules(event))
