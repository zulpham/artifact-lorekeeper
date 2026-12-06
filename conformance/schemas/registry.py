"""Machine-readable event registry for artifact-lorekeeper.

``event-registry.json`` is the single source of truth for the journal
contract generation, the independent envelope version, per-type payload
versions and field requirements, and the catalog-record schema version.
The JSON schemas are checked against this registry; the reference
implementation derives its event set from it.
"""

import json
import os

REGISTRY_DIR = os.path.dirname(os.path.abspath(__file__))
REGISTRY_PATH = os.path.join(REGISTRY_DIR, "event-registry.json")
_cache = None


def load_registry():
    global _cache
    if _cache is None:
        with open(REGISTRY_PATH, "r", encoding="utf-8") as fh:
            _cache = json.load(fh)
    return _cache


def event_types_for_generation(journal_schema_version):
    registry = load_registry()
    profile = registry["profiles"][str(journal_schema_version)]
    return list(profile["event_types"])


def current_event_types():
    registry = load_registry()
    return event_types_for_generation(registry["journal_schema_version"])


def legacy_event_types():
    return event_types_for_generation(1)


def event_spec(event_type):
    return load_registry()["event_types"].get(event_type)


def validate_registry_event(event, journal_schema_version=None):
    """Validate envelope membership and registry payload requirements.

    This is intentionally narrower than JSON-Schema validation: field
    types, patterns, enums, and nested shapes remain in the JSON schemas.
    This gate proves that the registry itself governs which event types
    exist for a journal generation and which top-level payload fields
    each type requires or permits.
    """
    registry = load_registry()
    if journal_schema_version is None:
        journal_schema_version = registry["journal_schema_version"]
    errors = []
    if not isinstance(event, dict):
        return ["registry: event is not an object"]
    for key in registry["envelope"]["required"]:
        if key not in event:
            errors.append(f"registry: missing envelope key {key!r}")
    if errors:
        return errors
    if event.get("schema_version") not in registry["envelope"][
            "supported_schema_versions"]:
        errors.append(
            "registry: unsupported envelope schema_version "
            f"{event.get('schema_version')!r}")
    event_type = event.get("event_type")
    try:
        accepted = event_types_for_generation(journal_schema_version)
    except KeyError:
        return [f"registry: unknown journal_schema_version "
                f"{journal_schema_version!r}"]
    if event_type not in accepted:
        errors.append(
            f"registry: event_type {event_type!r} is absent from journal "
            f"generation {journal_schema_version}")
        return errors
    spec = event_spec(event_type)
    if spec is None:
        errors.append(f"registry: no event spec for {event_type!r}")
        return errors
    if "entity_id" in spec and event.get("entity_id") != spec["entity_id"]:
        errors.append(
            f"registry: {event_type} requires entity_id "
            f"{spec['entity_id']!r}")
    payload = event.get("payload")
    if not isinstance(payload, dict):
        errors.append("registry: payload is not an object")
        return errors
    if set(payload) == {"sidecar"}:
        return errors
    required = spec["required"]
    optional = spec["optional"]
    for key in required:
        if key not in payload:
            errors.append(
                f"registry: {event_type} payload missing required "
                f"key {key!r}")
    allowed = set(required) | set(optional)
    for key in payload:
        if key not in allowed:
            errors.append(
                f"registry: {event_type} payload has unregistered "
                f"key {key!r}")
    return errors


def _schema_branch_map(event_schema):
    branches = {}
    for branch in event_schema["allOf"][0]["oneOf"]:
        props = branch.get("properties", {})
        event_type = props.get("event_type", {}).get("const")
        payload_ref = props.get("payload", {}).get("$ref")
        if event_type and payload_ref:
            branches[event_type] = payload_ref.split("/")[-1]
    return branches


def check_schema_alignment():
    """Return differences between the registry and the JSON schemas."""
    registry = load_registry()
    errors = []
    with open(os.path.join(REGISTRY_DIR, "event.schema.json"),
              "r", encoding="utf-8") as fh:
        event_schema = json.load(fh)
    with open(os.path.join(REGISTRY_DIR, "catalog.schema.json"),
              "r", encoding="utf-8") as fh:
        catalog_schema = json.load(fh)

    if event_schema.get("required") != registry["envelope"]["required"]:
        errors.append("event schema envelope required fields differ "
                      "from registry")
    if event_schema["properties"]["schema_version"].get("const") != \
            registry["envelope"]["schema_version"]:
        errors.append("event schema envelope version differs from registry")
    if event_schema["properties"]["event_type"].get("enum") != \
            current_event_types():
        errors.append("event schema event_type enum differs from current "
                      "registry profile")
    branches = _schema_branch_map(event_schema)
    if set(branches) != set(current_event_types()):
        errors.append("event schema payload branches differ from current "
                      "registry profile")
    definitions = event_schema.get("definitions", {})
    for event_type in current_event_types():
        spec = event_spec(event_type)
        def_name = spec["payload_schema"].split("/")[-1]
        if branches.get(event_type) != def_name:
            errors.append(f"{event_type}: schema branch is "
                          f"{branches.get(event_type)!r}, registry says "
                          f"{def_name!r}")
            continue
        definition = definitions.get(def_name)
        if definition is None:
            errors.append(f"{event_type}: missing schema definition "
                          f"{def_name}")
            continue
        if definition.get("required", []) != spec["required"]:
            errors.append(f"{event_type}: schema required fields differ "
                          "from registry")
        optional = [key for key in definition.get("properties", {})
                    if key not in definition.get("required", [])]
        if optional != spec["optional"]:
            errors.append(f"{event_type}: schema optional fields differ "
                          "from registry")

    catalog = registry["catalog_record"]
    if catalog_schema.get("required") != catalog["required"]:
        errors.append("catalog schema required fields differ from registry")
    catalog_optional = [key for key in catalog_schema.get("properties", {})
                        if key not in catalog_schema.get("required", [])]
    if catalog_optional != catalog["optional"]:
        errors.append("catalog schema optional fields differ from registry")
    origin_schema = catalog_schema["properties"].get("origin", {})
    if origin_schema.get("enum") != catalog["origin"]["values"]:
        errors.append("catalog schema origin values differ from registry")
    create_def = definitions.get("p_create", {})
    if create_def.get("properties", {}).get("origin", {}).get(
            "$ref") != "#/definitions/origin":
        errors.append("event schema create payload does not reference the "
                      "origin definition")
    if definitions.get("origin", {}).get("enum") != \
            catalog["origin"]["values"]:
        errors.append("event schema origin values differ from registry")
    return errors
