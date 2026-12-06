"""G6 — Step 0 machine-readable event registry alignment."""

import copy
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from refimpl import core as C  # noqa: E402
from schemas import registry as R  # noqa: E402
from schemas import validate as V  # noqa: E402
from tests.helpers import journal_events, make_library  # noqa: E402
from tests.test_g1_schemas import PAYLOADS, event as g1_event  # noqa: E402

WRITER_MIGRATION = {
    "from_journal_schema_version": 1,
    "to_journal_schema_version": 2,
    "prior_contract_version": "journal-generation-1/prose",
    "registry_version": 1,
    "cli_name": "artifact-lorekeeper",
    "cli_version": "0.1.0",
    "writer_mode": "cli_required",
    "minimum_cli_version": "0.1.0",
}
ALL_PAYLOADS = {**PAYLOADS, "writer_migration": WRITER_MIGRATION}


def registry_event(event_type, payload):
    ev = g1_event(event_type, payload,
                  entity="sys_journal" if event_type == "writer_migration"
                  else None)
    return ev


class TestRegistryShape(unittest.TestCase):
    def test_profiles_and_versions_are_independent(self):
        reg = R.load_registry()
        self.assertEqual(reg["registry_version"], 1)
        self.assertEqual(reg["journal_schema_version"], 2)
        self.assertEqual(reg["envelope"]["schema_version"], 1)
        self.assertEqual(reg["envelope"]["supported_schema_versions"], [1])
        self.assertEqual(reg["catalog_record"]["schema_version"], 1)
        self.assertEqual(len(R.legacy_event_types()), 26)
        self.assertEqual(len(R.current_event_types()), 27)
        self.assertEqual(
            set(R.current_event_types()) - set(R.legacy_event_types()),
            {"writer_migration"})
        for event_type in R.current_event_types():
            with self.subTest(event_type=event_type):
                self.assertEqual(
                    R.event_spec(event_type)["payload_version"], 1)

    def test_origin_has_registry_home(self):
        origin = R.load_registry()["catalog_record"]["origin"]
        self.assertEqual(origin["values"], ["born", "swept", "legacy"])
        create = R.event_spec("create")
        self.assertIn("origin", create["optional"])
        self.assertNotIn("origin", create["required"])


class TestRegistrySchemaAgreement(unittest.TestCase):
    def test_registry_schemas_validator_and_refimpl_agree(self):
        self.assertEqual(R.check_schema_alignment(), [])
        self.assertEqual(C.EVENT_TYPES, R.current_event_types())
        self.assertEqual(C.LEGACY_EVENT_TYPES, R.legacy_event_types())
        self.assertEqual(C.SUPPORTED_SCHEMA_VERSIONS, {1})

    def test_all_registry_types_validate(self):
        for event_type, payload in ALL_PAYLOADS.items():
            with self.subTest(event_type=event_type):
                ev = registry_event(event_type, copy.deepcopy(payload))
                self.assertEqual(R.validate_registry_event(ev), [])
                self.assertEqual(V.validate_event(ev), [])


class TestRegistryValidation(unittest.TestCase):
    def test_missing_registry_required_payload_fields_fail(self):
        for event_type, payload in ALL_PAYLOADS.items():
            required = R.event_spec(event_type)["required"]
            for key in required:
                bad_payload = {k: v for k, v in payload.items()
                               if k != key}
                ev = registry_event(event_type, bad_payload)
                with self.subTest(event_type=event_type, dropped=key):
                    self.assertNotEqual(R.validate_registry_event(ev), [])
                    self.assertNotEqual(V.validate_event(ev), [])

    def test_unregistered_payload_key_fails_registry_gate(self):
        ev = registry_event("pin", {"reason": "x", "unregistered": 1})
        self.assertNotEqual(R.validate_registry_event(ev), [])

    def test_absent_event_type_is_rejected(self):
        ev = registry_event("future_op", {})
        self.assertNotEqual(R.validate_registry_event(ev), [])
        self.assertNotEqual(V.validate_event(ev), [])

    def test_generation_1_rejects_writer_migration(self):
        ev = registry_event("writer_migration",
                            copy.deepcopy(WRITER_MIGRATION))
        self.assertEqual(R.validate_registry_event(ev), [])
        self.assertNotEqual(
            R.validate_registry_event(ev, journal_schema_version=1), [])

    def test_writer_migration_entity_is_sys_journal(self):
        ev = registry_event("writer_migration",
                            copy.deepcopy(WRITER_MIGRATION))
        ev["entity_id"] = "sys_policy"
        self.assertNotEqual(R.validate_registry_event(ev), [])
        self.assertNotEqual(V.validate_event(ev), [])

    def test_sidecar_payload_passes_registry_field_gate(self):
        ev = registry_event("create", {"sidecar": {
            "rel_path": "sidecars/x.json", "sha256": "a" * 64}})
        self.assertEqual(R.validate_registry_event(ev), [])


class TestWriterMigrationReplay(unittest.TestCase):
    def test_refimpl_appends_and_replays_writer_migration(self):
        lib, _zone, _tmp = make_library(self, seed=99)
        before = lib.rebuild()
        ev = lib.append_event("writer_migration", "sys_journal",
                              copy.deepcopy(WRITER_MIGRATION),
                              evidence="stated")
        self.assertEqual(ev["schema_version"], 1)
        self.assertEqual(journal_events(lib)[-1]["event_type"],
                         "writer_migration")
        after = lib.rebuild()
        self.assertFalse(after["incomplete"])
        self.assertEqual(after["malformed"], [])
        self.assertEqual(after["records"], before["records"])


if __name__ == "__main__":
    unittest.main()
