"""G12 — A6 writer migrate: the cutover, proven (pk-000415 A6).

On a fixture library: preflight is clean, migrate appends exactly
one ``writer_migration`` event (registry generation 2) and writes
the policy writer field; a generation-1 reader profile then halts
at that event with incomplete_unsupported_schema and its mutations
are blocked, while the CLI itself continues normally on the
post-cutover activation binding. Re-running migrate is an
idempotent no-op, a kill between the policy write and the append
leaves the A6 half-state that a re-run completes (never blocks
forever), and an unsupported journal is refused.
"""

import json
import os
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from refimpl import Library, core  # noqa: E402
from schemas import registry as R  # noqa: E402

REPO_ROOT = os.path.dirname(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))))
LAUNCHER = os.path.join(REPO_ROOT, "scripts", "artifact-lorekeeper")
ART1 = "art_00000000000000d1"
ART2 = "art_00000000000000d2"


class MigrateCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="lorekeeper-g12-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.home = os.path.join(self.tmp, "lib")
        self.zone = os.path.join(self.tmp, "zone")
        os.makedirs(self.zone)
        rc, env = self.run_cli("init", "--zone", self.zone)
        self.assertEqual(env["result"], "completed", env)
        rc, env = self.run_cli("policy", "approve")
        self.assertEqual(env["result"], "completed", env)

    def run_cli(self, *argv, env_extra=None):
        env = dict(os.environ)
        if env_extra:
            env.update(env_extra)
        proc = subprocess.run(
            [sys.executable, LAUNCHER, "--home", self.home, *argv],
            capture_output=True, text=True, env=env)
        try:
            envelope = json.loads(proc.stdout)
        except ValueError:
            self.fail(f"CLI did not emit a JSON envelope: rc="
                      f"{proc.returncode} stdout={proc.stdout!r} "
                      f"stderr={proc.stderr!r}")
        return proc.returncode, envelope

    def write_zone(self, name, data):
        path = os.path.join(self.zone, name)
        with open(path, "wb") as fh:
            fh.write(data)
        return path

    def register(self, name, entity):
        path = self.write_zone(name, b"content " + name.encode())
        return self.run_cli(
            "artifact", "register", path, "--summary", name,
            "--summary-evidence", "content_read", "--entity-id",
            entity)

    def journal_events(self):
        out = []
        with open(os.path.join(self.home, "journal.jsonl"),
                  "rb") as fh:
            for raw in fh:
                if raw.strip():
                    out.append(json.loads(raw))
        return out

    def migrations(self):
        return [e for e in self.journal_events()
                if e["event_type"] == "writer_migration"]


class TestMigrate(MigrateCase):
    def test_full_cutover_proof(self):
        rc, env = self.register("one.txt", ART1)
        self.assertEqual(env["result"], "completed", env)
        rc, env = self.run_cli("status")
        self.assertEqual(env["writer"]["mode"], "prose", env)
        rc, env = self.run_cli("writer", "preflight")
        self.assertTrue(env["would_accept"], env)
        self.assertEqual(env["contract_version_found"], 1, env)

        rc, env = self.run_cli("writer", "migrate",
                               "--reason", "D5 promotion gate")
        self.assertEqual(env["result"], "completed", env)
        self.assertEqual(len(env["events"]), 1, env)
        self.assertEqual(env["writer"]["mode"], "cli_required", env)

        mig = self.migrations()
        self.assertEqual(len(mig), 1)
        self.assertEqual(mig[0]["entity_id"], "sys_journal")
        self.assertEqual(
            R.validate_registry_event(mig[0]), [],
            "the migration event must satisfy the generation-2 "
            "registry")
        self.assertNotEqual(
            R.validate_registry_event(
                mig[0], journal_schema_version=1), [],
            "a generation-1 profile must reject the event type")

        with open(os.path.join(self.home, "policy.json"),
                  encoding="utf-8") as fh:
            policy = json.load(fh)
        self.assertEqual(policy["writer"]["mode"], "cli_required")

        # The CLI continues normally on the migrated binding.
        rc, env = self.run_cli("status")
        self.assertEqual(env["writer"]["mode"], "cli_required", env)
        self.assertTrue(env["active"], env)
        rc, env = self.register("two.txt", ART2)
        self.assertEqual(env["result"], "completed", env)
        rc, env = self.run_cli("writer", "preflight")
        self.assertEqual(env["contract_version_found"], 2, env)

        # Idempotent: a second migrate appends nothing.
        lines_before = len(self.journal_events())
        rc, env = self.run_cli("writer", "migrate")
        self.assertEqual(env["result"], "completed", env)
        self.assertEqual(env["events"], [], env)
        self.assertEqual(len(self.journal_events()), lines_before)
        self.assertEqual(len(self.migrations()), 1)

    def test_generation1_reader_halts(self):
        rc, env = self.register("one.txt", ART1)
        self.assertEqual(env["result"], "completed", env)
        rc, env = self.run_cli("writer", "migrate")
        self.assertEqual(env["result"], "completed", env)
        events = self.journal_events()
        mig_line = next(i for i, e in enumerate(events)
                        if e["event_type"] == "writer_migration")
        original = core.EVENT_TYPE_SET
        core.EVENT_TYPE_SET = set(core.LEGACY_EVENT_TYPES)
        try:
            lib = Library(self.home)
            state = lib.replay()
            self.assertTrue(state["incomplete"])
            self.assertEqual(state["unsupported_at"], mig_line + 1)
            lib.rebuild_catalog()
            self.assertTrue(lib._incomplete)
            with self.assertRaises(core.BlockedError):
                lib.append_event(
                    "access", ART1,
                    {"sha256_at_read": None, "reason": "agent_read"})
        finally:
            core.EVENT_TYPE_SET = original
        with open(os.path.join(self.home, "catalog.jsonl"),
                  encoding="utf-8") as fh:
            meta = json.loads(fh.readline())
        self.assertEqual(meta["catalog_status"],
                         "incomplete_unsupported_schema")

    def test_kill_between_policy_write_and_append_completes(self):
        r, w = os.pipe()
        os.set_inheritable(w, True)
        env = dict(os.environ)
        env["ARTIFACT_LOREKEEPER_TEST_BUILD"] = "1"
        env["LOREKEEPER_FAILPOINT"] = \
            "writer.after_policy_write_before_append"
        env["LOREKEEPER_FAILPOINT_FD"] = str(w)
        proc = subprocess.Popen(
            [sys.executable, LAUNCHER, "--home", self.home,
             "writer", "migrate"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=env, pass_fds=(w,))
        os.close(w)
        try:
            ready, _, _ = select.select([r], [], [], 60)
            self.assertTrue(ready, "migrate never reached the "
                                   "failpoint")
            buf = b""
            while not buf.endswith(b"\n"):
                chunk = os.read(r, 4096)
                if not chunk:
                    break
                buf += chunk
            self.assertEqual(buf.decode().strip(),
                             "writer.after_policy_write_before_append")
            proc.send_signal(signal.SIGKILL)
            proc.wait()
        finally:
            os.close(r)
        # The half-state: field written, no event, and the library
        # honestly reports itself not-yet-bound.
        self.assertEqual(self.migrations(), [])
        with open(os.path.join(self.home, "policy.json"),
                  encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["writer"]["mode"],
                             "cli_required")
        rc, env = self.run_cli("status")
        self.assertFalse(env["active"], env)
        # A re-run completes the migration instead of blocking.
        rc, env = self.run_cli("writer", "migrate")
        self.assertEqual(env["result"], "completed", env)
        self.assertEqual(len(self.migrations()), 1)
        rc, env = self.run_cli("status")
        self.assertTrue(env["active"], env)

    def test_migrate_refused_on_unsupported_journal(self):
        bogus = {"schema_version": 1, "event_id": "bogus-1",
                 "ts": "2026-12-07T00:00:00Z",
                 "event_type": "bogus_type", "entity_id": "x",
                 "author": "test", "evidence": "read", "payload": {}}
        with open(os.path.join(self.home, "journal.jsonl"),
                  "a", encoding="utf-8") as fh:
            fh.write(json.dumps(bogus) + "\n")
        rc, env = self.run_cli("writer", "migrate")
        self.assertEqual(env["result"], "blocked", env)
        self.assertEqual(rc, 2)
        self.assertEqual(self.migrations(), [])


if __name__ == "__main__":
    unittest.main()
