"""G11 — the shadow exercise (pk-000414 D2; pk-000420 stage-2 debt).

``writer preflight`` is run, as a real subprocess, over every
lorekeeper-format library this suite can reach: libraries built
through the CLI (plain, sidecar-bearing, project-bearing), a
generation-1 library built by the in-process core, a half-set-up
library, a library whose journal tail is truncated, a library with
an unsupported event (the one rejection), and one synthetic
field-like library assembled from real documents (dozens of
artifacts registered from copies of the owner's actual library
documents, several projects with feature maps).

Two invariants are asserted for every library: preflight is
READ-ONLY (a full file-hash snapshot of the home is identical
before and after), and its verdict is the expected one.

Stated limit (pk-000414): field diversity here is thin. These are
fixtures and one synthetic library, not field evidence; the
``__main__`` report says so in its own output.
"""

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from refimpl import Library  # noqa: E402
from tests import helpers  # noqa: E402

REPO_ROOT = os.path.dirname(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))))
LAUNCHER = os.path.join(REPO_ROOT, "scripts", "artifact-lorekeeper")
REAL_DOCS_ROOT = os.path.expanduser("~/workspace/perpustakaan")


def snapshot_hashes(home):
    out = {}
    for dirpath, _dirs, files in os.walk(home):
        for name in files:
            path = os.path.join(dirpath, name)
            with open(path, "rb") as fh:
                out[os.path.relpath(path, home)] = \
                    hashlib.sha256(fh.read()).hexdigest()
    return out


class ShadowCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="lorekeeper-g11-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.results = []

    def run_cli(self, home, *argv):
        proc = subprocess.run(
            [sys.executable, LAUNCHER, "--home", home, *argv],
            capture_output=True, text=True)
        try:
            return proc.returncode, json.loads(proc.stdout)
        except ValueError:
            self.fail(f"no envelope for {argv}: rc={proc.returncode} "
                      f"stdout={proc.stdout!r} stderr={proc.stderr!r}")

    def make_home(self, name):
        home = os.path.join(self.tmp, name, "lib")
        zone = os.path.join(self.tmp, name, "zone")
        os.makedirs(zone)
        return home, zone

    def cli_library(self, name, approve=True):
        home, zone = self.make_home(name)
        rc, env = self.run_cli(home, "init", "--zone", zone)
        self.assertEqual(env["result"], "completed", env)
        if approve:
            rc, env = self.run_cli(home, "policy", "approve")
            self.assertEqual(env["result"], "completed", env)
        return home, zone

    def register_file(self, home, path, entity, summary="doc"):
        rc, env = self.run_cli(
            home, "artifact", "register", path, "--summary", summary,
            "--summary-evidence", "content_read", "--entity-id",
            entity)
        self.assertEqual(env["result"], "completed", env)

    def preflight(self, name, home):
        before = snapshot_hashes(home)
        rc, env = self.run_cli(home, "writer", "preflight")
        after = snapshot_hashes(home)
        self.assertEqual(before, after,
                         f"preflight mutated library {name}")
        result = {"library": name,
                  "would_accept": env["would_accept"],
                  "contract_version_found":
                      env["contract_version_found"],
                  "findings": env["findings"]}
        self.results.append(result)
        return result

    # ---------- fixture builders ----------

    def build_plain(self):
        home, zone = self.cli_library("plain")
        for i in range(2):
            path = os.path.join(zone, f"a{i}.txt")
            with open(path, "wb") as fh:
                fh.write(f"plain {i}".encode())
            self.register_file(home, path, f"art_{i:016x}")
        return home

    def build_sidecar(self):
        home, zone = self.cli_library("sidecar")
        path = os.path.join(zone, "big.txt")
        with open(path, "wb") as fh:
            fh.write(b"big")
        refs = [f"art_{i:016x}" for i in range(4000)]
        argv = ["artifact", "register", path, "--summary", "big",
                "--summary-evidence", "content_read", "--entity-id",
                "art_0000000000000b16"]
        for ref in refs:
            argv += ["--refs", ref]
        rc, env = self.run_cli(home, *argv)
        self.assertEqual(env["result"], "completed", env)
        return home

    def build_projects(self):
        home, zone = self.cli_library("projects")
        for i in range(2):
            root = os.path.join(self.tmp, "projects", f"p{i}")
            os.makedirs(root)
            feature = {"capability": "authentication",
                       "pattern": "session login",
                       "evidence": "user_stated", "files": []}
            rc, env = self.run_cli(
                home, "project", "register", root, "--name", f"p{i}",
                "--non-git-acknowledged", "--entity-id",
                f"prj_{i:016x}", "--features",
                json.dumps([feature]))
            self.assertEqual(env["result"], "completed", env)
        return home

    def build_gen1(self):
        lib, zone, _tmp = helpers.make_library(self)
        helpers.add_artifact(lib, zone, "g1.txt", b"gen one",
                             "art_00000000000000e1")
        return lib.home

    def build_truncated(self):
        home, zone = self.cli_library("truncated")
        path = os.path.join(zone, "t.txt")
        with open(path, "wb") as fh:
            fh.write(b"tail")
        self.register_file(home, path, "art_00000000000007a1")
        journal = os.path.join(home, "journal.jsonl")
        with open(journal, "rb") as fh:
            raw = fh.read()
        lines = raw.split(b"\n")
        cut = b"\n".join(lines[:-2]) + b"\n" + lines[-2][:40]
        with open(journal, "wb") as fh:
            fh.write(cut)
        return home

    def build_unsupported(self):
        home, zone = self.cli_library("unsupported")
        bogus = {"schema_version": 1, "event_id": "bogus-1",
                 "ts": "2026-12-07T00:00:00Z",
                 "event_type": "bogus_type", "entity_id": "x",
                 "author": "test", "evidence": "read", "payload": {}}
        with open(os.path.join(home, "journal.jsonl"),
                  "a", encoding="utf-8") as fh:
            fh.write(json.dumps(bogus) + "\n")
        return home

    def build_synthetic(self):
        home, zone = self.cli_library("synthetic")
        docs = []
        for name in sorted(os.listdir(REAL_DOCS_ROOT)):
            if name.endswith(".md"):
                docs.append(os.path.join(REAL_DOCS_ROOT, name))
        docs = docs[:36]
        self.assertGreaterEqual(len(docs), 24,
                                "the synthetic library needs dozens "
                                "of real documents")
        for i, src in enumerate(docs):
            dst = os.path.join(zone, os.path.basename(src))
            shutil.copyfile(src, dst)
            with open(dst, encoding="utf-8") as fh:
                first = fh.readline().strip("# \n")[:60] \
                    or "document"
            self.register_file(home, dst, f"art_{i:016x}",
                               summary=f"real document: {first}"[:199])
        for j in range(4):
            root = os.path.join(self.tmp, "synthetic", f"proj{j}")
            os.makedirs(root)
            for src in docs[j * 3:(j + 1) * 3]:
                shutil.copyfile(
                    src, os.path.join(root, os.path.basename(src)))
            feature = {"capability": "documentation",
                       "pattern": f"collection {j}",
                       "evidence": "filename_inferred", "files": []}
            rc, env = self.run_cli(
                home, "project", "register", root, "--name",
                f"synthetic-proj-{j}", "--non-git-acknowledged",
                "--entity-id", f"prj_{j:016x}", "--features",
                json.dumps([feature]))
            self.assertEqual(env["result"], "completed", env)
        return home


class TestShadow(ShadowCase):
    def test_shadow_exercise(self):
        expectations = {}
        expectations["plain"] = (self.build_plain(), True)
        expectations["sidecar"] = (self.build_sidecar(), True)
        expectations["projects"] = (self.build_projects(), True)
        gen1 = self.build_gen1()
        expectations["gen1"] = (gen1, True)
        half, _zone = self.cli_library("half", approve=False)
        expectations["half"] = (half, True)
        expectations["truncated"] = (self.build_truncated(), True)
        expectations["unsupported"] = (self.build_unsupported(), False)
        expectations["synthetic"] = (self.build_synthetic(), True)

        for name, (home, expected) in expectations.items():
            result = self.preflight(name, home)
            self.assertEqual(result["would_accept"], expected,
                             f"{name}: {result}")
        by_name = {r["library"]: r for r in self.results}
        self.assertEqual(by_name["gen1"]["contract_version_found"], 1)
        self.assertEqual(
            by_name["synthetic"]["contract_version_found"], 1)
        self.assertTrue(by_name["half"]["findings"],
                        "the half-set-up library must carry the "
                        "no-writer-field finding even though its "
                        "journal is acceptable")
        self.assertTrue(by_name["unsupported"]["findings"])
        if os.environ.get("LOREKEEPER_SHADOW_REPORT"):
            print(json.dumps(
                {"field_diversity": "thin: fixtures plus one "
                                    "synthetic library; not field "
                                    "evidence",
                 "results": self.results}, indent=1))


if __name__ == "__main__":
    unittest.main()
