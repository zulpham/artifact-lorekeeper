"""G10 — multi-process contention and byte-identical rebuild
(pk-000414 D5 promotion gate).

Ten worker processes race 1,000 accepted operations (100 each)
against one library through the real CLI. Precision about what
this proves (the False Nine's caveat, kept): journal appends
serialize on the library lock by design, so this is NOT a parallel
write-throughput claim. What it proves is the gate's actual
invariants under racing lock acquisition across processes: zero
duplicate event IDs (counted from BOTH sides -- the IDs the CLI
reported as accepted and the IDs durable in the journal), zero
interleaved or corrupt journal lines (every line parses), and
zero lost accepted events (reported set == journal set).

Refusals are part of the measured reality, not hidden: a
transaction holds the lock across a full replay and rebuild, so
under a ten-process race the 10-second lock timeout refuses some
first attempts with a ``blocked`` envelope ("library lock held by
a live owner") -- fail-closed backpressure, issued BEFORE any
append, so a refusal never commits. Workers therefore retry
refusals (the honest client discipline the envelope exists for)
and report their refusal counts; the first, retry-less run of
this test failed on exactly those refusals and that outcome is
recorded in pk-000421 alongside the retry run's numbers.

Afterwards the same library's journal is rebuilt three times and
the derived catalog must be byte-identical across rebuilds.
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

REPO_ROOT = os.path.dirname(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))))
LAUNCHER = os.path.join(REPO_ROOT, "scripts", "artifact-lorekeeper")

WORKERS = 10
OPS_PER_WORKER = 100

WORKER = '''
import json, random, subprocess, sys, time
launcher, home, entity, count, out_path = sys.argv[1:6]
accepted, failures, ids = 0, [], []
refusals = 0
for _ in range(int(count)):
    done = False
    for _attempt in range(200):
        proc = subprocess.run(
            [sys.executable, launcher, "--home", home,
             "artifact", "access", entity, "--reason", "agent_read"],
            capture_output=True, text=True)
        try:
            env = json.loads(proc.stdout)
        except ValueError:
            failures.append("no envelope: " + proc.stdout[:100]
                            + proc.stderr[:200])
            done = True
            break
        if proc.returncode == 0 and env.get("result") == "completed":
            accepted += 1
            ids.extend(env.get("events") or [])
            done = True
            break
        risks = str(env.get("risks"))
        if "lock held by a live owner" in risks:
            # Fail-closed backpressure, issued before any append:
            # retrying cannot double-commit this operation.
            refusals += 1
            time.sleep(random.uniform(0.1, 0.5))
            continue
        failures.append(risks[:200])
        done = True
        break
    if not done:
        failures.append("retry budget exhausted")
with open(out_path, "w", encoding="utf-8") as fh:
    json.dump({"accepted": accepted, "failures": failures,
               "refusals": refusals, "event_ids": ids}, fh)
'''


class TestContention(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="lorekeeper-g10-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.home = os.path.join(self.tmp, "lib")
        self.zone = os.path.join(self.tmp, "zone")
        os.makedirs(self.zone)

    def run_cli(self, *argv):
        proc = subprocess.run(
            [sys.executable, LAUNCHER, "--home", self.home, *argv],
            capture_output=True, text=True)
        env = json.loads(proc.stdout)
        return proc.returncode, env

    def journal(self):
        with open(os.path.join(self.home, "journal.jsonl"),
                  "rb") as fh:
            return fh.read()

    def test_contention_and_byte_identical_rebuild(self):
        rc, env = self.run_cli("init", "--zone", self.zone)
        self.assertEqual(env["result"], "completed", env)
        rc, env = self.run_cli("policy", "approve")
        self.assertEqual(env["result"], "completed", env)
        entities = []
        for i in range(WORKERS):
            path = os.path.join(self.zone, f"w{i}.txt")
            with open(path, "wb") as fh:
                fh.write(f"worker {i}".encode())
            entity = f"art_{i:016x}"
            rc, env = self.run_cli(
                "artifact", "register", path, "--summary",
                f"worker {i} artifact", "--summary-evidence",
                "content_read", "--entity-id", entity)
            self.assertEqual(env["result"], "completed", env)
            entities.append(entity)
        baseline_lines = len([ln for ln in
                              self.journal().split(b"\n") if ln])

        worker_path = os.path.join(self.tmp, "worker.py")
        with open(worker_path, "w", encoding="utf-8") as fh:
            fh.write(WORKER)
        procs = []
        for i, entity in enumerate(entities):
            out_path = os.path.join(self.tmp, f"result-{i}.json")
            procs.append(subprocess.Popen(
                [sys.executable, worker_path, LAUNCHER, self.home,
                 entity, str(OPS_PER_WORKER), out_path],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE))
        for proc in procs:
            _out, err = proc.communicate(timeout=1200)
            self.assertEqual(proc.returncode, 0,
                             err.decode("utf-8", "replace"))

        reported_ids = []
        total_accepted = 0
        total_refusals = 0
        for i in range(WORKERS):
            with open(os.path.join(self.tmp, f"result-{i}.json"),
                      encoding="utf-8") as fh:
                result = json.load(fh)
            self.assertEqual(result["failures"], [],
                             f"worker {i} failures")
            total_accepted += result["accepted"]
            total_refusals += result["refusals"]
            reported_ids.extend(result["event_ids"])
        print(f"contention: {total_accepted} accepted, "
              f"{total_refusals} lock refusals retried")
        self.assertEqual(total_accepted, WORKERS * OPS_PER_WORKER)
        self.assertEqual(len(reported_ids), total_accepted)
        self.assertEqual(len(set(reported_ids)), total_accepted,
                         "duplicate event IDs among accepted "
                         "operations")

        raw = self.journal()
        lines = [ln for ln in raw.split(b"\n") if ln]
        self.assertEqual(len(lines),
                         baseline_lines + WORKERS * OPS_PER_WORKER)
        journal_ids = []
        for line in lines:
            obj = json.loads(line)  # any interleave fails here
            journal_ids.append(obj["event_id"])
        self.assertEqual(len(set(journal_ids)), len(journal_ids),
                         "duplicate event IDs in the journal")
        self.assertEqual(set(reported_ids) - set(journal_ids), set(),
                         "accepted events missing from the journal")

        # Byte-identical rebuild at scale, three times.
        digests = []
        for _ in range(3):
            rc, env = self.run_cli("rebuild")
            self.assertEqual(env["result"], "completed", env)
            self.assertEqual(env["catalog_status"], "ok", env)
            combo = hashlib.sha256()
            for name in ("catalog.jsonl", "malformed_lines.jsonl"):
                with open(os.path.join(self.home, name),
                          "rb") as fh:
                    combo.update(fh.read())
            digests.append(combo.hexdigest())
        self.assertEqual(len(set(digests)), 1,
                         f"rebuilds diverged: {digests}")


if __name__ == "__main__":
    unittest.main()
