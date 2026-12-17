#!/usr/bin/env python3
"""Portable conformance runner for the Artifact Lorekeeper specification.

Uses only the Python standard library. It validates the packaged specification,
a live library-home layout, journal records, sidecars, policy identity, dry-runs,
transition ordering, malformed-line derivation, and replay determinism when a
reference replay command is supplied.
"""
from __future__ import annotations

import argparse, base64, dataclasses, hashlib, json, os, re, shlex, shutil, subprocess, sys, tempfile
from pathlib import Path
from typing import Any, Iterable

REGISTRY_PATH = Path(__file__).resolve().parents[1] / "conformance" / "schemas" / "event-registry.json"
REGISTRY = json.loads(REGISTRY_PATH.read_text(encoding="utf-8"))
EVENT_TYPES = tuple(REGISTRY["profiles"][str(REGISTRY["journal_schema_version"])]["event_types"])
LEGACY_EVENT_TYPES = tuple(REGISTRY["profiles"]["1"]["event_types"])
ENVELOPE_SCHEMA_VERSION = REGISTRY["envelope"]["schema_version"]
STATE_EVENTS = {"create","update","reheat","checksum_backfill","transition_commit","suspect_clear","pin","unpin"}
REQUIRED_EVENT_KEYS = {"schema_version","event_id","event_type","ts","entity_id","author","evidence","payload"}
EVIDENCE = {"read","stated","inferred"}
HEX64 = re.compile(r"^[0-9a-f]{64}$")
EVENT_ID = re.compile(r"^(?:\d{8}T\d{6}(?:\.\d+)?Z-[0-9a-f]{32}|[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})$")
UTC = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")

@dataclasses.dataclass
class Finding:
    severity: str
    code: str
    message: str
    path: str = ""
    line: int | None = None
    def as_dict(self): return dataclasses.asdict(self)

class Report:
    def __init__(self): self.findings: list[Finding] = []; self.checks = 0
    def check(self, ok: bool, sev: str, code: str, msg: str, path="", line=None):
        self.checks += 1
        if not ok: self.findings.append(Finding(sev, code, msg, str(path), line))
    @property
    def failed(self): return any(f.severity in {"critical","high"} for f in self.findings)
    def emit(self, json_mode=False):
        status = "FAIL" if self.failed else ("WARN" if self.findings else "PASS")
        if json_mode:
            print(json.dumps({"status":status,"checks":self.checks,"findings":[f.as_dict() for f in self.findings]}, indent=2))
        else:
            print(f"{status}: {self.checks} checks, {len(self.findings)} findings")
            for f in self.findings:
                where = f" [{f.path}{':' + str(f.line) if f.line else ''}]" if f.path else ""
                print(f"- {f.severity.upper()} {f.code}{where}: {f.message}")
        return 2 if self.failed else (1 if self.findings else 0)

def sha256_file(p: Path) -> str:
    h=hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda:f.read(1024*1024), b""): h.update(chunk)
    return h.hexdigest()

def load_json(p: Path):
    with p.open("r", encoding="utf-8") as f: return json.load(f)

def validate_spec(root: Path, r: Report):
    p=root/"SKILL.md"
    r.check(p.is_file(),"critical","SPEC001","SKILL.md missing",p)
    if not p.is_file(): return
    raw=p.read_bytes(); core=raw.decode("utf-8", "replace")
    r.check(raw.startswith(b"---\n") or raw.startswith(b"---\r\n"),"critical","SPEC002","frontmatter must start at byte zero",p)
    r.check(core.count("---")>=2,"critical","SPEC003","frontmatter closing delimiter missing",p)
    # D18 split: the normative specification is the SKILL.md core plus the
    # one-level references it routes to. Content checks scan both; the
    # safety constraints and routing table must live in the core itself.
    refs=sorted((root/"references").glob("*.md"))
    text=core+"\n"+"\n".join(q.read_text(encoding="utf-8",errors="replace") for q in refs)
    r.check("## Safety constraints (non-negotiable)" in core,"critical","SPEC004","safety constraints must stay in the SKILL.md core",p)
    for target in sorted(set(re.findall(r"`(references/[\w.-]+\.md)`",core))):
        r.check((root/target).is_file(),"critical","SPEC005",f"routing target missing: {target}",root/target)
    for t in LEGACY_EVENT_TYPES:
        r.check(f"`{t}`" in text,"high","SPEC010",f"canonical event type absent from specification: {t}",p)
    r.check(REGISTRY["journal_schema_version"] == 2 and EVENT_TYPES == LEGACY_EVENT_TYPES + ("writer_migration",),"high","SPEC011","event registry must state the current journal generation and its event profile",REGISTRY_PATH)
    required_phrases=["consumed: true","expected_source_sha256","expected_size","evaluated_event_id","incomplete_unsupported_schema","remote_verify","immediately preceding valid transition state","sidecars/<event_id>.json"]
    for phrase in required_phrases: r.check(phrase in text,"high","SPEC020",f"required invariant missing: {phrase}",p)
    r.check("archive_limits" in text and "max_compression_ratio" in text,"high","SPEC021","hostile archive limits missing",p)
    r.check("A project file can at most be listed with blockers" in text,"critical","SPEC022","project-file lifecycle prohibition missing",p)

def validate_event(e: Any, r: Report, path: Path, line: int):
    if not isinstance(e,dict): r.check(False,"high","EVT001","event is not an object",path,line); return
    missing=REQUIRED_EVENT_KEYS-set(e)
    r.check(not missing,"high","EVT002",f"missing event keys: {sorted(missing)}",path,line)
    if missing:return
    r.check(e["schema_version"]==ENVELOPE_SCHEMA_VERSION,"critical","EVT003",f"unsupported schema_version {e['schema_version']!r}",path,line)
    r.check(e["event_type"] in EVENT_TYPES,"critical","EVT004",f"unknown event_type {e['event_type']!r}",path,line)
    r.check(isinstance(e["event_id"],str) and bool(EVENT_ID.match(e["event_id"])),"high","EVT005","event_id must be UTC timestamp plus 128-bit lowercase hex",path,line)
    r.check(isinstance(e["ts"],str) and bool(UTC.match(e["ts"])),"high","EVT006","ts must be UTC ISO-8601 ending Z",path,line)
    r.check(e["evidence"] in EVIDENCE,"high","EVT007",f"invalid evidence {e['evidence']!r}",path,line)
    r.check(isinstance(e["payload"],dict),"high","EVT008","payload must be an object",path,line)
    if e["event_type"]=="remote_verify":
        p=e["payload"]; r.check(p.get("verified") is True,"critical","EVT020","remote_verify is success-only",path,line)
        r.check(isinstance(p.get("remote_sha256"),str) and bool(HEX64.match(p["remote_sha256"])),"critical","EVT021","remote_verify requires non-null lowercase hex remote_sha256",path,line)
    if e["event_type"]=="supersede":
        p=e["payload"]; r.check(set(p)>={"supersedes_event_id","corrected_payload"},"high","EVT022","supersede payload incomplete",path,line)
        r.check(isinstance(p.get("corrected_payload"),dict),"high","EVT023","corrected_payload must be complete replacement object",path,line)
    if e["event_type"]=="transition_fail":
        items=e["payload"].get("items"); r.check(isinstance(items,list) and all(set(x)>={"entity_id","phase","reason"} for x in items if isinstance(x,dict)),"high","EVT024","transition_fail items schema invalid",path,line)

def parse_journal(p: Path, r: Report):
    events=[]; ids=set(); malformed=[]
    if not p.exists(): r.check(False,"high","JRN001","journal.jsonl missing",p); return events,malformed
    with p.open("rb") as f:
        for n,b in enumerate(f,1):
            try: e=json.loads(b.decode("utf-8"))
            except Exception as ex:
                malformed.append((n,b,str(ex))); r.check(False,"medium","JRN002",f"unparseable line: {ex}",p,n); continue
            validate_event(e,r,p,n)
            eid=e.get("event_id") if isinstance(e,dict) else None
            r.check(eid not in ids,"critical","JRN003",f"duplicate event_id {eid}",p,n); ids.add(eid)
            events.append((n,e))
    if events: r.check(events[0][1].get("event_type")=="initialize","high","JRN004","first valid event must be initialize",p,events[0][0])
    return events, malformed

def validate_sidecars(home: Path, events, r: Report):
    def visit(x):
        if isinstance(x,dict):
            if set(x)>={"rel_path","sha256"}: yield x
            for v in x.values(): yield from visit(v)
        elif isinstance(x,list):
            for v in x: yield from visit(v)
    for line,e in events:
        for ref in visit(e.get("payload",{})):
            rel=ref["rel_path"]
            ok=isinstance(rel,str) and not Path(rel).is_absolute() and ".." not in Path(rel).parts
            r.check(ok,"critical","SIDE001","sidecar rel_path must be library-home relative",home/"journal.jsonl",line)
            if not ok: continue
            p=(home/rel).resolve(); contained=home.resolve() in p.parents
            r.check(contained,"critical","SIDE002","sidecar escapes library home",p,line)
            r.check(p.exists(),"high","SIDE003","sidecar missing",p,line)
            if p.exists(): r.check(sha256_file(p)==ref["sha256"],"high","SIDE004","sidecar checksum mismatch",p,line)

def validate_policy(home: Path, events, r: Report):
    p=home/"policy.json"
    if not p.exists(): return
    try: obj=load_json(p)
    except Exception as ex: r.check(False,"critical","POL001",f"policy JSON invalid: {ex}",p); return
    required={"status","managed_zone","hash_cap_bytes","dry_run_ttl_seconds","scan_limits","archive_limits","streaming_hash_max_seconds","cold_format","frozen_remote"}
    r.check(required<=set(obj),"high","POL002",f"policy missing fields: {sorted(required-set(obj))}",p)
    digest=sha256_file(p)
    approvals=[e for _,e in events if e.get("event_type")=="policy_approve"]
    if obj.get("status")=="ACTIVE":
        r.check(any(e.get("payload",{}).get("policy_sha256")==digest for e in approvals),"critical","POL003","ACTIVE policy lacks matching policy_approve exact-byte checksum",p)

def validate_dry_runs(home: Path, events, r: Report):
    latest={}
    for _,e in events:
        if e.get("event_type") in STATE_EVENTS: latest[e.get("entity_id")]=e.get("event_id")
    d=home/"dry-runs"
    if not d.exists(): return
    for p in d.glob("*.json"):
        try:o=load_json(p)
        except Exception as ex:r.check(False,"high","DRY001",f"invalid dry-run JSON: {ex}",p);continue
        r.check(isinstance(o.get("consumed"),bool),"high","DRY002","consumed must be boolean",p)
        for i,c in enumerate(o.get("candidates",[])):
            for k in ("entity_id","path","evaluated_event_id","expected_source_sha256","expected_size"):
                r.check(k in c,"high","DRY003",f"candidate {i} missing {k}",p)
            h=c.get("expected_source_sha256"); r.check(isinstance(h,str) and bool(HEX64.match(h)),"high","DRY004",f"candidate {i} invalid expected checksum",p)

def validate_transitions(events, r: Report):
    states={}
    for line,e in events:
        t=e.get("event_type"); p=e.get("payload",{}); dr=p.get("dry_run_id")
        if t=="transition_prepare": states[dr]="prepare"
        elif t=="remote_verify":
            r.check(states.get(dr)=="prepare","critical","TRN001","remote_verify without preceding prepare",line=line)
            states[dr]="remote_verify"
        elif t=="transition_commit":
            frozen=p.get("target_tier")=="Frozen" or p.get("proposed_tier")=="Frozen"
            if frozen:r.check(states.get(dr)=="remote_verify","critical","TRN002","Frozen commit lacks immediately preceding remote_verify",line=line)
            else:r.check(states.get(dr)=="prepare","critical","TRN003","commit lacks prepare",line=line)
            states[dr]="commit"
        elif t=="transition_source_removed":
            r.check(states.get(dr)=="commit","critical","TRN004","source removal lacks commit",line=line);states[dr]="removed"
        elif t=="transition_fail": states[dr]="fail"

def validate_malformed_report(home: Path, malformed, r: Report):
    p=home/"malformed_lines.jsonl"
    if not p.exists(): return
    rows=[]
    for n,line in enumerate(p.read_text("utf-8").splitlines(),1):
        try: rows.append(json.loads(line))
        except Exception as ex:r.check(False,"high","MAL001",f"invalid derived malformed record: {ex}",p,n)
    r.check(len(rows)==len({x.get('journal_line_number') for x in rows}),"high","MAL002","duplicate journal line in malformed report",p)
    for x in rows:
        for k in ("journal_line_number","raw_sha256","reason","raw_base64"):r.check(k in x,"high","MAL003",f"malformed report row missing {k}",p)
        try: raw=base64.b64decode(x.get("raw_base64",""),validate=True); good=hashlib.sha256(raw).hexdigest()==x.get("raw_sha256")
        except Exception:good=False
        r.check(good,"high","MAL004","malformed report raw bytes/checksum invalid",p)

def run_replay_determinism(home: Path, command: str, runs: int, r: Report):
    if not command:return
    outputs=[]
    source=home.resolve()
    for i in range(runs):
        with tempfile.TemporaryDirectory(prefix="artifact-lorekeeper-replay-") as td:
            dst=Path(td)/"home"; shutil.copytree(source,dst)
            env=os.environ.copy(); env["ARTIFACT_LOREKEEPER_HOME"]=str(dst)
            cp=subprocess.run(shlex.split(command),cwd=dst,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
            r.check(cp.returncode==0,"critical","REP001",f"replay command failed on run {i+1}: {cp.stderr[-500:]}")
            snap={}
            for rel in ("catalog.jsonl","malformed_lines.jsonl"):
                p=dst/rel; snap[rel]=sha256_file(p) if p.exists() else None
            for card in sorted(dst.glob("**/.artifact-lorekeeper/card.json")):snap[str(card.relative_to(dst))]=sha256_file(card)
            outputs.append(snap)
    if outputs:r.check(all(x==outputs[0] for x in outputs[1:]),"critical","REP002","replay outputs are not byte-deterministic")

def main():
    ap=argparse.ArgumentParser(description="Artifact Lorekeeper conformance suite")
    ap.add_argument("--skill-root",type=Path,default=Path(__file__).resolve().parents[1])
    ap.add_argument("--library-home",type=Path)
    ap.add_argument("--replay-command",help="reference rebuild command, executed with ARTIFACT_LOREKEEPER_HOME set")
    ap.add_argument("--replay-runs",type=int,default=5)
    ap.add_argument("--json",action="store_true")
    a=ap.parse_args(); r=Report(); validate_spec(a.skill_root,r)
    if a.library_home:
        home=a.library_home.resolve(); events,malformed=parse_journal(home/"journal.jsonl",r)
        validate_sidecars(home,events,r);validate_policy(home,events,r);validate_dry_runs(home,events,r)
        validate_transitions(events,r);validate_malformed_report(home,malformed,r)
        run_replay_determinism(home,a.replay_command,a.replay_runs,r)
    return r.emit(a.json)
if __name__=="__main__": raise SystemExit(main())
