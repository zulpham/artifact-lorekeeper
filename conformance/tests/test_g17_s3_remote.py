"""G17 — S3-compatible Frozen remote target.

Gaffer decision 2026-12-17: S3-compatible only, SigV4 with
the standard library. Drives the CLI as a real subprocess
against an in-process fake S3 HTTP server (path-style
addressing) that verifies SigV4 signatures server-side by
recomputing them from the received headers, enforces
If-None-Match conditional PUT, and can corrupt stored bytes
to prove read-back checksum verification. Credentials exist
only in the subprocess environment; one test greps the
journal and envelope for the secret value.
"""

import hashlib
import hmac
import http.client
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, \
    ThreadingHTTPServer
from urllib.parse import unquote, urlparse

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))

from refimpl import cli as cli_mod  # noqa: E402

REPO_ROOT = os.path.dirname(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))))
LAUNCHER = os.path.join(REPO_ROOT, "scripts",
                        "artifact-lorekeeper")
ART1 = "art_0000000000000001"
ACCESS = "AKIATESTEXAMPLE00001"
SECRET = "test-secret-key-material-0123456789abcdef"
REGION = "us-east-1"
BUCKET = "lorekeeper-frozen"
PREFIX = "archive/frozen"


def _data(seed, size=4096):
    out = b""
    counter = 0
    while len(out) < size:
        out += hashlib.sha256(
            f"{seed}-{counter}".encode()).digest()
        counter += 1
    return out[:size]


class FakeS3:
    """Minimal path-style S3: PUT/GET/HEAD with server-side
    SigV4 verification and conditional-write semantics."""

    def __init__(self):
        self.objects = {}      # (bucket, key) -> bytes
        self.corrupt = False   # flip stored bytes after PUT
        self.verified_requests = 0
        self.requests = []     # (method, bucket, key)
        self.request_headers = []
        # method -> (status, Location): answer that method
        # with a redirect instead of serving it. The signed
        # request must never be re-sent to that origin.
        self.redirect = {}
        # (methods, code): answer those methods with a 403
        # whose <Code> is exactly this string -- used to
        # reflect credentials back at the client.
        self.error_code_override = None
        # Answer PUT/GET with a Content-Length larger than
        # the body actually sent, then close: the client's
        # body read raises http.client.IncompleteRead.
        self.truncate_put_response = False
        self.truncate_get_response = False
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def _parse(self):
                parsed = urlparse(self.path)
                parts = parsed.path.lstrip("/").split("/", 1)
                bucket = unquote(parts[0]) if parts else ""
                key = unquote(parts[1]) if len(parts) > 1 \
                    else ""
                return parsed, bucket, key

            def _verify_signature(self, parsed):
                """Recompute SigV4 from received headers;
                returns True only on an exact match. This is
                an independent implementation from the spec
                steps, not a call into the CLI signer."""
                auth = self.headers.get("Authorization", "")
                fields = {}
                for part in auth.replace(
                        "AWS4-HMAC-SHA256 ", "").split(", "):
                    name, _eq, value = part.partition("=")
                    fields[name] = value
                credential = fields.get("Credential", "")
                signed_headers = fields.get(
                    "SignedHeaders", "")
                signature = fields.get("Signature", "")
                scope = credential.split("/", 1)[1] \
                    if "/" in credential else ""
                if not credential.startswith(ACCESS + "/") \
                        or not signed_headers or not signature:
                    return False
                canonical_headers = ""
                for name in signed_headers.split(";"):
                    value = self.headers.get(name, "")
                    canonical_headers += (
                        f"{name}:"
                        f"{' '.join(value.split())}\n")
                payload_sha = self.headers.get(
                    "x-amz-content-sha256", "")
                canonical_request = "\n".join([
                    self.command, parsed.path, "",
                    canonical_headers, signed_headers,
                    payload_sha])
                amz_date = self.headers.get("x-amz-date", "")
                string_to_sign = "\n".join([
                    "AWS4-HMAC-SHA256", amz_date, scope,
                    hashlib.sha256(canonical_request.encode(
                    )).hexdigest()])

                def sign(key_bytes, message):
                    return hmac.new(
                        key_bytes, message.encode(),
                        hashlib.sha256).digest()

                date_stamp = scope.split("/")[0]
                region = scope.split("/")[1]
                key_bytes = sign(
                    ("AWS4" + SECRET).encode(), date_stamp)
                key_bytes = sign(key_bytes, region)
                key_bytes = sign(key_bytes, "s3")
                key_bytes = sign(key_bytes, "aws4_request")
                expected = hmac.new(
                    key_bytes, string_to_sign.encode(),
                    hashlib.sha256).hexdigest()
                return hmac.compare_digest(expected, signature)

            def _error(self, status, code):
                body = (f'<?xml version="1.0"?>'
                        f"<Error><Code>{code}</Code>"
                        f"</Error>").encode()
                self.send_response(status)
                self.send_header("Content-Type",
                                 "application/xml")
                self.send_header("Content-Length",
                                 str(len(body)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            def _handle(self):
                parsed, bucket, key = self._parse()
                outer.requests.append(
                    (self.command, bucket, key))
                outer.request_headers.append(
                    dict(self.headers.items()))
                length = int(self.headers.get(
                    "Content-Length") or 0)
                body = self.rfile.read(length) \
                    if length else b""
                if not self._verify_signature(parsed):
                    return self._error(
                        403, "SignatureDoesNotMatch")
                outer.verified_requests += 1
                if self.command in outer.redirect:
                    status, location = \
                        outer.redirect[self.command]
                    self.send_response(status)
                    self.send_header("Location", location)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if outer.error_code_override is not None:
                    methods, code = \
                        outer.error_code_override
                    if self.command in methods:
                        return self._error(403, code)
                if self.command == "PUT":
                    claimed = self.headers.get(
                        "x-amz-content-sha256", "")
                    if hashlib.sha256(body).hexdigest() \
                            != claimed:
                        return self._error(
                            400, "BadDigest")
                    if self.headers.get("If-None-Match") \
                            == "*" and (bucket, key) \
                            in outer.objects:
                        return self._error(
                            412, "PreconditionFailed")
                    stored = body
                    if outer.corrupt and stored:
                        stored = bytes(
                            [stored[0] ^ 0xFF]) + stored[1:]
                    outer.objects[(bucket, key)] = stored
                    if outer.truncate_put_response:
                        self.send_response(200)
                        self.send_header(
                            "Content-Length", "100")
                        self.end_headers()
                        self.wfile.write(b"ok")
                        self.close_connection = True
                        return
                    self.send_response(200)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if self.command in ("GET", "HEAD"):
                    data = outer.objects.get((bucket, key))
                    if data is None:
                        return self._error(404, "NoSuchKey")
                    self.send_response(200)
                    extra = 100 if (
                        self.command == "GET"
                        and outer.truncate_get_response) else 0
                    self.send_header(
                        "Content-Length",
                        str(len(data) + extra))
                    self.end_headers()
                    if self.command == "GET":
                        self.wfile.write(data)
                        if extra:
                            self.close_connection = True
                    return
                return self._error(405, "MethodNotAllowed")

            do_PUT = _handle
            do_GET = _handle
            do_HEAD = _handle

        self.server = ThreadingHTTPServer(
            ("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def endpoint(self):
        return f"http://127.0.0.1:{self.port}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class GarbageServer:
    """Raw TCP server answering every request with bytes
    that are not HTTP at all (BadStatusLine territory)."""

    def __init__(self):
        self.requests = 0
        self.sock = socket.socket()
        self.sock.setsockopt(
            socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(5)
        self.port = self.sock.getsockname()[1]
        self.thread = threading.Thread(
            target=self._serve, daemon=True)
        self.thread.start()

    @property
    def endpoint(self):
        return f"http://127.0.0.1:{self.port}"

    def _serve(self):
        while True:
            try:
                conn, _addr = self.sock.accept()
            except OSError:
                return
            self.requests += 1
            try:
                conn.settimeout(5)
                data = b""
                while b"\r\n\r\n" not in data:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                conn.sendall(b"NOT HTTP AT ALL\r\n\r\n")
            except OSError:
                pass
            finally:
                conn.close()

    def close(self):
        self.sock.close()


class S3RemoteCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="lorekeeper-g17-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.home = os.path.join(self.tmp, "lib")
        self.zone = os.path.join(self.tmp, "zone")
        os.makedirs(self.zone)
        self.s3 = FakeS3()
        self.addCleanup(self.s3.close)

    def s3_env(self, **overrides):
        env = {
            "AWS_ACCESS_KEY_ID": ACCESS,
            "AWS_SECRET_ACCESS_KEY": SECRET,
            "AWS_SESSION_TOKEN": "",
            "ARTIFACT_LOREKEEPER_S3_ENDPOINT":
                self.s3.endpoint,
            "ARTIFACT_LOREKEEPER_S3_REGION": REGION,
            "AWS_REGION": "",
            "AWS_DEFAULT_REGION": "",
        }
        env.update(overrides)
        return env

    def init_library(self, target=None,
                     supports_checksum_verify=True):
        rc, env = self.run_cli("init", "--zone", self.zone)
        self.assertEqual(env["result"], "completed", env)
        policy_path = os.path.join(self.home, "policy.json")
        with open(policy_path, encoding="utf-8") as fh:
            policy = json.load(fh)
        policy["frozen_remote"] = {
            "enabled": True,
            "target": target or f"s3://{BUCKET}/{PREFIX}",
            "supports_checksum_verify":
                supports_checksum_verify}
        policy["deletion_enabled"] = True
        with open(policy_path, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(policy, indent=1,
                                sort_keys=True) + "\n")
        rc, env = self.run_cli("policy", "approve")
        self.assertEqual(env["result"], "completed", env)

    def run_cli(self, *argv, env_extra=None):
        env = dict(os.environ)
        # Hermetic: no inherited AWS/endpoint configuration
        # may leak into a test that does not set it.
        for name in list(env):
            if name.startswith("AWS_") or name.startswith(
                    "ARTIFACT_LOREKEEPER_S3"):
                del env[name]
        env.update(self.s3_env())
        if env_extra:
            env.update(env_extra)
        proc = subprocess.run(
            [sys.executable, LAUNCHER, "--home", self.home,
             *argv], capture_output=True, text=True, env=env)
        try:
            parsed = json.loads(proc.stdout)
        except ValueError:
            self.fail(
                f"CLI did not emit a JSON envelope: "
                f"rc={proc.returncode} "
                f"stdout={proc.stdout!r} "
                f"stderr={proc.stderr!r}")
        return proc.returncode, parsed

    def register_cold(self):
        path = os.path.join(self.zone, "a.bin")
        with open(path, "wb") as fh:
            fh.write(_data("a"))
        rc, env = self.run_cli(
            "artifact", "register", path, "--summary", "a.bin",
            "--summary-evidence", "content_read",
            "--entity-id", ART1)
        self.assertEqual(env["result"], "completed", env)
        dr, _env = self.dry_run("cold", ART1)
        rc, env = self.execute(dr)
        self.assertEqual(env["result"], "completed", env)
        return env["groups"][0]["archive_path"]

    def dry_run(self, action, *entities, **kwargs):
        rc, env = self.run_cli(
            "dry-run", "create", "--action", action,
            *entities, **kwargs)
        self.assertEqual(env["result"], "completed", env)
        return env["dry_run_id"], env

    def execute(self, dry_run_id, **kwargs):
        return self.run_cli(
            "execute", "--dry-run", dry_run_id,
            "--confirm-dry-run", dry_run_id,
            "--approved-by", "gaffer", **kwargs)

    def events(self):
        out = []
        with open(os.path.join(self.home, "journal.jsonl"),
                  encoding="utf-8") as fh:
            for line in fh:
                try:
                    out.append(json.loads(line))
                except ValueError:
                    continue
        return out

    def event_types(self):
        return [ev["event_type"] for ev in self.events()]

    def catalog(self):
        records = {}
        with open(os.path.join(self.home, "catalog.jsonl"),
                  encoding="utf-8") as fh:
            for line in fh:
                obj = json.loads(line)
                if "entity_id" in obj:
                    records[obj["entity_id"]] = obj
        return records

    def frozen_key(self, dry_run_id):
        return f"{PREFIX}/{dry_run_id}-cold-to-frozen.tar.xz"

    # ------------------------------------------------ tests

    def test_frozen_happy_path_s3(self):
        self.init_library()
        cold_archive = self.register_cold()
        dr, _env = self.dry_run("frozen", ART1)
        rc, env = self.execute(dr)
        self.assertEqual(env["result"], "completed", env)
        group = env["groups"][0]
        key = self.frozen_key(dr)
        self.assertEqual(
            group["remote_uri"], f"s3://{BUCKET}/{key}")
        # Remote object byte-identical to the local Frozen
        # archive; cold source removed; tier Frozen; backup
        # snapshot present.
        local_archive = group["archive_path"]
        with open(local_archive, "rb") as fh:
            local_bytes = fh.read()
        self.assertEqual(
            self.s3.objects[(BUCKET, key)], local_bytes)
        self.assertEqual(
            group["remote_sha256"],
            hashlib.sha256(local_bytes).hexdigest())
        self.assertFalse(os.path.exists(cold_archive))
        self.assertEqual(self.catalog()[ART1]["tier"],
                         "Frozen")
        self.assertTrue(group["backup_paths"])
        for path in group["backup_paths"]:
            self.assertTrue(os.path.exists(path), path)
        # remote_verify precedes the Frozen commit.
        types = self.event_types()
        self.assertLess(types.index("remote_verify"),
                        len(types) - 1
                        - types[::-1].index(
                            "transition_commit"))
        # Server verified every signature it accepted.
        self.assertGreaterEqual(self.s3.verified_requests, 3)
        methods = [m for m, _b, _k in self.s3.requests]
        self.assertEqual(
            methods, ["HEAD", "PUT", "GET", "GET"])
        # Credentials never journaled or enveloped.
        with open(os.path.join(self.home, "journal.jsonl"),
                  encoding="utf-8") as fh:
            journal = fh.read()
        self.assertNotIn(SECRET, journal)
        self.assertNotIn(SECRET, json.dumps(env))
        self.assertNotIn(ACCESS, journal)

    def test_missing_credentials_blocked_pre_consumption(self):
        self.init_library()
        self.register_cold()
        no_creds = {"AWS_ACCESS_KEY_ID": "",
                    "AWS_SECRET_ACCESS_KEY": ""}
        rc, env = self.run_cli(
            "dry-run", "create", "--action", "frozen", ART1,
            env_extra=no_creds)
        self.assertEqual(rc, 2)
        self.assertEqual(env["result"], "blocked")
        self.assertTrue(any("AWS_ACCESS_KEY_ID" in r
                            for r in env["risks"]), env)
        # Execute-side: created with credentials, executed
        # without -- refusal before consumption.
        dr, _env = self.dry_run("frozen", ART1)
        rc, env = self.execute(dr, env_extra=no_creds)
        self.assertEqual(rc, 2)
        self.assertEqual(env["result"], "blocked")
        with open(os.path.join(
                self.home, "dry-runs", dr + ".json"),
                encoding="utf-8") as fh:
            self.assertFalse(json.load(fh)["consumed"])
        self.assertEqual(self.s3.requests, [])

    def test_wrong_credentials_named_failure(self):
        self.init_library()
        cold_archive = self.register_cold()
        dr, _env = self.dry_run("frozen", ART1)
        rc, env = self.execute(
            dr, env_extra={
                "AWS_SECRET_ACCESS_KEY": "wrong-secret"})
        self.assertEqual(env["result"], "blocked", env)
        self.assertIn("transition_fail", self.event_types())
        self.assertNotIn("remote_verify", self.event_types())
        self.assertTrue(os.path.exists(cold_archive))
        self.assertEqual(self.s3.objects, {})
        self.assertTrue(any("403" in r or
                            "SignatureDoesNotMatch" in r
                            for r in env["risks"]), env)
        self.assertNotIn("wrong-secret", json.dumps(env))

    def test_collision_never_overwritten(self):
        self.init_library()
        cold_archive = self.register_cold()
        dr, _env = self.dry_run("frozen", ART1)
        key = self.frozen_key(dr)
        self.s3.objects[(BUCKET, key)] = \
            b"someone else's object"
        rc, env = self.execute(dr)
        self.assertEqual(env["result"], "blocked", env)
        self.assertIn("transition_fail", self.event_types())
        self.assertNotIn("remote_verify", self.event_types())
        self.assertTrue(os.path.exists(cold_archive))
        self.assertEqual(self.s3.objects[(BUCKET, key)],
                         b"someone else's object")

    def test_corrupt_readback_checksum_mismatch(self):
        self.init_library()
        cold_archive = self.register_cold()
        self.s3.corrupt = True
        dr, _env = self.dry_run("frozen", ART1)
        rc, env = self.execute(dr)
        self.assertEqual(env["result"], "blocked", env)
        self.assertIn("transition_fail", self.event_types())
        self.assertNotIn("remote_verify", self.event_types())
        self.assertTrue(os.path.exists(cold_archive))
        self.assertTrue(any("checksum mismatch" in r
                            for r in env["risks"]), env)
        # The mismatched object is left in place, named,
        # never deleted by the CLI.
        self.assertIn((BUCKET, self.frozen_key(dr)),
                      self.s3.objects)

    def test_supports_checksum_verify_false_blocked(self):
        self.init_library(supports_checksum_verify=False)
        self.register_cold()
        rc, env = self.run_cli(
            "dry-run", "create", "--action", "frozen", ART1)
        self.assertEqual(rc, 2)
        self.assertTrue(any("supports_checksum_verify" in r
                            for r in env["risks"]), env)
        self.assertEqual(self.s3.requests, [])

    def test_http_non_loopback_endpoint_refused(self):
        self.init_library()
        self.register_cold()
        rc, env = self.run_cli(
            "dry-run", "create", "--action", "frozen", ART1,
            env_extra={
                "ARTIFACT_LOREKEEPER_S3_ENDPOINT":
                    "http://203.0.113.10:9000"})
        self.assertEqual(rc, 2)
        self.assertEqual(env["result"], "blocked")
        self.assertTrue(any("plaintext" in r
                            for r in env["risks"]), env)

    def test_delete_blocked_while_s3_object_present(self):
        self.init_library()
        self.register_cold()
        dr, _env = self.dry_run("frozen", ART1)
        rc, env = self.execute(dr)
        self.assertEqual(env["result"], "completed", env)
        key = self.frozen_key(dr)
        # Present: deletion candidate blocked named.
        _dr2, env = self.dry_run("delete", ART1)
        self.assertIn("frozen_remote_copy_present",
                      env["candidates"][0]["blockers"])
        # No credentials: absence unverifiable, still blocked.
        _dr3, env = self.dry_run(
            "delete", ART1,
            env_extra={"AWS_ACCESS_KEY_ID": "",
                       "AWS_SECRET_ACCESS_KEY": ""})
        self.assertIn("frozen_remote_copy_present",
                      env["candidates"][0]["blockers"])
        # Operator removes the remote object; credentialed
        # HEAD 404 proves absence and deletion proceeds.
        del self.s3.objects[(BUCKET, key)]
        dr4, env = self.dry_run("delete", ART1)
        self.assertEqual(env["candidates"][0]["blockers"], [])
        rc, env = self.execute(dr4)
        self.assertEqual(env["result"], "completed", env)
        self.assertIn("tombstone", self.event_types())
        self.assertTrue(self.catalog()[ART1]["deleted"])

    def test_doctor_frozen_remote_no_network(self):
        self.init_library()
        self.register_cold()
        before = len(self.s3.requests)
        rc, env = self.run_cli("doctor")
        checks = {c["invariant"]: c for c in env["checks"]}
        self.assertEqual(checks["frozen_remote"]["status"],
                         "ok", checks["frozen_remote"])
        self.assertIn("no network call",
                      checks["frozen_remote"]["detail"])
        rc, env = self.run_cli(
            "doctor",
            env_extra={"AWS_ACCESS_KEY_ID": "",
                       "AWS_SECRET_ACCESS_KEY": ""})
        checks = {c["invariant"]: c for c in env["checks"]}
        self.assertEqual(checks["frozen_remote"]["status"],
                         "violation",
                         checks["frozen_remote"])
        self.assertIn("AWS_ACCESS_KEY_ID",
                      checks["frozen_remote"]["detail"])
        self.assertNotIn(SECRET, json.dumps(env))
        self.assertEqual(len(self.s3.requests), before)

    def test_sigv4_signer_unit(self):
        # Fixed-input signer check, recomputed here from the
        # SigV4 spec steps independently of the CLI code.
        from datetime import datetime, timezone
        desc = {"kind": "s3", "bucket": BUCKET,
                "prefix": PREFIX, "region": REGION,
                "endpoint": self.s3.endpoint,
                "endpoint_explicit": True}
        now = datetime(2026, 12, 17, 0, 0, 0,
                       tzinfo=timezone.utc)
        headers = cli_mod._sigv4_headers(
            desc, "PUT", "127.0.0.1:9000",
            f"/{BUCKET}/{PREFIX}/x.tar.xz", "a" * 64,
            {"If-None-Match": "*"},
            (ACCESS, SECRET, None), now=now)
        auth = headers["Authorization"]
        self.assertIn(
            "SignedHeaders=host;if-none-match;"
            "x-amz-content-sha256;x-amz-date", auth)
        canonical_headers = (
            "host:127.0.0.1:9000\n"
            "if-none-match:*\n"
            f"x-amz-content-sha256:{'a' * 64}\n"
            "x-amz-date:20261217T000000Z\n")
        canonical_request = "\n".join([
            "PUT", f"/{BUCKET}/{PREFIX}/x.tar.xz", "",
            canonical_headers,
            "host;if-none-match;x-amz-content-sha256;"
            "x-amz-date", "a" * 64])
        scope = f"20261217/{REGION}/s3/aws4_request"
        string_to_sign = "\n".join([
            "AWS4-HMAC-SHA256", "20261217T000000Z", scope,
            hashlib.sha256(
                canonical_request.encode()).hexdigest()])

        def sign(key_bytes, message):
            return hmac.new(key_bytes, message.encode(),
                            hashlib.sha256).digest()

        key_bytes = sign(("AWS4" + SECRET).encode(),
                         "20261217")
        key_bytes = sign(key_bytes, REGION)
        key_bytes = sign(key_bytes, "s3")
        key_bytes = sign(key_bytes, "aws4_request")
        expected = hmac.new(
            key_bytes, string_to_sign.encode(),
            hashlib.sha256).hexdigest()
        self.assertIn(f"Signature={expected}", auth)

    def test_default_aws_endpoint_virtual_hosted_unit(self):
        # No endpoint env: virtual-hosted-style URL, no
        # network touched.
        saved = {name: os.environ.pop(name, None)
                 for name in (
                     "ARTIFACT_LOREKEEPER_S3_ENDPOINT",
                     "ARTIFACT_LOREKEEPER_S3_REGION",
                     "AWS_REGION", "AWS_DEFAULT_REGION")}
        try:
            desc = cli_mod._s3_descriptor(BUCKET, PREFIX)
            self.assertFalse(desc["endpoint_explicit"])
            self.assertEqual(desc["region"], "us-east-1")
            url, host, canonical = cli_mod._s3_url(
                desc, f"{PREFIX}/x.tar.xz")
            self.assertEqual(
                host,
                f"{BUCKET}.s3.us-east-1.amazonaws.com")
            self.assertEqual(
                url, f"https://{host}/{PREFIX}/x.tar.xz")
            self.assertEqual(canonical,
                             f"/{PREFIX}/x.tar.xz")
            # Dotted bucket on the default endpoint is a
            # named refusal (TLS wildcard cannot cover it).
            with self.assertRaises(cli_mod.CliBlocked):
                cli_mod._s3_descriptor("dotted.bucket",
                                       PREFIX)
        finally:
            for name, value in saved.items():
                if value is not None:
                    os.environ[name] = value

    def _foreign(self):
        foreign = FakeS3()
        self.addCleanup(foreign.close)
        return foreign

    def test_redirects_never_followed_with_credentials(self):
        # HEAD, PUT, and GET redirects are all refused: the
        # redirect origin receives zero requests (so no
        # Authorization or session token ever leaves for an
        # unconfigured origin), the failure is named with
        # its status, and no remote_verify is appended.
        for method, status in (("HEAD", 301), ("PUT", 307),
                               ("GET", 302)):
            with self.subTest(method=method):
                self.setUp()
                foreign = self._foreign()
                self.init_library()
                cold_archive = self.register_cold()
                dr, _env = self.dry_run("frozen", ART1)
                key = self.frozen_key(dr)
                self.s3.redirect[method] = (
                    status,
                    f"{foreign.endpoint}/{BUCKET}/{key}")
                rc, env = self.execute(
                    dr, env_extra={
                        "AWS_SESSION_TOKEN":
                            "tok-redirect-123456"})
                self.assertEqual(rc, 2, env)
                self.assertEqual(env["result"], "blocked", env)
                self.assertEqual(foreign.requests, [])
                self.assertEqual(
                    foreign.request_headers, [])
                self.assertTrue(any(
                    str(status) in r
                    and "redirect refused" in r
                    for r in env["risks"]), env)
                self.assertIn("transition_fail",
                              self.event_types())
                self.assertNotIn("remote_verify",
                                 self.event_types())
                self.assertTrue(os.path.exists(cold_archive))

    def test_head_redirect_never_proves_deletion_absence(self):
        # A HEAD redirected to a foreign 404 must not
        # fabricate absence: the deletion blocker stands.
        self.init_library()
        self.register_cold()
        dr, _env = self.dry_run("frozen", ART1)
        rc, env = self.execute(dr)
        self.assertEqual(env["result"], "completed", env)
        key = self.frozen_key(dr)
        foreign = self._foreign()   # empty: would 404
        self.s3.redirect["HEAD"] = (
            302, f"{foreign.endpoint}/{BUCKET}/{key}")
        _dr2, env = self.dry_run("delete", ART1)
        self.assertIn("frozen_remote_copy_present",
                      env["candidates"][0]["blockers"])
        self.assertEqual(foreign.requests, [])
        self.assertNotIn("tombstone", self.event_types())

    def test_provider_reflecting_credentials_never_recorded(
            self):
        # Provider error bodies are untrusted: a <Code>
        # reflecting the access key and session token is
        # dropped whole (allowlist), so neither value lands
        # in the envelope or the transition_fail journal
        # reason.
        token = "tok-reflect-123456"
        self.init_library()
        cold_archive = self.register_cold()
        dr, _env = self.dry_run("frozen", ART1)
        self.s3.error_code_override = (
            {"PUT"}, f"{ACCESS}-{token}")
        rc, env = self.execute(
            dr, env_extra={"AWS_SESSION_TOKEN": token})
        self.assertEqual(env["result"], "blocked", env)
        self.assertTrue(any("403" in r
                            for r in env["risks"]), env)
        with open(os.path.join(self.home, "journal.jsonl"),
                  encoding="utf-8") as fh:
            journal = fh.read()
        for value in (ACCESS, token, SECRET):
            self.assertNotIn(value, json.dumps(env))
            self.assertNotIn(value, journal)
        self.assertIn("transition_fail", self.event_types())
        self.assertTrue(os.path.exists(cold_archive))
        # Unit belt-and-braces: redaction itself, and an
        # allowlisted code still quoted.
        self.assertEqual(
            cli_mod._s3_redact(
                f"{ACCESS} {SECRET} {token} sig123",
                [ACCESS, SECRET, token, "sig123"]),
            "[redacted] [redacted] [redacted] [redacted]")

        class _Exc:
            def __init__(self, code):
                self._body = (
                    f"<Error><Code>{code}</Code>"
                    "</Error>").encode()

            def read(self, _n):
                return self._body

        self.assertEqual(
            cli_mod._s3_error_detail(
                _Exc("NoSuchKey"), [ACCESS]),
            " (NoSuchKey)")
        self.assertEqual(
            cli_mod._s3_error_detail(
                _Exc(f"{ACCESS}-{token}"),
                [ACCESS, token]), "")

    def test_invalid_endpoint_grammar_refused_early(self):
        saved = os.environ.get(
            "ARTIFACT_LOREKEEPER_S3_ENDPOINT")
        invalid = (
            "https:///path", "https://:9000/",
            "http://127.0.0.1:badport",
            "http://127.0.0.1:99999",
            "http://127.0.0.1:0", "http://127.0.0.1:/",
            "http://127.0.0.1:80:90",
            "https://exa mple.com",
            "https://example.com/pa th",
            "https://example.com\\path",
            "https://exam_ple.com", "https://-bad.com",
            "https://bad..com", "https://example.com/\x01",
            "https://[::1", "https://%41.example.com",
        )
        try:
            for endpoint in invalid:
                with self.subTest(endpoint=endpoint):
                    os.environ[
                        "ARTIFACT_LOREKEEPER_S3_ENDPOINT"] \
                        = endpoint
                    with self.assertRaises(
                            cli_mod.CliBlocked):
                        cli_mod._s3_descriptor(BUCKET, PREFIX)
            for endpoint in (
                    "http://127.0.0.1:9000/base",
                    "https://minio.internal:9000",
                    "https://[::1]:9000",
                    "https://s3.example.com"):
                with self.subTest(endpoint=endpoint):
                    os.environ[
                        "ARTIFACT_LOREKEEPER_S3_ENDPOINT"] \
                        = endpoint
                    desc = cli_mod._s3_descriptor(
                        BUCKET, PREFIX)
                    self.assertTrue(
                        desc["endpoint_explicit"])
        finally:
            if saved is None:
                os.environ.pop(
                    "ARTIFACT_LOREKEEPER_S3_ENDPOINT", None)
            else:
                os.environ[
                    "ARTIFACT_LOREKEEPER_S3_ENDPOINT"] = saved

    def test_invalid_port_refused_pre_consumption(self):
        self.init_library()
        self.register_cold()
        dr, _env = self.dry_run("frozen", ART1)
        bad = {"ARTIFACT_LOREKEEPER_S3_ENDPOINT":
               "http://127.0.0.1:badport"}
        rc, env = self.execute(dr, env_extra=bad)
        self.assertEqual(rc, 2, env)
        self.assertEqual(env["result"], "blocked", env)
        self.assertTrue(any("port" in r
                            for r in env["risks"]), env)
        with open(os.path.join(
                self.home, "dry-runs", dr + ".json"),
                encoding="utf-8") as fh:
            self.assertFalse(json.load(fh)["consumed"])
        self.assertEqual(self.s3.requests, [])
        # No NEW prepare (the Cold registration's prepare is
        # already journaled): refusal preceded consumption.
        self.assertEqual(
            self.event_types().count("transition_prepare"), 1)
        # Doctor names it too, without a network call.
        rc, env = self.run_cli("doctor", env_extra=bad)
        checks = {c["invariant"]: c for c in env["checks"]}
        self.assertEqual(checks["frozen_remote"]["status"],
                         "violation",
                         checks["frozen_remote"])
        self.assertEqual(self.s3.requests, [])

    def test_malformed_response_named_failure(self):
        # Garbage bytes instead of HTTP: BadStatusLine must
        # become a blocked envelope + transition_fail with
        # the source intact and no hanging lease, never a
        # traceback after consumption.
        self.init_library()
        cold_archive = self.register_cold()
        dr, _env = self.dry_run("frozen", ART1)
        garbage = GarbageServer()
        self.addCleanup(garbage.close)
        rc, env = self.execute(
            dr, env_extra={
                "ARTIFACT_LOREKEEPER_S3_ENDPOINT":
                    garbage.endpoint})
        self.assertEqual(rc, 2, env)
        self.assertEqual(env["result"], "blocked", env)
        self.assertTrue(any(
            "BadStatusLine" in r for r in env["risks"]), env)
        self.assertIn("transition_fail", self.event_types())
        self.assertNotIn("remote_verify", self.event_types())
        self.assertTrue(os.path.exists(cold_archive))
        rc, env = self.run_cli("doctor")
        checks = {c["invariant"]: c for c in env["checks"]}
        self.assertEqual(
            checks["unpaired_prepares"]["status"], "ok",
            checks["unpaired_prepares"])

    def test_truncated_bodies_named_failure(self):
        # IncompleteRead on the PUT response read and on the
        # GET read-back stream: both named failures with
        # transition_fail, source intact, no remote_verify.
        for flag in ("truncate_put_response",
                     "truncate_get_response"):
            with self.subTest(flag=flag):
                self.setUp()
                self.init_library()
                cold_archive = self.register_cold()
                dr, _env = self.dry_run("frozen", ART1)
                setattr(self.s3, flag, True)
                rc, env = self.execute(dr)
                self.assertEqual(rc, 2, env)
                self.assertEqual(env["result"], "blocked", env)
                self.assertTrue(any(
                    "truncated response body" in r
                    or "IncompleteRead" in r
                    for r in env["risks"]), env)
                self.assertIn("transition_fail",
                              self.event_types())
                self.assertNotIn("remote_verify",
                                 self.event_types())
                self.assertTrue(os.path.exists(cold_archive))
        # Unit: the GET hash wrapper names bucket/key.
        desc = {"kind": "s3", "bucket": BUCKET,
                "prefix": PREFIX, "region": REGION,
                "endpoint": self.s3.endpoint,
                "endpoint_explicit": True}

        class _Truncated:
            def read(self, _n):
                raise http.client.IncompleteRead(b"partial")

            def close(self):
                pass

        original = cli_mod._s3_open
        cli_mod._s3_open = lambda *a, **k: _Truncated()
        try:
            with self.assertRaises(ValueError) as ctx:
                cli_mod._s3_get_hash(
                    desc, f"{PREFIX}/x.tar.xz", 60)
            self.assertIn(BUCKET, str(ctx.exception))
            self.assertIn("IncompleteRead",
                          str(ctx.exception))
        finally:
            cli_mod._s3_open = original

    def test_invalid_s3_target_grammar_blocked(self):
        for target in ("s3://Bad_Bucket/prefix",
                       "s3://bucket/../escape",
                       "s3://bucket/prefix?query=1",
                       "https://example.com/bucket"):
            with self.subTest(target=target):
                self.setUp()
                self.init_library(target=target)
                self.register_cold()
                rc, env = self.run_cli(
                    "dry-run", "create", "--action", "frozen",
                    ART1)
                self.assertEqual(rc, 2)
                self.assertEqual(env["result"], "blocked",
                                 env)


if __name__ == "__main__":
    unittest.main()
