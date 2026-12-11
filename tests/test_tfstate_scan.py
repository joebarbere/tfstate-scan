"""End-to-end tests: a fake HCP Terraform API, planted fake secrets, and a
real (stock) trufflehog binary. Set TRUFFLEHOG to its path if it is not on
PATH; the tests that need it are skipped otherwise.

    python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import io
import json
import os
import random
import secrets
import shutil
import string
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.parse
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import tfstate_scan  # noqa: E402

TRUFFLEHOG = shutil.which(os.environ.get("TRUFFLEHOG", "trufflehog"))
TOKEN = "test-token"


def aws_pair() -> tuple[str, str]:
    return ("AKIA" + "".join(random.choices(string.ascii_uppercase + "234567", k=16)),
            "".join(random.choices(string.ascii_letters + string.digits + "+/", k=40)))


def gh_token() -> str:
    return "ghp_" + "".join(random.choices(string.ascii_letters + string.digits, k=36))


def private_key() -> str:
    return subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"],
                          check=True, capture_output=True, text=True).stdout


def key_slice(pem: str) -> str:
    return next(l for l in pem.splitlines() if l and "-----" not in l)[16:56]


def state(serial: int, attrs: list[dict]) -> bytes:
    return json.dumps({"version": 4, "serial": serial, "lineage": "l", "outputs": {},
                       "resources": [{"mode": "managed", "type": "t", "name": f"r{i}",
                                      "instances": [{"attributes": a}]} for i, a in enumerate(attrs)]},
                      indent=2).encode()


class Recorder(BaseHTTPRequestHandler):
    """A server that records whether it was sent a token."""
    seen: list = []

    def log_message(self, *a):
        pass

    def do_GET(self):
        type(self).seen.append((self.path, self.headers.get("Authorization")))
        body = type(self).blob
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class FakeTFC(BaseHTTPRequestHandler):
    # org -> workspace name -> {"id", "versions": [(serial, bytes)], "vars": [..]}
    orgs: dict = {}
    varsets: dict = {}          # org -> [(name, [vars])]
    foreign_url: str = ""       # where download URLs point, if set
    redirect_to: str = ""       # if set, downloads redirect here
    scheme: str = "http"

    def log_message(self, *a):
        pass

    def reply(self, code, body=None):
        data = json.dumps(body).encode() if body is not None else b""
        self.send_response(code)
        self.send_header("Content-Type", "application/vnd.api+json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def page(self, items, q):
        size = int(q.get("page[size]", ["100"])[0])
        num = int(q.get("page[number]", ["1"])[0])
        chunk = items[(num - 1) * size: num * size]
        nxt = num + 1 if num * size < len(items) else None
        return {"data": chunk, "meta": {"pagination": {"current-page": num, "next-page": nxt}}}

    def sv(self, org, ws, serial):
        base = f"{type(self).scheme}://{self.headers['Host']}"
        url = (f"{type(self).foreign_url}/blob/{org}/{ws}/{serial}" if type(self).foreign_url
               else f"{base}/_blob/{org}/{ws}/{serial}")
        return {"id": f"sv-{ws}-{serial}", "type": "state-versions",
                "attributes": {"serial": serial, "hosted-state-download-url": url,
                               "created-at": "2026-12-01T00:00:00Z"}}

    def do_GET(self):
        cls = type(self)
        u = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(u.query)
        p = [x for x in u.path.split("/") if x]
        if self.headers.get("Authorization") != f"Bearer {TOKEN}":
            return self.reply(401, {"errors": [{"status": "401"}]})
        if p[:1] == ["_blob"]:
            if cls.redirect_to:
                self.send_response(302)
                self.send_header("Location", f"{cls.redirect_to}/blob/{'/'.join(p[1:])}")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            org, ws, serial = p[1], p[2], int(p[3])
            body = dict(cls.orgs[org][ws]["versions"])[serial]
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            return self.wfile.write(body)
        p = p[2:]
        match p:
            case ["organizations"]:
                return self.reply(200, self.page([{"id": o, "type": "organizations"} for o in cls.orgs], q))
            case ["organizations", org, "workspaces"] if org in cls.orgs:
                return self.reply(200, self.page([{"id": w["id"], "type": "workspaces",
                                                   "attributes": {"name": n}}
                                                  for n, w in cls.orgs[org].items()], q))
            case ["workspaces", wid, "current-state-version"]:
                for org, wss in cls.orgs.items():
                    for n, w in wss.items():
                        if w["id"] == wid:
                            if not w["versions"]:
                                return self.reply(404)
                            return self.reply(200, {"data": self.sv(org, n, w["versions"][-1][0])})
            case ["state-versions"]:
                org = q["filter[organization][name]"][0]
                n = q["filter[workspace][name]"][0]
                vs = [self.sv(org, n, s) for s, _ in reversed(cls.orgs[org][n]["versions"])]
                return self.reply(200, self.page(vs, q))
            case ["workspaces", wid, "vars"]:
                for wss in cls.orgs.values():
                    for w in wss.values():
                        if w["id"] == wid:
                            return self.reply(200, self.page(w.get("vars", []), q))
            case ["organizations", org, "varsets"]:
                return self.reply(200, self.page([{"id": f"varset-{i}", "type": "varsets",
                                                   "attributes": {"name": name}}
                                                  for i, (name, _) in enumerate(cls.varsets.get(org, []))], q))
            case ["varsets", vid, "relationships", "vars"]:
                for vss in cls.varsets.values():
                    for i, (_, vs) in enumerate(vss):
                        if f"varset-{i}" == vid:
                            return self.reply(200, self.page(vs, q))
        return self.reply(404)


def var(key, value, sensitive=False):
    return {"type": "vars", "attributes": {"key": key, "value": None if sensitive else value,
                                           "sensitive": sensitive, "category": "env"}}


def serve(handler):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


def run_cli(*argv, env=None) -> tuple[int, list[dict], str]:
    out, err = io.StringIO(), io.StringIO()
    old = dict(os.environ)
    os.environ.update(env or {})
    try:
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = tfstate_scan.main(list(argv))
            except SystemExit as e:
                code = e.code
    finally:
        os.environ.clear()
        os.environ.update(old)
    findings = [json.loads(l) for l in out.getvalue().splitlines() if l.startswith("{")]
    return code, findings, err.getvalue()


def raws(findings) -> str:
    return "\n".join(f.get("Raw", "") + "\n" + f.get("RawV2", "") for f in findings)


@unittest.skipUnless(TRUFFLEHOG, "trufflehog not found; set TRUFFLEHOG")
class RemoteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.aws_id, cls.aws_secret = aws_pair()
        cls.key = private_key()
        cls.gh_ws, cls.gh_sens, cls.gh_vs = gh_token(), gh_token(), gh_token()
        FakeTFC.orgs = {
            "acme": {
                "prod-net": {"id": "ws-1", "versions": [
                    (1, state(1, [{"id": cls.aws_id, "secret": cls.aws_secret}, {"private_key_pem": cls.key}])),
                    (2, state(2, [{"private_key_pem": cls.key}])),
                ], "vars": [var("GITHUB_TOKEN", cls.gh_ws), var("HIDDEN", cls.gh_sens, sensitive=True)]},
                "dev-empty": {"id": "ws-2", "versions": []},
            },
        }
        FakeTFC.varsets = {"acme": [("shared", [var("SHARED_TOKEN", cls.gh_vs)])]}
        cls.srv, cls.url = serve(FakeTFC)

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def setUp(self):
        FakeTFC.foreign_url = FakeTFC.redirect_to = ""

    def scan(self, *extra):
        return run_cli("remote", "--endpoint", self.url, "--trufflehog", TRUFFLEHOG,
                       "--json", "--no-verification", *extra, env={"TFE_TOKEN": TOKEN})

    def test_current_version_only(self):
        code, f, err = self.scan()
        self.assertEqual(code, 0, err)
        r = raws(f)
        self.assertIn(key_slice(self.key), r)
        self.assertNotIn(self.aws_id, r)
        hit = next(x for x in f if key_slice(self.key) in x["Raw"])
        self.assertEqual(hit["tfstate"]["workspace"], "prod-net")
        self.assertEqual(hit["tfstate"]["serial"], 2)
        self.assertIn("serial 2", hit["SourceMetadata"]["Data"]["Filesystem"]["file"])

    def test_all_versions(self):
        code, f, err = self.scan("--all-versions")
        self.assertEqual(code, 0, err)
        hit = [x for x in f if self.aws_id in x["Raw"]]
        self.assertTrue(hit, err)
        self.assertEqual(hit[0]["tfstate"]["serial"], 1)

    def test_variables(self):
        code, f, err = self.scan("--variables")
        r = raws(f)
        self.assertIn(self.gh_ws, r)
        self.assertIn(self.gh_vs, r)
        self.assertNotIn(self.gh_sens, r)
        kinds = {x["tfstate"]["kind"] for x in f}
        self.assertTrue({"workspace variables", "variable set"} <= kinds, kinds)

    def test_workspace_filter(self):
        code, f, err = self.scan("--workspace", "dev-*")
        self.assertEqual(f, [])
        self.assertIn("1 of 2 workspaces", err)

    def test_fail_exit_code(self):
        code, f, err = self.scan("--fail")
        self.assertEqual(code, 183)

    def test_files_are_removed(self):
        before = set(Path(os.environ.get("XDG_RUNTIME_DIR") or tempfile.gettempdir()).glob("tfstate-scan-*"))
        self.scan()
        after = set(Path(os.environ.get("XDG_RUNTIME_DIR") or tempfile.gettempdir()).glob("tfstate-scan-*"))
        self.assertEqual(after - before, set())

    def test_token_not_sent_to_foreign_download_host(self):
        Recorder.seen, Recorder.blob = [], state(9, [{"private_key_pem": self.key}])
        rec, rec_url = serve(Recorder)
        try:
            FakeTFC.foreign_url = rec_url
            code, f, err = self.scan()
        finally:
            rec.shutdown()
            rec.server_close()
        self.assertTrue(Recorder.seen, err)
        self.assertTrue(all(auth is None for _, auth in Recorder.seen), Recorder.seen)
        self.assertIn(key_slice(self.key), raws(f))

    def test_token_dropped_on_redirect_to_foreign_host(self):
        Recorder.seen, Recorder.blob = [], state(9, [{"private_key_pem": self.key}])
        rec, rec_url = serve(Recorder)
        try:
            FakeTFC.redirect_to = rec_url
            code, f, err = self.scan()
        finally:
            rec.shutdown()
            rec.server_close()
        self.assertTrue(Recorder.seen, err)
        self.assertTrue(all(auth is None for _, auth in Recorder.seen), Recorder.seen)

    def test_missing_token(self):
        code, _, err = run_cli("remote", "--endpoint", self.url, "--trufflehog", TRUFFLEHOG,
                               env={"TFE_TOKEN": "", "TF_CLI_CONFIG_DIR": "/nonexistent"})
        self.assertEqual(code, 2)
        self.assertIn("no API token", err)


class UnitTests(unittest.TestCase):
    def test_refuses_plain_http(self):
        with self.assertRaises(SystemExit):
            tfstate_scan.Client("http://tfe.example.com", "t")
        tfstate_scan.Client("http://localhost:8080", "t")

    def test_trusted_hosts(self):
        c = tfstate_scan.Client("https://app.terraform.io", "t")
        self.assertTrue(c.trusted("https://app.terraform.io/api/v2/x"))
        self.assertTrue(c.trusted("https://APP.terraform.io:443/x"))
        self.assertTrue(c.trusted("https://archivist.terraform.io/v1/object/x"))
        self.assertFalse(c.trusted("http://archivist.terraform.io/x"))
        self.assertFalse(c.trusted("https://app.terraform.io.evil.example/x"))
        self.assertFalse(c.trusted("https://app.terraform.io:8443/x"))
        t = tfstate_scan.Client("https://tfe.example.com", "t")
        self.assertFalse(t.trusted("https://archivist.terraform.io/x"))

    def test_terraform_env_token(self):
        os.environ["TF_TOKEN_tfe_my__corp_example_com"] = "x"
        try:
            self.assertEqual(tfstate_scan.terraform_env_token("tfe.my-corp.example.com"), "x")
        finally:
            del os.environ["TF_TOKEN_tfe_my__corp_example_com"]


@unittest.skipUnless(TRUFFLEHOG, "trufflehog not found; set TRUFFLEHOG")
class LocalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.key = private_key()
        self.tok = {n: gh_token() for n in ("backup", "errored", "wsstate", "tfvars", "provider", "pulled")}
        root = self.tmp / "infra" / "net"
        (root / ".terraform" / "providers" / "x").mkdir(parents=True)
        (root / "terraform.tfstate.d" / "staging").mkdir(parents=True)
        (root / "main.tf").write_text('terraform {}\n')
        (root / "terraform.tfstate").write_bytes(state(5, [{"private_key_pem": self.key}]))
        (root / "terraform.tfstate.backup").write_bytes(state(3, [{"token": self.tok["backup"]}]))
        (root / "errored.tfstate").write_bytes(state(4, [{"token": self.tok["errored"]}]))
        (root / "terraform.tfstate.d" / "staging" / "terraform.tfstate").write_bytes(
            state(1, [{"token": self.tok["wsstate"]}]))
        (root / "prod.auto.tfvars").write_text(f'github_token = "{self.tok["tfvars"]}"\n')
        (root / ".terraform" / "providers" / "x" / "fixture.tfstate").write_bytes(
            state(1, [{"token": self.tok["provider"]}]))
        (root / ".terraform" / "terraform.tfstate").write_text(json.dumps(
            {"backend": {"type": "s3", "config": {"private_key": self.key}}}))
        self.root = root

    def scan(self, *extra, env=None):
        return run_cli("local", str(self.tmp / "infra"), "--trufflehog", TRUFFLEHOG,
                       "--json", "--no-verification", *extra, env=env)

    def test_finds_state_files_on_disk(self):
        code, f, err = self.scan()
        self.assertEqual(code, 0, err)
        r = raws(f)
        for n in ("backup", "errored", "wsstate", "tfvars"):
            self.assertIn(self.tok[n], r, n)
        self.assertNotIn(self.tok["provider"], r)
        self.assertIn(key_slice(self.key), r)
        kinds = {x["tfstate"]["kind"] for x in f}
        self.assertIn("backend config cache", kinds)
        self.assertIn("errored state (failed upload)", kinds)

    def test_pull(self):
        fake = self.tmp / "terraform"
        payload = state(7, [{"token": self.tok["pulled"]}]).decode()
        fake.write_text(f"#!/bin/sh\ncat <<'EOF'\n{payload}\nEOF\n")
        fake.chmod(0o755)
        code, f, err = self.scan("--pull", "--terraform", str(fake))
        self.assertEqual(code, 0, err)
        hit = [x for x in f if self.tok["pulled"] in x["Raw"]]
        self.assertTrue(hit, err)
        self.assertEqual(hit[0]["tfstate"]["root_module"], str(self.root))

    def test_text_report(self):
        code, _, err = run_cli("local", str(self.tmp / "infra"), "--trufflehog", TRUFFLEHOG,
                               "--no-verification")
        self.assertEqual(code, 0, err)

    def test_pull_failure_is_reported(self):
        fake = self.tmp / "terraform"
        fake.write_text("#!/bin/sh\necho 'Error: Failed to get existing workspaces' >&2\nexit 1\n")
        fake.chmod(0o755)
        code, f, err = self.scan("--pull", "--terraform", str(fake))
        self.assertEqual(code, 1)
        self.assertIn("state pull failed", err)
        self.assertIn(self.tok["backup"], raws(f))      # the rest still scanned


if __name__ == "__main__":
    unittest.main()
