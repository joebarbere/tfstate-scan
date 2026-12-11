#!/usr/bin/env python3
"""tfstate-scan: find secrets in Terraform state with stock TruffleHog.

Terraform state stores every resource attribute in plain text, including
ones marked sensitive: generated passwords, private keys, access keys,
connection strings. This wrapper collects state and hands it to an unmodified
`trufflehog filesystem` scan, then tells you which workspace, state version
or file each finding came from.

Two modes:

  remote   Download state from HCP Terraform (Terraform Cloud) or Terraform
           Enterprise through the API: every organization the token can see,
           or the ones you name; the current state version of each workspace,
           or every version with --all-versions; optionally the non-sensitive
           workspace variables and variable sets with --variables.

  local    Scan state that is already on disk: local backends, *.tfstate.backup
           files, errored.tfstate left by failed uploads, workspace states under
           terraform.tfstate.d, the backend config cached in .terraform, and
           *.tfvars. With --pull it also runs `terraform state pull` in each
           initialized root module, which works for any backend (S3, GCS,
           azurerm, Consul, ...).

Examples

  export TFE_TOKEN=...                       # or `terraform login`
  tfstate-scan remote --org my-org
  tfstate-scan remote --org my-org --workspace 'prod-*' --all-versions
  tfstate-scan local ~/src/infra --pull
  tfstate-scan local . -- --only-verified    # args after -- go to trufflehog

The token comes from TFE_TOKEN, TF_TOKEN_<host> (Terraform's own variable),
or ~/.terraform.d/credentials.tfrc.json; it is never taken on the command
line. It is sent only to the API host (and, for HCP Terraform, its state
storage host), never across a redirect to anywhere else, and never over
plain HTTP except to localhost.

Downloaded state is written to a private temporary directory (on tmpfs when
$XDG_RUNTIME_DIR is set) and deleted when the scan ends, unless --keep-dir.

Exit status: 0 no findings, 183 findings (with --fail), 1 errors, 2 usage.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

__version__ = "0.1.0"

DEFAULT_ENDPOINT = "https://app.terraform.io"
JSONAPI = "application/vnd.api+json"
MAX_STATE_BYTES = 512 << 20
PAGE_SIZE = 100

# For HCP Terraform, state downloads are served from a separate host.
STATE_HOSTS = {"app.terraform.io": {"archivist.terraform.io"}}

LOCAL_PATTERNS = ("*.tfstate", "*.tfstate.backup", "errored.tfstate",
                  "*.tfvars", "*.tfvars.json")
SKIP_DIRS = {".git", "node_modules", ".terragrunt-cache"}


def die(msg: str, code: int = 1) -> "NoReturn":  # noqa: F821
    print(f"tfstate-scan: {msg}", file=sys.stderr)
    sys.exit(code)


def warn(msg: str) -> None:
    print(f"tfstate-scan: {msg}", file=sys.stderr)


# ------------------------------------------------------------------ token ---

def terraform_env_token(host: str) -> str | None:
    # Terraform's convention: dots become underscores, hyphens become "__".
    name = "TF_TOKEN_" + host.replace("-", "__").replace(".", "_")
    return os.environ.get(name)


def find_token(host: str) -> str | None:
    if tok := os.environ.get("TFE_TOKEN"):
        return tok
    if tok := terraform_env_token(host):
        return tok
    cred = Path(os.environ.get("TF_CLI_CONFIG_DIR", Path.home() / ".terraform.d")) / "credentials.tfrc.json"
    try:
        return json.loads(cred.read_text())["credentials"][host]["token"]
    except (OSError, KeyError, ValueError, TypeError):
        return None


# -------------------------------------------------------------------- API ---

def canonical(url: str) -> tuple[str, str]:
    u = urllib.parse.urlsplit(url)
    host = (u.hostname or "").lower()
    port = u.port
    if port and not ((u.scheme == "https" and port == 443) or (u.scheme == "http" and port == 80)):
        host = f"{host}:{port}"
    return u.scheme, host


def is_loopback(url: str) -> bool:
    return (urllib.parse.urlsplit(url).hostname or "") in ("localhost", "127.0.0.1", "::1")


class APIError(Exception):
    pass


class GuardedRedirects(urllib.request.HTTPRedirectHandler):
    """Follow redirects, but drop the token when leaving trusted hosts and
    refuse any HTTPS-to-HTTP downgrade."""

    def __init__(self, trusted):
        self.trusted = trusted

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if req.full_url.startswith("https:") and not newurl.startswith("https:"):
            raise APIError(f"refused a redirect from https to {urllib.parse.urlsplit(newurl).scheme}")
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and not self.trusted(newurl):
            new.remove_header("Authorization")
        return new


class Client:
    def __init__(self, endpoint: str, token: str):
        scheme, host = canonical(endpoint)
        if scheme != "https" and not (scheme == "http" and is_loopback(endpoint)):
            die(f"refusing non-HTTPS endpoint {endpoint}", 2)
        self.endpoint = endpoint.rstrip("/")
        self.scheme, self.host = scheme, host
        self.token = token
        self.opener = urllib.request.build_opener(GuardedRedirects(self.trusted))

    def trusted(self, url: str) -> bool:
        scheme, host = canonical(url)
        return scheme == self.scheme and (host == self.host or host in STATE_HOSTS.get(self.host, ()))

    def _open(self, url: str, accept: str):
        headers = {"Accept": accept, "User-Agent": f"tfstate-scan/{__version__}"}
        if self.trusted(url):
            headers["Authorization"] = f"Bearer {self.token}"
        req = urllib.request.Request(url, headers=headers)
        try:
            return self.opener.open(req, timeout=120)
        except urllib.error.HTTPError as e:
            raise APIError(f"GET {url} -> HTTP {e.code}") from None
        except urllib.error.URLError as e:
            raise APIError(f"GET {url}: {e.reason}") from None

    def get(self, path: str, **query) -> dict:
        url = f"{self.endpoint}/api/v2{path}"
        if query:
            url += "?" + urllib.parse.urlencode(query)
        with self._open(url, JSONAPI) as resp:
            return json.load(resp)

    def pages(self, path: str, **query):
        page = 1
        while page:
            doc = self.get(path, **{"page[size]": PAGE_SIZE, "page[number]": page}, **query)
            yield from doc.get("data") or []
            page = ((doc.get("meta") or {}).get("pagination") or {}).get("next-page")

    def download(self, url: str, dest: Path) -> int:
        if urllib.parse.urlsplit(url).scheme not in ("http", "https"):
            raise APIError(f"refusing state URL with scheme {urllib.parse.urlsplit(url).scheme!r}")
        with self._open(url, "application/json") as resp:
            size = int(resp.headers.get("Content-Length") or 0)
            if size > MAX_STATE_BYTES:
                raise APIError(f"state is {size} bytes, over the {MAX_STATE_BYTES} byte limit")
            n = 0
            with open(dest, "wb") as f:
                while chunk := resp.read(1 << 20):
                    n += len(chunk)
                    if n > MAX_STATE_BYTES:
                        raise APIError(f"state is over the {MAX_STATE_BYTES} byte limit")
                    f.write(chunk)
            return n


# ------------------------------------------------------------- collection ---

@dataclass
class Collected:
    root: Path
    origin: dict[str, dict] = field(default_factory=dict)   # file path -> metadata
    errors: list[str] = field(default_factory=list)

    def add(self, path: Path, **meta) -> None:
        self.origin[str(path)] = meta


def safe(name: str) -> str:
    return "".join(c if c.isalnum() or c in "-_." else "_" for c in name) or "_"


def collect_remote(args, client: Client, out: Collected) -> None:
    orgs = args.org or [o["id"] for o in client.pages("/organizations")]
    if not orgs:
        die("the token cannot see any organizations")
    for org in orgs:
        try:
            workspaces = list(client.pages(f"/organizations/{org}/workspaces"))
        except APIError as e:
            out.errors.append(f"{org}: listing workspaces: {e}")
            continue
        picked = [w for w in workspaces
                  if not args.workspace or any(fnmatch.fnmatchcase(w["attributes"]["name"], g)
                                               for g in args.workspace)]
        print(f"  {org}: {len(picked)} of {len(workspaces)} workspaces", file=sys.stderr)
        for ws in picked:
            collect_workspace(args, client, org, ws, out)
        if args.variables:
            collect_varsets(client, org, out)


def collect_workspace(args, client: Client, org: str, ws: dict, out: Collected) -> None:
    name = ws["attributes"]["name"]
    d = out.root / safe(org) / safe(name)
    d.mkdir(parents=True, exist_ok=True)
    try:
        if args.all_versions:
            versions = []
            for v in client.pages("/state-versions", **{
                    "filter[workspace][name]": name, "filter[organization][name]": org}):
                versions.append(v)
                if args.max_versions and len(versions) >= args.max_versions:
                    break
        else:
            try:
                versions = [client.get(f"/workspaces/{ws['id']}/current-state-version")["data"]]
            except APIError as e:
                if "HTTP 404" in str(e):
                    versions = []          # no state yet
                else:
                    raise
    except APIError as e:
        out.errors.append(f"{org}/{name}: listing state versions: {e}")
        versions = []

    for v in versions:
        a = v.get("attributes") or {}
        url = a.get("hosted-state-download-url")
        if not url:
            continue
        dest = d / f"state-{a.get('serial', 'x')}-{safe(v['id'])}.json"
        try:
            client.download(url, dest)
        except (APIError, OSError) as e:
            out.errors.append(f"{org}/{name} {v['id']}: {e}")
            continue
        out.add(dest, kind="state", organization=org, workspace=name, state_version=v["id"],
                serial=a.get("serial"), created_at=a.get("created-at"))

    if args.variables:
        try:
            dump_vars(client.pages(f"/workspaces/{ws['id']}/vars"), d / "variables.txt", out,
                      kind="workspace variables", organization=org, workspace=name)
        except APIError as e:
            out.errors.append(f"{org}/{name}: variables: {e}")


def collect_varsets(client: Client, org: str, out: Collected) -> None:
    d = out.root / safe(org) / "_varsets"
    d.mkdir(parents=True, exist_ok=True)
    try:
        for vs in client.pages(f"/organizations/{org}/varsets"):
            vname = vs["attributes"]["name"]
            dump_vars(client.pages(f"/varsets/{vs['id']}/relationships/vars"),
                      d / f"{safe(vname)}-{safe(vs['id'])}.txt", out,
                      kind="variable set", organization=org, varset=vname)
    except APIError as e:
        out.errors.append(f"{org}: variable sets: {e}")


def dump_vars(items, dest: Path, out: Collected, **meta) -> None:
    # The API never returns values of sensitive variables; only the rest can
    # be scanned. One KEY=value per line keeps line numbers meaningful.
    lines = []
    for v in items:
        a = v.get("attributes") or {}
        if not a.get("sensitive") and a.get("value") is not None:
            lines.append(f"{a.get('key')}={a.get('value')}")
    if lines:
        dest.write_text("\n".join(lines) + "\n")
        out.add(dest, **meta)


def collect_local(args, out: Collected) -> list[Path]:
    paths: list[Path] = []
    roots: set[Path] = set()
    for p in map(Path, args.paths):
        if p.is_file():
            paths.append(p)
            continue
        if not p.is_dir():
            out.errors.append(f"{p}: no such file or directory")
            continue
        for dirpath, dirnames, filenames in os.walk(p):
            here = Path(dirpath)
            in_dot_terraform = here.name == ".terraform"
            dirnames[:] = [n for n in dirnames if keep_dir(here, n)]
            for f in filenames:
                fp = here / f
                if in_dot_terraform:
                    if f == "terraform.tfstate":
                        paths.append(fp)                    # cached backend config
                elif any(fnmatch.fnmatch(f, pat) for pat in LOCAL_PATTERNS):
                    paths.append(fp)
            if is_root_module(here):
                roots.add(here)
    for fp in paths:
        out.add(fp, kind=describe_local(fp), file=str(fp))

    if args.pull:
        pull_dir = out.root / "pulled"
        pull_dir.mkdir(parents=True, exist_ok=True)
        tf = shutil.which(args.terraform) or die(f"{args.terraform} not found (needed for --pull)", 2)
        for root in sorted(roots):
            dest = pull_dir / (safe(str(root.resolve()).strip("/")) + ".tfstate")
            try:
                r = subprocess.run([tf, f"-chdir={root}", "state", "pull"], capture_output=True,
                                   timeout=args.pull_timeout, stdin=subprocess.DEVNULL,
                                   env={**os.environ, "TF_IN_AUTOMATION": "1", "TF_INPUT": "0"})
            except subprocess.TimeoutExpired:
                out.errors.append(f"{root}: terraform state pull timed out after {args.pull_timeout}s")
                continue
            if r.returncode != 0:
                msg = r.stderr.decode(errors="replace").strip().splitlines()
                out.errors.append(f"{root}: terraform state pull failed: {msg[-1] if msg else r.returncode}")
                continue
            if not r.stdout.strip():
                continue                                    # no state yet
            dest.write_bytes(r.stdout)
            out.add(dest, kind="pulled state", root_module=str(root))
        print(f"  pulled state from {sum(1 for m in out.origin.values() if m['kind'] == 'pulled state')}"
              f" of {len(roots)} initialized root modules", file=sys.stderr)
    return paths


def is_root_module(d: Path) -> bool:
    """Has Terraform code and has been initialized or applied. A config with
    only a local backend and no providers leaves no .terraform directory."""
    if not any(d.glob("*.tf")):
        return False
    return any((d / n).exists() for n in (".terraform", ".terraform.lock.hcl", "terraform.tfstate"))


def keep_dir(parent: Path, name: str) -> bool:
    if name in SKIP_DIRS:
        return False
    if parent.name == ".terraform":
        return False                    # providers/, modules/: code, not state
    return True


def describe_local(fp: Path) -> str:
    n = fp.name
    if fp.parent.name == ".terraform":
        return "backend config cache"
    if n == "errored.tfstate":
        return "errored state (failed upload)"
    if n.endswith(".tfstate.backup"):
        return "state backup"
    if "terraform.tfstate.d" in fp.parts:
        return "workspace state"
    if n.endswith(".tfstate"):
        return "state file"
    return "variables file"


# ------------------------------------------------------------------- scan ---

def run_trufflehog(args, targets: list[str]) -> list[dict]:
    th = shutil.which(args.trufflehog) or die(f"{args.trufflehog} not found; install TruffleHog "
                                              "or pass --trufflehog PATH", 2)
    cmd = [th, "filesystem", *targets, "--json", "--no-update"]
    if args.no_verification:
        cmd.append("--no-verification")
    if args.only_verified:
        cmd.append("--results=verified")
    cmd += args.trufflehog_args
    r = subprocess.run(cmd, capture_output=True, text=True)
    findings = []
    for line in r.stdout.splitlines():
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if "DetectorName" in obj:
            findings.append(obj)
    if r.returncode not in (0, 183):
        tail = "\n".join(r.stderr.strip().splitlines()[-5:])
        die(f"trufflehog exited with {r.returncode}:\n{tail}")
    return findings


def source_file(f: dict) -> tuple[str, int | None]:
    fs = ((f.get("SourceMetadata") or {}).get("Data") or {}).get("Filesystem") or {}
    return fs.get("file", ""), fs.get("line")


def where(meta: dict) -> str:
    k = meta.get("kind")
    if k == "state":
        return f"{meta['organization']}/{meta['workspace']} serial {meta['serial']} ({meta['state_version']})"
    if k == "workspace variables":
        return f"{meta['organization']}/{meta['workspace']} variables"
    if k == "variable set":
        return f"{meta['organization']} variable set {meta['varset']!r}"
    if k == "pulled state":
        return f"{meta['root_module']} (terraform state pull)"
    return f"{meta.get('file')} [{k}]"


def redact(raw: str) -> str:
    raw = raw.strip().replace("\n", " ")
    if len(raw) <= 8:
        return "*" * len(raw)
    return raw[:4] + "…" + raw[-4:] if len(raw) < 60 else raw[:12] + "…"


def report(findings: list[dict], collected: Collected, as_json: bool, keep: bool) -> None:
    def meta_for(path: str) -> dict:
        if path in collected.origin:
            return collected.origin[path]
        rp = str(Path(path).resolve())
        for k, m in collected.origin.items():
            if str(Path(k).resolve()) == rp:
                return m
        return {"kind": "file", "file": path}

    if as_json:
        for f in findings:
            path, _ = source_file(f)
            m = dict(meta_for(path))
            if not keep and m.get("kind") in ("state", "workspace variables", "variable set", "pulled state"):
                # The temporary file is gone after the scan; name the origin instead.
                f = {**f, "SourceMetadata": {"Data": {"Filesystem": {"file": where(m), "line": source_file(f)[1]}}}}
            print(json.dumps({**f, "tfstate": m}))
        return

    if not findings:
        print("No secrets found.")
        return
    rows = []
    for f in findings:
        path, line = source_file(f)
        status = "verified" if f.get("Verified") else ("unknown" if f.get("VerificationError") else "unverified")
        rows.append((status, f.get("DetectorName", "?"), where(meta_for(path)),
                     str(line or ""), redact(f.get("Raw", ""))))
    rows.sort(key=lambda r: ({"verified": 0, "unknown": 1}.get(r[0], 2), r[2], r[1]))
    headers = ("STATUS", "DETECTOR", "WHERE", "LINE", "SECRET")
    widths = [max(len(h), *(len(r[i]) for r in rows)) for i, h in enumerate(headers)]
    widths[2] = min(widths[2], 70)
    fmt = "  ".join(f"{{:<{w}}}" for w in widths)
    print(fmt.format(*headers))
    for r in rows:
        print(fmt.format(*(c if i != 2 or len(c) <= 70 else "…" + c[-69:] for i, c in enumerate(r))))
    n_ver = sum(1 for r in rows if r[0] == "verified")
    print(f"\n{len(rows)} finding(s), {n_ver} verified. Rotate secrets first; deleting state does "
          "not remove them from older state versions or backups.")


# ------------------------------------------------------------------- main ---

def private_tmpdir() -> Path:
    base = os.environ.get("XDG_RUNTIME_DIR")
    return Path(tempfile.mkdtemp(prefix="tfstate-scan-", dir=base if base and os.path.isdir(base) else None))


def parse_args(argv: list[str]):
    extra: list[str] = []
    if "--" in argv:
        i = argv.index("--")
        argv, extra = argv[:i], argv[i + 1:]

    p = argparse.ArgumentParser(prog="tfstate-scan", description=__doc__.split("\n\n")[0],
                                formatter_class=argparse.RawDescriptionHelpFormatter,
                                epilog="Arguments after -- are passed to trufflehog unchanged.")
    p.add_argument("--version", action="version", version=__version__)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--trufflehog", default=os.environ.get("TRUFFLEHOG", "trufflehog"),
                        help="trufflehog binary (default: from PATH)")
    common.add_argument("--json", action="store_true", help="JSON lines: trufflehog's output plus a "
                        "'tfstate' object saying where each finding came from")
    common.add_argument("--no-verification", action="store_true",
                        help="don't verify findings (no network calls to the services they belong to)")
    common.add_argument("--only-verified", action="store_true", help="report only verified findings")
    common.add_argument("--fail", action="store_true", help="exit 183 if anything is found")
    common.add_argument("--keep-dir", action="store_true",
                        help="keep the downloaded files and print where they are")
    sub = p.add_subparsers(dest="mode", required=True)

    r = sub.add_parser("remote", parents=[common], help="scan HCP Terraform / Terraform Enterprise")
    r.add_argument("--endpoint", default=os.environ.get("TFE_ADDRESS", DEFAULT_ENDPOINT),
                   help=f"API endpoint (default: $TFE_ADDRESS or {DEFAULT_ENDPOINT})")
    r.add_argument("--org", action="append", help="organization (repeatable; default: all visible)")
    r.add_argument("--workspace", action="append", metavar="GLOB",
                   help="only workspaces matching this name pattern (repeatable)")
    r.add_argument("--all-versions", action="store_true",
                   help="scan every state version, not only the current one")
    r.add_argument("--max-versions", type=int, default=0, metavar="N",
                   help="with --all-versions, at most N newest versions per workspace")
    r.add_argument("--variables", action="store_true",
                   help="also scan non-sensitive workspace variables and variable sets")

    lo = sub.add_parser("local", parents=[common], help="scan state files on disk")
    lo.add_argument("paths", nargs="+", help="files or directories to search")
    lo.add_argument("--pull", action="store_true",
                    help="also run `terraform state pull` in each initialized root module")
    lo.add_argument("--terraform", default="terraform", help="terraform binary for --pull")
    lo.add_argument("--pull-timeout", type=int, default=120, metavar="SECONDS")

    args = p.parse_args(argv)
    args.trufflehog_args = extra
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    collected = Collected(private_tmpdir())
    os.chmod(collected.root, 0o700)
    try:
        if args.mode == "remote":
            _, host = canonical(args.endpoint)
            token = find_token(host) or die(
                f"no API token for {host}: set TFE_TOKEN or run `terraform login {host}`", 2)
            collect_remote(args, Client(args.endpoint, token), collected)
            targets = [str(collected.root)] if collected.origin else []
        else:
            local = collect_local(args, collected)
            targets = [str(p) for p in local]
            if any(m["kind"] == "pulled state" for m in collected.origin.values()):
                targets.append(str(collected.root))

        for e in collected.errors:
            warn(e)
        if not targets:
            print("Nothing to scan.", file=sys.stderr)
            return 1 if collected.errors else 0
        print(f"  scanning {len(collected.origin)} file(s) with trufflehog", file=sys.stderr)
        findings = run_trufflehog(args, targets)
        report(findings, collected, args.json, args.keep_dir)
        if args.keep_dir:
            print(f"  downloaded files kept in {collected.root}", file=sys.stderr)
        if findings and args.fail:
            return 183
        return 1 if collected.errors else 0
    finally:
        if not args.keep_dir:
            shutil.rmtree(collected.root, ignore_errors=True)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
