# tfstate-scan

Find secrets in Terraform state with stock [TruffleHog](https://github.com/trufflesecurity/trufflehog).
Written during the HashiCorp HCSEC-2026-64 incident; see the
[incident notes](https://github.com/joebarbere/trufflehog#readme) for background and response steps.
No fork, no plugin: this collects state and runs an unmodified `trufflehog`.

Terraform state stores every resource attribute in plain text, **including values
marked `sensitive`**: `sensitive()` only hides them from CLI output. Generated
passwords, private keys (`tls_private_key`), access keys (`aws_iam_access_key`),
database connection strings and provider tokens all end up in state, and in every
older state version and backup.

## Which option to use

| Option | Needs | Covers | Use when |
|---|---|---|---|
| `terraform state pull \| trufflehog stdin` | a root module you can `init` | one workspace, current state, any backend | you want a one-off check, now |
| [`recipes/state-pull-loop.sh`](recipes/state-pull-loop.sh) | terraform, jq | every initialized root module under a directory, any backend | your state is in S3/GCS/azurerm, or you have checkouts of everything |
| [`recipes/hcp-api-curl.sh`](recipes/hcp-api-curl.sh) | curl, jq, API token | current state of every workspace in one HCP Terraform / TFE org, nothing written to disk | you want something small enough to read in a minute |
| `tfstate-scan remote` | python3, API token | all orgs, workspace globs, **every state version**, workspace variables and variable sets; findings mapped to workspace and serial | a full audit, e.g. after a credential exposure |
| `tfstate-scan local` | python3 | state already on disk: `*.tfstate`, backups, `errored.tfstate`, workspace states, `.terraform` backend cache, `*.tfvars`; plus `--pull` | the remote is unreachable, or you want to sweep laptops and CI caches |
| [`recipes/github-actions.yml`](recipes/github-actions.yml) | a private repo | nightly `remote` scan that fails on verified secrets | keep it from happening again |

None of these can see the values of **sensitive variables** in HCP Terraform: the API
never returns them. They do see whatever those variables were turned into in state.

## Install

```sh
# TruffleHog (any recent release; see its README for other methods)
brew install trufflehog            # or: curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh | sh -s -- -b ~/.local/bin

git clone https://github.com/joebarbere/tfstate-scan && ln -s "$PWD/tfstate-scan/tfstate_scan.py" ~/.local/bin/tfstate-scan
```

Python 3.10+, standard library only.

## tfstate-scan remote

```sh
export TFE_TOKEN=...                                   # or `terraform login`
tfstate-scan remote --org acme                         # current state of every workspace
tfstate-scan remote --org acme --workspace 'prod-*' --all-versions
tfstate-scan remote --variables                        # every org the token can see
tfstate-scan remote --endpoint https://tfe.example.com --org acme
tfstate-scan remote --org acme --json | jq 'select(.Verified)'
```

```
STATUS      DETECTOR    WHERE                                      LINE  SECRET
verified    AWS         acme/prod-net serial 41 (sv-x7Yd...)       118   AKIA…Q3ZB
unverified  PrivateKey  acme/prod-net serial 57 (sv-9kLm...)       233   -----BEGIN…
```

- **Token:** `TFE_TOKEN`, then `TF_TOKEN_<host>` (Terraform's own variable), then
  `~/.terraform.d/credentials.tfrc.json` (written by `terraform login`). Never a
  command-line argument. Use a user or team token with read access to state versions.
- **Where the token goes:** only to the API host and, for HCP Terraform,
  `archivist.terraform.io`, where state is stored. On a redirect to any other host
  the token is dropped. HTTPS to HTTP redirects are refused, and so is a plain-HTTP
  endpoint other than localhost.
- **Files:** state is written to a private directory (mode 0700, on tmpfs when
  `$XDG_RUNTIME_DIR` is set) and deleted when the scan ends. With `--keep-dir` it is
  kept, and the path is printed. Each download is capped at 512 MiB.
- **`--all-versions`** is where old secrets live: a key that was rotated, or a
  resource that was deleted, is still in every state version written while it existed.
  `--max-versions N` limits this to the newest N per workspace.

## tfstate-scan local

```sh
tfstate-scan local ~/src/infra                 # files on disk
tfstate-scan local ~/src/infra --pull          # plus `terraform state pull` in each root module
tfstate-scan local . -- --only-verified        # anything after -- goes to trufflehog
```

What it looks for: `*.tfstate`, `*.tfstate.backup`, `errored.tfstate` (written when an
upload to a remote backend fails), `terraform.tfstate.d/*/terraform.tfstate`,
`.terraform/terraform.tfstate` (the cached backend configuration, which can hold
backend credentials), `*.tfvars` and `*.tfvars.json`. It skips `.git`,
`node_modules`, `.terragrunt-cache` and the provider and module code under
`.terraform`.

`--pull` runs `terraform state pull` in every directory that has `*.tf` files and has
been initialized or applied. Failures (for example a backend that is unreachable) are
reported, and the rest of the scan continues.

## Common options

| | |
|---|---|
| `--json` | TruffleHog's JSON lines, plus a `tfstate` object: kind, organization, workspace, state version, serial, or file |
| `--no-verification` | don't contact the services the secrets belong to |
| `--only-verified` | report only secrets that verified as live |
| `--fail` | exit 183 when anything is found (TruffleHog's convention) |
| `--trufflehog PATH` | a specific binary (or set `TRUFFLEHOG`) |
| `-- ARGS` | passed to `trufflehog filesystem` unchanged |

Exit status: 0 nothing found, 183 found (with `--fail`), 1 errors (the scan still ran
on everything it could collect), 2 usage.

## If you find something

1. **Rotate first.** Removing a secret from state does not remove it from older state
   versions, backups, CI logs or anyone's local copy.
2. Prefer resources that keep secrets out of state: ephemeral resources (Terraform 1.10+)
   and write-only attributes (1.11+), or a secrets manager referenced at
   runtime.
3. Restrict who can read state: in HCP Terraform, the "read state versions"
   permission is enough to read every secret in it.

## Tests

```sh
TRUFFLEHOG=/path/to/trufflehog python3 -m unittest discover -s tests -v
```

The tests run a fake HCP Terraform API and a real `trufflehog` binary. They cover
current versus all versions, variables (sensitive ones must not appear), workspace
filters, exit codes, temporary files being removed, the token not reaching a foreign
download host or a foreign redirect target, and the local and `--pull` modes.

## License

MIT. TruffleHog itself is AGPL-3.0; this wrapper only runs it as a separate program.
