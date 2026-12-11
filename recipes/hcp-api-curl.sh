#!/usr/bin/env bash
# Scan the current state of every workspace in an HCP Terraform / Terraform
# Enterprise organization with curl, jq and stock trufflehog. No Terraform
# configuration or `terraform init` needed.
#
#   export TFE_TOKEN=...                  # user or team token
#   recipes/hcp-api-curl.sh my-org [extra trufflehog args]
#   TFE_ADDRESS=https://tfe.example.com recipes/hcp-api-curl.sh my-org
#
# Output: trufflehog JSON lines with "workspace" and "state_version" added.
# State is streamed through a pipe and never written to disk.
set -euo pipefail

org=${1:?usage: $0 ORG [trufflehog args...]}
shift
: "${TFE_TOKEN:?set TFE_TOKEN}"
addr=${TFE_ADDRESS:-https://app.terraform.io}
host=${addr#https://}
host=${host%%/*}
[[ $addr == https://* ]] || { echo "refusing non-HTTPS address $addr" >&2; exit 2; }

api() {
  curl -fsS --proto =https -H "Authorization: Bearer $TFE_TOKEN" \
       -H "Content-Type: application/vnd.api+json" "$addr/api/v2$1"
}

# Send the token only to the API host and, for HCP Terraform, its state
# storage host. No -L: a redirect elsewhere fails instead of being followed.
fetch_state() {
  local url=$1 h
  [[ $url == https://* ]] || { echo "refusing non-HTTPS state URL ${url%%\?*}" >&2; return 1; }
  h=${url#https://}
  h=${h%%/*}
  case $h in
    "$host" | archivist.terraform.io)
      [[ $h == archivist.terraform.io && $host != app.terraform.io ]] && return 1
      curl -fsS --proto =https --max-filesize $((512 << 20)) \
           -H "Authorization: Bearer $TFE_TOKEN" "$url" ;;
    *) echo "refusing to send the token to $h" >&2; return 1 ;;
  esac
}

page=1
while [[ -n $page && $page != null ]]; do
  resp=$(api "/organizations/$org/workspaces?page%5Bsize%5D=100&page%5Bnumber%5D=$page")
  jq -r '.data[] | "\(.id) \(.attributes.name)"' <<<"$resp" |
    while read -r id name; do
      sv=$(api "/workspaces/$id/current-state-version" 2>/dev/null) || continue   # no state yet
      svid=$(jq -r .data.id <<<"$sv")
      url=$(jq -r '.data.attributes["hosted-state-download-url"] // empty' <<<"$sv")
      [[ -n $url ]] || continue
      fetch_state "$url" |
        trufflehog stdin --json --no-update "$@" 2>/dev/null |
        jq -c --arg ws "$name" --arg sv "$svid" '. + {workspace: $ws, state_version: $sv}'
    done
  page=$(jq -r '.meta.pagination["next-page"]' <<<"$resp")
done
