#!/usr/bin/env bash
# Scan the current state of every initialized Terraform root module under a
# directory, using whatever backend each one is configured with (S3, GCS,
# azurerm, HCP Terraform, ...). Needs: terraform, trufflehog, jq.
#
#   recipes/state-pull-loop.sh ~/src/infra [extra trufflehog args]
#
# Output: trufflehog JSON lines with a "root_module" field added.
set -euo pipefail

top=${1:?usage: $0 DIR [trufflehog args...]}
shift

find "$top" -name .terragrunt-cache -prune -o -name '*.tf' -print0 |
  xargs -0 -n1 dirname | sort -u |
  while read -r dir; do
    [[ -d $dir/.terraform || -f $dir/.terraform.lock.hcl || -f $dir/terraform.tfstate ]] || continue
    if ! state=$(TF_IN_AUTOMATION=1 terraform -chdir="$dir" state pull 2>/dev/null); then
      echo "skip $dir: state pull failed" >&2
      continue
    fi
    [[ -n $state ]] || continue
    printf '%s' "$state" |
      trufflehog stdin --json --no-update "$@" 2>/dev/null |
      jq -c --arg dir "$dir" '. + {root_module: $dir}'
  done
