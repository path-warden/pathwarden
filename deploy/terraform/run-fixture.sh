#!/usr/bin/env bash
# No cloud credentials or Terraform backend: all state and service configuration
# belong to this disposable local runner. The caller's Go build may use its cache.
set -euo pipefail
umask 077
if [[ $# != 3 ]]; then echo "usage: $0 SERVER_IMAGE PATHWARD PATHWARDCTL" >&2; exit 2; fi
root=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d); trap 'rm -rf -- "$work"' EXIT
terraform=$(command -v "${TERRAFORM_BIN:-terraform}")
(cd "$root/deploy/terraform" && go build -o "$work/provider" .)
{
  printf '#!/usr/bin/env bash\nset -euo pipefail\numask 077\n'
  printf 'export TF_ACCEPTANCE_PROVIDER=%q TERRAFORM_BIN=%q TF_ACCEPTANCE_DIR=%q DRIFT_FILE=%q\n' "$work/provider" "$(realpath -e "$terraform")" "$work/tf" "$work/drift.json"
  printf 'export MODE=fresh ACTIVATE=1 ALLOW_DELETE=1\n'
  printf '%s\n' 'jq '\''.credential_ttl_secs=300'\'' "$CONNECTOR_FILE" >"$DRIFT_FILE"'
  printf 'exec %q\n' "$root/deploy/terraform/acceptance.sh"
} >"$work/driver"
chmod 700 "$work/driver"
bash "$root/scripts/run-okta-integration.sh" declarative "$@" "$work/driver"
