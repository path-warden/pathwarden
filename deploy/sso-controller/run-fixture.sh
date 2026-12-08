#!/usr/bin/env bash
# Run the controller as a host process against a pre-provisioned, isolated Kubernetes API;
# the Pathwarden browser/operator dependencies run in the disposable Docker fixture.
set -euo pipefail
if [[ $# != 3 ]]; then echo "usage: $0 SERVER_IMAGE PATHWARD PATHWARDCTL" >&2; exit 2; fi
: "${KUBECONFIG:?isolated test cluster admin kubeconfig required}" "${CONTROLLER_KUBECONFIG:?restricted namespace test service account kubeconfig required}" "${SSO_CONTROLLER_BIN:?compiled controller required}"
root=$(cd "$(dirname "$0")/../.." && pwd)
driver=$(mktemp); trap 'rm -f -- "$driver"' EXIT
umask 077
# The fixture intentionally strips the operator environment. Pass only explicit paths;
# never copy kubeconfig contents, token values or provider credentials into this file.
{
  printf '#!/usr/bin/env bash\nset -euo pipefail\n'
  printf 'export KUBECONFIG=%q\n' "$(realpath -e "$KUBECONFIG")"
  printf 'restricted=%q\ncontroller=%q\nacceptance=%q\n' "$(realpath -e "$CONTROLLER_KUBECONFIG")" "$(realpath -e "$SSO_CONTROLLER_BIN")" "$root/deploy/sso-controller/acceptance.sh"
  cat <<'SH'
export PATHWARDCTL="$PATHWARDCTL_BIN"
if KUBECONFIG="$restricted" kubectl auth can-i list secrets -n test --quiet; then
  echo 'refusing overprivileged controller kubeconfig' >&2; exit 1
fi
existing=$(kubectl get ssoconnectors -n test -o name)
test -z "$existing" || { echo 'test namespace must contain no connectors' >&2; exit 1; }
KUBECONFIG="$restricted" kubectl auth can-i update ssoconnectors/status -n test --quiet
KUBECONFIG="$restricted" WATCH_NAMESPACE=test "$controller" &
pid=$!
trap 'kill "$pid" 2>/dev/null || :; wait "$pid" || :' EXIT
"$acceptance"
SH
} >"$driver"
chmod 700 "$driver"
bash "$root/scripts/run-okta-integration.sh" declarative "$@" "$driver"
