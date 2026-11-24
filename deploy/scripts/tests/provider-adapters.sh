#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "$0")/../../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/bin" "$work/out"
export FAKE_LOG="$work/commands.log"
: >"$FAKE_LOG"

cat >"$work/bin/provider-fake" <<'FAKE'
#!/usr/bin/env bash
set -euo pipefail
name="$(basename "$0")"
printf '%s %s\n' "$name" "$*" >>"$FAKE_LOG"
case "$name:$*" in
    "k3d:cluster list --no-headers"|"kind:get clusters")
        printf '%s\n' "${FAKE_CLUSTER_LIST:-}"
        ;;
    "k3d:kubeconfig get "*|"kind:get kubeconfig --name "*)
        printf 'apiVersion: v1\ncurrent-context: fake\n'
        ;;
    "docker:ps "*)
        [ -z "${FAKE_CONTAINER_ID:-}" ] || printf '%s\n' "$FAKE_CONTAINER_ID"
        ;;
    "docker:inspect "*)
        printf '%s\n' "${FAKE_NODE_IMAGE:-}"
        ;;
esac
FAKE
chmod +x "$work/bin/provider-fake"
for tool in k3d kind docker kubectl helm; do
    ln -s provider-fake "$work/bin/$tool"
done
export PATH="$work/bin:$PATH"
export CLUSTER_NAME="pathwarden-it-contract"

fail() {
    printf 'FAIL: %s\n' "$1" >&2
    exit 1
}

(
    unset PW_IT_PROVIDER
    # shellcheck source=../lib.sh disable=SC1091
    source "$root/deploy/scripts/lib.sh"
    [ "$PW_IT_PROVIDER" = k3d ]
) || fail "k3d was not the default provider"

export PW_IT_PROVIDER=k3d
# shellcheck source=../lib.sh disable=SC1091
source "$root/deploy/scripts/lib.sh"
provider_cluster_create
provider_import_images image/one:it-test image/two:it-test
provider_write_kubeconfig "$work/out/kubeconfig"
[ -s "$work/out/kubeconfig" ] || fail "k3d kubeconfig was not written"
grep -F "k3d cluster create $CLUSTER_NAME --config $K3D_CONFIG --image $K3S_NODE_IMAGE --kubeconfig-update-default=false --kubeconfig-switch-context=false" "$FAKE_LOG" >/dev/null ||
    fail "k3d create command did not preserve isolation and pinning"
grep -F "k3d image import --cluster $CLUSTER_NAME image/one:it-test image/two:it-test" "$FAKE_LOG" >/dev/null ||
    fail "k3d image import command was incorrect"

export FAKE_CLUSTER_LIST="$CLUSTER_NAME"
export FAKE_CONTAINER_ID=container-one
export FAKE_NODE_IMAGE=wrong/image:v1
if (provider_assert_matching_cluster) >/dev/null 2>&1; then
    fail "mismatched k3d node image was accepted"
fi

export FAKE_CLUSTER_LIST=""
: >"$FAKE_LOG"
provider_cluster_delete
grep -F "k3d cluster delete" "$FAKE_LOG" >/dev/null &&
    fail "idempotent delete invoked k3d for a missing cluster"

export PW_IT_PROVIDER=kind
export FAKE_CLUSTER_LIST=""
: >"$FAKE_LOG"
# Re-source so provider-derived configuration is refreshed.
# shellcheck source=../lib.sh disable=SC1091
source "$root/deploy/scripts/lib.sh"
provider_cluster_create
provider_import_images image/one:it-test
grep -F "kind create cluster --name $CLUSTER_NAME --config $KIND_CONFIG --image $KIND_NODE_IMAGE" "$FAKE_LOG" >/dev/null ||
    fail "kind create command was incorrect"
grep -F "kind load docker-image --name $CLUSTER_NAME image/one:it-test" "$FAKE_LOG" >/dev/null ||
    fail "kind image import command was incorrect"

export PW_IT_PROVIDER=unsupported
if (provider_validate) >/dev/null 2>&1; then
    fail "unknown provider was accepted"
fi

printf 'provider adapter tests: pass\n'
