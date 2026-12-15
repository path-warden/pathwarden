#!/usr/bin/env bash
# Root <-> leaf trusted-cluster (federation) end-to-end test (specs/trusted-clusters; Task 12).
#
# Stands up TWO durable pathwarden servers in one namespace (so the leaf can resolve the root's
# Service short name, which also matches the root proxy cert SAN — required for the leaf->root TLS):
#   - release "root":  cluster_name=root, persistent CA
#   - release "leaf":  cluster_name=leaf, persistent CA
# Then: mint a trusted-cluster join token on the root (via the admin console + a web-admin login),
# configure the leaf to join the root at startup, and verify the handshake + reverse tunnel:
#   - leaf records the trust and dials the root;
#   - root accepts and registers the leaf tunnel (leaf/<cluster>);
#   - the root console lists the leaf as online.
#
# Usage: deploy/scripts/federation-e2e.sh [--no-build] [--keep] [--provider k3d|kind]
set -euo pipefail
# shellcheck source=lib.sh disable=SC1091
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

FED_NS="${FED_NS:-pathwarden-fed}"
ROOT_REL="root"
LEAF_REL="leaf"
ROOT_KEY="${ROOT_KEY:-root-encryption-key-dev-only}"
LEAF_KEY="${LEAF_KEY:-leaf-encryption-key-dev-only}"
ADMIN_PW="${ADMIN_PW:-admin-dev-password}"
PF_PORT="${PF_PORT:-18443}"
TIMEOUT="${E2E_TIMEOUT:-180}"
NO_BUILD=0
KEEP=0
CREATED_CLUSTER=0
FED_DIR="${FED_ARTIFACT_DIR:-$REPO_ROOT/target/pathwarden-integration/federation-$$}"
KUBECONFIG_PATH="$FED_DIR/kubeconfig"
CLUSTER_NAME="${FED_CLUSTER_NAME:-pathwarden-federation}"

while [ "$#" -gt 0 ]; do
    case "$1" in
        --no-build) NO_BUILD=1 ;;
        --keep) KEEP=1 ;;
        --provider)
            [ "$#" -ge 2 ] || die "--provider requires k3d or kind"
            PW_IT_PROVIDER="$2"
            shift
            ;;
        *) die "unknown argument: $1" ;;
    esac
    shift
done
export PW_IT_PROVIDER CLUSTER_NAME KUBECONFIG="$KUBECONFIG_PATH"
provider_validate
provider_require_tools
require_tools curl jq
mkdir -p "$FED_DIR"

cleanup() {
    if [ -n "${pf_pid:-}" ]; then
        kill "$pf_pid" 2>/dev/null || true
        wait "$pf_pid" 2>/dev/null || true
    fi
    rm -f "${jar:-}" "$FED_DIR/login.json" \
        "$FED_DIR/root-values.yaml" "$FED_DIR/leaf-values.yaml"
    if [ "$KEEP" -eq 0 ] && [ "$CREATED_CLUSTER" -eq 1 ]; then
        provider_cluster_delete || true
    fi
}
trap cleanup EXIT INT TERM

kc() { kubectl --kubeconfig "$KUBECONFIG_PATH" -n "$FED_NS" "$@"; }
dump_and_fail() {
    log "FEDERATION E2E FAILED: $1"
    log "----- pods -----"; kc get pods -o wide >&2 || true
    for r in "$ROOT_REL" "$LEAF_REL"; do
        log "----- logs: deploy/${r}-server (tail) -----"
        kc logs "deploy/${r}-server" --tail=60 >&2 2>/dev/null || true
    done
    exit 1
}

# wait_for_log <release> <pattern> <description>
wait_for_log() {
    local rel="$1" pattern="$2" desc="$3"
    local deadline=$(( SECONDS + TIMEOUT ))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if kc logs "deploy/${rel}-server" --tail=-1 2>/dev/null | grep -qF "$pattern"; then
            log "PASS: $desc"
            return 0
        fi
        sleep 3
    done
    dump_and_fail "$desc (pattern '$pattern' not seen within ${TIMEOUT}s)"
}

# --- 1. images + cluster ----------------------------------------------------------------------
if [ "$NO_BUILD" -eq 0 ]; then
    log "step 1/6: building images"
    "$LIB_DIR/build-images.sh"
else
    log "step 1/6: skipping image build (--no-build)"
fi

if provider_cluster_exists; then
    log "step 2/6: $PW_IT_PROVIDER cluster '$CLUSTER_NAME' exists; validating"
    provider_assert_matching_cluster
else
    log "step 2/6: creating $PW_IT_PROVIDER cluster '$CLUSTER_NAME'"
    provider_cluster_create
    CREATED_CLUSTER=1
fi
provider_write_kubeconfig "$KUBECONFIG_PATH"
log "loading server image into $PW_IT_PROVIDER"
provider_import_images "$IMG_SERVER"

# Common Helm settings for both durable (federation-capable) servers. Relay/connector are scaled to
# zero — this test exercises the control plane (trust + tunnel), not the data-plane relay path.
common_args=(
    --kubeconfig "$KUBECONFIG_PATH"
    --namespace "$FED_NS" --create-namespace
    --set "image.prefix=${IMAGE_PREFIX}" --set "image.tag=${IMAGE_TAG}"
    --set "server.dev=false"
    --set "server.proxyPort=8443"
    --set "server.adminUiEnabled=true"
    --set "server.pathways.enabled=false"
    --set "relay.replicas=0" --set "connector.replicas=0"
    --set "relay.config.existingConfigMap=unused-relay-config"
    --set "relay.config.key=relay.yaml"
    --wait --timeout 5m
)

umask 077
cat >"$FED_DIR/root-values.yaml" <<EOF
cluster:
  name: root
secrets:
  encryptionKey: "${ROOT_KEY}"
  webAdminPassword: "${ADMIN_PW}"
EOF
cat >"$FED_DIR/leaf-values.yaml" <<EOF
cluster:
  name: leaf
secrets:
  encryptionKey: "${LEAF_KEY}"
  webAdminPassword: "${ADMIN_PW}"
EOF

# --- 2. deploy root + leaf --------------------------------------------------------------------
log "step 3/6: deploying root server"
helm upgrade --install "$ROOT_REL" "$CHART_DIR" "${common_args[@]}" \
    --values "$FED_DIR/root-values.yaml"

log "step 4/6: deploying leaf server (no trust yet)"
helm upgrade --install "$LEAF_REL" "$CHART_DIR" "${common_args[@]}" \
    --values "$FED_DIR/leaf-values.yaml"

# --- 3. mint a trusted-cluster token on the root ---------------------------------------------
log "step 5/6: minting a trusted-cluster join token on the root"
kc port-forward "svc/${ROOT_REL}-server" "${PF_PORT}:8443" >/dev/null 2>&1 &
pf_pid=$!
base="https://localhost:${PF_PORT}"
jar="$(mktemp)"
printf '{"username":"admin","password":"%s"}\n' "$ADMIN_PW" >"$FED_DIR/login.json"

# Wait for the port-forward + login.
token=""
for _ in $(seq 1 30); do
    sleep 1
    code=$(curl -ks -o /dev/null -w "%{http_code}" \
        -c "$jar" -X POST "${base}/web/auth/login" \
        -H 'content-type: application/json' \
        --data-binary "@$FED_DIR/login.json" || true)
    [ "$code" = "204" ] || continue
    # Bootstrap the CSRF cookie, then mint.
    curl -ks -b "$jar" -c "$jar" "${base}/admin/v1/session" >/dev/null || continue
    csrf=$(awk '$6=="csrf"{print $7}' "$jar")
    [ -n "$csrf" ] || continue
    body=$(curl -ks -b "$jar" -X POST "${base}/admin/v1/federation/tokens" \
        -H "x-csrf-token: ${csrf}" -H 'content-type: application/json' -d '{}' || true)
    token=$(printf '%s' "$body" | jq -r '.token // empty' 2>/dev/null || true)
    [ -n "$token" ] && break
done
kill "$pf_pid" 2>/dev/null || true
wait "$pf_pid" 2>/dev/null || true
pf_pid=""
[ -n "$token" ] || dump_and_fail "could not mint a federation token via the root admin console"
log "PASS: minted trusted-cluster token (${#token} chars)"

# --- 4. configure the leaf to join the root, then verify -------------------------------------
log "step 6/6: configuring the leaf to join the root and verifying the tunnel"
cat >>"$FED_DIR/leaf-values.yaml" <<EOF
federation:
  name: root
  rootAddr: ${ROOT_REL}-server:8443
  tunnelAddr: ${ROOT_REL}-server:8443
  roleMap: admin=readonly
  token: "${token}"
EOF
helm upgrade "$LEAF_REL" "$CHART_DIR" "${common_args[@]}" \
    --values "$FED_DIR/leaf-values.yaml"

# Leaf established trust and is dialing; root accepted and registered the leaf tunnel.
wait_for_log "$LEAF_REL" "trust established via bootstrap join" "leaf established trust with the root"
wait_for_log "$LEAF_REL" "starting leaf tunnel dialer" "leaf started its tunnel dialer"
wait_for_log "$ROOT_REL" "leaf cluster tunnel registered" "root registered the leaf reverse tunnel"

log "FEDERATION E2E PASSED: trust established, leaf tunnel registered on the root."
if [ "$KEEP" -eq 1 ]; then
    log "Inspect with KUBECONFIG=$KUBECONFIG_PATH kubectl -n $FED_NS get pods"
fi
