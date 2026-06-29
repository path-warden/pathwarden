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
# Usage: deploy/scripts/federation-e2e.sh [--no-build]
# Cleanup: deploy/scripts/clean.sh (deletes the whole kind cluster).
set -euo pipefail
# shellcheck source=lib.sh disable=SC1091
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

require_tools docker kind kubectl helm curl

FED_NS="${FED_NS:-pathwarden-fed}"
ROOT_REL="root"
LEAF_REL="leaf"
ROOT_KEY="${ROOT_KEY:-root-encryption-key-dev-only}"
LEAF_KEY="${LEAF_KEY:-leaf-encryption-key-dev-only}"
ADMIN_PW="${ADMIN_PW:-admin-dev-password}"
PF_PORT="${PF_PORT:-18443}"
TIMEOUT="${E2E_TIMEOUT:-180}"

NO_BUILD=0
for arg in "$@"; do
    case "$arg" in
        --no-build) NO_BUILD=1 ;;
        *) die "unknown argument: $arg (usage: federation-e2e.sh [--no-build])" ;;
    esac
done

kc() { kubectl -n "$FED_NS" "$@"; }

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

if kind_cluster_exists; then
    log "step 2/6: kind cluster '$CLUSTER_NAME' exists; reusing"
else
    log "step 2/6: creating kind cluster '$CLUSTER_NAME'"
    kind create cluster --name "$CLUSTER_NAME" --config "$KIND_CONFIG"
fi
log "loading server image into kind"
kind load docker-image --name "$CLUSTER_NAME" "$IMG_SERVER"

# Common Helm settings for both durable (federation-capable) servers. Relay/connector are scaled to
# zero — this test exercises the control plane (trust + tunnel), not the data-plane relay path.
common_args=(
    --namespace "$FED_NS" --create-namespace
    --set "image.prefix=${IMAGE_PREFIX}" --set "image.tag=${IMAGE_TAG}"
    --set "server.dev=false"
    --set "server.proxyPort=8443"
    --set "server.adminUiEnabled=true"
    --set "server.pathways.enabled=false"
    --set "relay.replicas=0" --set "connector.replicas=0"
    --wait --timeout 5m
)

# --- 2. deploy root + leaf --------------------------------------------------------------------
log "step 3/6: deploying root server"
helm upgrade --install "$ROOT_REL" "$CHART_DIR" "${common_args[@]}" \
    --set "cluster.name=root" \
    --set "secrets.encryptionKey=${ROOT_KEY}" \
    --set "secrets.webAdminPassword=${ADMIN_PW}"

log "step 4/6: deploying leaf server (no trust yet)"
helm upgrade --install "$LEAF_REL" "$CHART_DIR" "${common_args[@]}" \
    --set "cluster.name=leaf" \
    --set "secrets.encryptionKey=${LEAF_KEY}" \
    --set "secrets.webAdminPassword=${ADMIN_PW}"

# --- 3. mint a trusted-cluster token on the root ---------------------------------------------
log "step 5/6: minting a trusted-cluster join token on the root"
kc port-forward "svc/${ROOT_REL}-server" "${PF_PORT}:8443" >/dev/null 2>&1 &
pf_pid=$!
# shellcheck disable=SC2064
trap "kill $pf_pid 2>/dev/null || true" EXIT
base="https://localhost:${PF_PORT}"
jar="$(mktemp)"

# Wait for the port-forward + login.
token=""
for _ in $(seq 1 30); do
    sleep 1
    code=$(curl -ks -o /dev/null -w "%{http_code}" \
        -c "$jar" -X POST "${base}/web/auth/login" \
        -H 'content-type: application/json' \
        -d "{\"username\":\"admin\",\"password\":\"${ADMIN_PW}\"}" || true)
    [ "$code" = "204" ] || continue
    # Bootstrap the CSRF cookie, then mint.
    curl -ks -b "$jar" -c "$jar" "${base}/admin/v1/session" >/dev/null || continue
    csrf=$(awk '$6=="csrf"{print $7}' "$jar")
    [ -n "$csrf" ] || continue
    body=$(curl -ks -b "$jar" -X POST "${base}/admin/v1/federation/tokens" \
        -H "x-csrf-token: ${csrf}" -H 'content-type: application/json' -d '{}' || true)
    token=$(printf '%s' "$body" | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')
    [ -n "$token" ] && break
done
kill "$pf_pid" 2>/dev/null || true
trap - EXIT
[ -n "$token" ] || dump_and_fail "could not mint a federation token via the root admin console"
log "PASS: minted trusted-cluster token (${#token} chars)"

# --- 4. configure the leaf to join the root, then verify -------------------------------------
log "step 6/6: configuring the leaf to join the root and verifying the tunnel"
helm upgrade "$LEAF_REL" "$CHART_DIR" "${common_args[@]}" \
    --set "cluster.name=leaf" \
    --set "secrets.encryptionKey=${LEAF_KEY}" \
    --set "secrets.webAdminPassword=${ADMIN_PW}" \
    --set "federation.name=root" \
    --set "federation.rootAddr=${ROOT_REL}-server:8443" \
    --set "federation.tunnelAddr=${ROOT_REL}-server:8443" \
    --set "federation.roleMap=admin=readonly" \
    --set "federation.token=${token}"

# Leaf established trust and is dialing; root accepted and registered the leaf tunnel.
wait_for_log "$LEAF_REL" "trust established via bootstrap join" "leaf established trust with the root"
wait_for_log "$LEAF_REL" "starting leaf tunnel dialer" "leaf started its tunnel dialer"
wait_for_log "$ROOT_REL" "leaf cluster tunnel registered" "root registered the leaf reverse tunnel"

log "FEDERATION E2E PASSED: trust established, leaf tunnel registered on the root."
log "Inspect: kubectl -n $FED_NS get pods ; kubectl -n $FED_NS logs deploy/${ROOT_REL}-server"
