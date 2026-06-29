#!/usr/bin/env bash
# Mock traffic end-to-end test (bins/pathward-mock + connector forward), covering BOTH cluster-role
# configuration workflows with production-like RBAC (PATHWARD_RBAC_ENFORCE_APP=true):
#
#   Set 1 (release "pw"):  the access role is created via the ADMIN API (web login + console API).
#   Set 2 (release "pw2"): the access role is created via the COMMAND-LINE TOOL (an in-cluster
#                          pathwardctl Job, using a bootstrap admin cert from a shared PVC).
#
# Each set stands up its own stack and proves the same data path end-to-end:
#
#   mock-initiator ──plain TCP──▶ connector (forward listener :9100)
#        └▶ proxy-app TLS ▶ proxy ▶ relay tunnel ▶ relay upstream (app)
#             └▶ mock-responder :9000 (echoes) ──▶ ... ──▶ back to the initiator
#
# Both are staged like a production rollout: control plane + relay-side service first, the access
# role created in the cluster, then the connector (which impersonates that role to mint its app cert)
# and the initiator. Without the role no app cert is issued, so the role genuinely gates access.
#
# Usage: deploy/scripts/mock-e2e.sh [--no-build]
# Cleanup: deploy/scripts/clean.sh (deletes the whole kind cluster).
set -euo pipefail
# shellcheck source=lib.sh disable=SC1091
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

require_tools docker kind kubectl helm curl

NS="${MOCK_NS:-pathwarden-mock}"
ADMIN_PW="${ADMIN_PW:-admin-dev-password}"
PF_PORT="${PF_PORT:-18443}"
INIT_PF_PORT="${INIT_PF_PORT:-18090}"
RESP_PF_PORT="${RESP_PF_PORT:-18091}"
TIMEOUT="${E2E_TIMEOUT:-180}"
MIN_ROUND_TRIPS="${MIN_ROUND_TRIPS:-5}"

NO_BUILD=0
for arg in "$@"; do
    case "$arg" in
        --no-build) NO_BUILD=1 ;;
        *) die "unknown argument: $arg (usage: mock-e2e.sh [--no-build])" ;;
    esac
done

kc() { kubectl -n "$NS" "$@"; }

# Kill any lingering port-forwards (background jobs) on exit, however we exit.
trap 'kill $(jobs -p) 2>/dev/null || true' EXIT

# pod_of <release> <component> — name of the (first) pod for a release's component.
pod_of() {
    kc get pod \
        -l "app.kubernetes.io/instance=$1,app.kubernetes.io/component=$2" \
        -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || true
}

dump_and_fail() {
    log "MOCK E2E FAILED: $1"
    log "----- pods -----"; kc get pods -o wide >&2 || true
    for c in server relay connector mock-responder mock-initiator role-setup; do
        for pod in $(kc get pod -l "app.kubernetes.io/component=${c}" -o jsonpath='{.items[*].metadata.name}' 2>/dev/null); do
            log "----- logs: ${pod} (tail) -----"
            kc logs "$pod" --tail=40 >&2 2>/dev/null || true
        done
    done
    exit 1
}

# metric_from_health <local_port> <field> — curl a mock health endpoint and extract one counter.
metric_from_health() {
    curl -ks "http://localhost:${1}/healthz" 2>/dev/null | sed -n "s/.*\"${2}\":\([0-9]*\).*/\1/p"
}

# assert_traffic <release> <init_local_port> <resp_local_port> — wait for that release's initiator to
# complete verified round trips, then confirm its responder accepted traffic. Distinct local ports
# per set avoid TIME_WAIT collisions when re-binding a just-killed port-forward.
assert_traffic() {
    local rel="$1" iport="$2" rport="$3" init_pod resp_pod ok conns bytes deadline init_pf resp_pf
    init_pod=$(pod_of "$rel" mock-initiator)
    [ -n "$init_pod" ] || dump_and_fail "[$rel] no mock-initiator pod found"
    kc port-forward "pod/${init_pod}" "${iport}:8080" >/dev/null 2>&1 &
    init_pf=$!
    ok=0
    deadline=$(( SECONDS + TIMEOUT ))
    while [ "$SECONDS" -lt "$deadline" ]; do
        ok=$(metric_from_health "$iport" round_trips_ok || true); ok="${ok:-0}"
        [ "$ok" -ge "$MIN_ROUND_TRIPS" ] && break
        sleep 3
    done
    kill "$init_pf" 2>/dev/null || true
    [ "${ok:-0}" -ge "$MIN_ROUND_TRIPS" ] || dump_and_fail "[$rel] initiator did not reach ${MIN_ROUND_TRIPS} verified round trips (saw ${ok:-0})"
    log "PASS: [$rel] initiator completed ${ok} verified round trips (>= ${MIN_ROUND_TRIPS})"

    resp_pod=$(pod_of "$rel" mock-responder)
    [ -n "$resp_pod" ] || dump_and_fail "[$rel] no mock-responder pod found"
    kc port-forward "pod/${resp_pod}" "${rport}:8080" >/dev/null 2>&1 &
    resp_pf=$!
    conns=0; bytes=0
    for _ in $(seq 1 15); do
        sleep 2
        conns=$(metric_from_health "$rport" conns_accepted || true); conns="${conns:-0}"
        bytes=$(metric_from_health "$rport" bytes_echoed || true); bytes="${bytes:-0}"
        [ "$conns" -ge 1 ] && break
    done
    kill "$resp_pf" 2>/dev/null || true
    [ "${conns:-0}" -ge 1 ] || dump_and_fail "[$rel] responder reported no accepted connections"
    log "PASS: [$rel] responder accepted ${conns:-0} connection(s), echoed ${bytes:-0} bytes"
}

# --- 1. images + cluster ----------------------------------------------------------------------
if [ "$NO_BUILD" -eq 0 ]; then
    log "building images"
    "$LIB_DIR/build-images.sh"
else
    log "skipping image build (--no-build)"
fi

if kind_cluster_exists; then
    log "kind cluster '$CLUSTER_NAME' exists; reusing"
else
    log "creating kind cluster '$CLUSTER_NAME'"
    kind create cluster --name "$CLUSTER_NAME" --config "$KIND_CONFIG"
fi
log "loading images into kind"
for img in "$IMG_SERVER" "$IMG_RELAY" "$IMG_CONNECTOR" "$IMG_MOCK" "$IMG_CTL"; do
    kind load docker-image --name "$CLUSTER_NAME" "$img"
done

# =============================================================================================
# Set 1 — role created via the ADMIN API (release "pw", app "echo", role "echo-access").
# =============================================================================================
REL1=pw
ROLE1=echo-access
common1=(
    --namespace "$NS" --create-namespace
    --set "image.prefix=${IMAGE_PREFIX}" --set "image.tag=${IMAGE_TAG}"
    --set "server.proxyPort=8443" --set "server.adminUiEnabled=true"
    --set "server.rbacEnforceApp=true" --set "server.pathways.enabled=false"
    --set "secrets.webAdminPassword=${ADMIN_PW}"
    --set "cluster.impersonateRoles=${ROLE1}"
    --set "relay.appName=echo" --set "relay.appUri=tcp://${REL1}-mock-responder:9000"
    --set-string "connector.apps[0]=echo:${ROLE1}"
    --set "connector.forwards[0].app=echo" --set "connector.forwards[0].port=9100"
    --set "mock.responder.enabled=true" --set "mock.responder.ports[0]=9000"
    --set "mock.initiator.intervalMs=500"
    --set-string "mock.initiator.targets[0]=echo=${REL1}-connector:9100"
    --wait --timeout 5m
)

log "set 1: deploying control plane + relay + responder (connector/initiator held back)"
helm upgrade --install "$REL1" "$CHART_DIR" "${common1[@]}" \
    --set "connector.enabled=false" --set "mock.initiator.enabled=false"

log "set 1: creating the '${ROLE1}' role via the admin API"
kc port-forward "svc/${REL1}-server" "${PF_PORT}:8443" >/dev/null 2>&1 &
pf_pid=$!
base="https://localhost:${PF_PORT}"
jar="$(mktemp)"
role_created=0
sleep 2
for _ in $(seq 1 60); do
    sleep 1
    code=$(curl -ks -o /dev/null -w "%{http_code}" -c "$jar" -X POST "${base}/web/auth/login" \
        -H 'content-type: application/json' \
        -d "{\"username\":\"admin\",\"password\":\"${ADMIN_PW}\"}" || true)
    [ "$code" = "204" ] || continue
    curl -ks -b "$jar" -c "$jar" "${base}/admin/v1/session" >/dev/null || continue
    csrf=$(awk '$6=="csrf"{print $7}' "$jar")
    [ -n "$csrf" ] || continue
    code=$(curl -ks -o /dev/null -w "%{http_code}" -b "$jar" -X POST "${base}/admin/v1/roles" \
        -H "x-csrf-token: ${csrf}" -H 'content-type: application/json' \
        -d "{\"name\":\"${ROLE1}\",\"allow\":[{\"resources\":[\"app\"],\"actions\":[\"read\"]}]}" || true)
    if [ "$code" = "200" ] || [ "$code" = "409" ]; then role_created=1; break; fi
done
kill "$pf_pid" 2>/dev/null || true
[ "$role_created" = "1" ] || dump_and_fail "[set 1] could not create the '${ROLE1}' role via the admin API"
log "PASS: [set 1] '${ROLE1}' role created via the admin API"

log "set 1: enabling the connector (impersonating '${ROLE1}') and the initiator"
helm upgrade "$REL1" "$CHART_DIR" "${common1[@]}" \
    --set "connector.enabled=true" --set "mock.initiator.enabled=true"
assert_traffic "$REL1" "$INIT_PF_PORT" "$RESP_PF_PORT"

# =============================================================================================
# Set 2 — role created via pathwardctl (release "pw2", app "echo2", role "echo2-access").
# The in-chart role-setup Job runs `pathwardctl role create` using a bootstrap admin cert from a
# shared PVC; helm --wait blocks on the Job, so the role exists before the connector comes up.
# =============================================================================================
REL2=pw2
ROLE2=echo2-access
common2=(
    --namespace "$NS"
    --set "image.prefix=${IMAGE_PREFIX}" --set "image.tag=${IMAGE_TAG}"
    --set "server.proxyPort=8443"
    --set "server.rbacEnforceApp=true" --set "server.pathways.enabled=false"
    --set "secrets.webAdminPassword=${ADMIN_PW}"
    --set "cluster.impersonateRoles=${ROLE2}"
    --set "roleSetup.enabled=true" --set "roleSetup.role.name=${ROLE2}"
    --set-string "roleSetup.role.allow[0]=app:read"
    --set "relay.appName=echo2" --set "relay.appUri=tcp://${REL2}-mock-responder:9000"
    --set-string "connector.apps[0]=echo2:${ROLE2}"
    --set "connector.forwards[0].app=echo2" --set "connector.forwards[0].port=9100"
    --set "mock.responder.enabled=true" --set "mock.responder.ports[0]=9000"
    --set "mock.initiator.intervalMs=500"
    --set-string "mock.initiator.targets[0]=echo2=${REL2}-connector:9100"
    --wait --timeout 5m
)

log "set 2: deploying control plane + relay + responder + pathwardctl role-setup Job (connector held back)"
helm upgrade --install "$REL2" "$CHART_DIR" "${common2[@]}" \
    --set "connector.enabled=false" --set "mock.initiator.enabled=false"

# helm --wait does not block on a (non-hook) Job, so wait for it explicitly. The Job retries until
# the server's auth API is up and the bootstrap admin cert exists, then creates the role.
log "set 2: waiting for the pathwardctl role-setup Job to create the role"
kc wait --for=condition=complete "job/${REL2}-role-setup" --timeout="${TIMEOUT}s" >/dev/null 2>&1 \
    || dump_and_fail "[set 2] pathwardctl role-setup Job did not complete"
log "PASS: [set 2] '${ROLE2}' role created via pathwardctl: $(kc logs "job/${REL2}-role-setup" 2>/dev/null | tail -1)"

log "set 2: enabling the connector (impersonating '${ROLE2}') and the initiator"
helm upgrade "$REL2" "$CHART_DIR" "${common2[@]}" \
    --set "connector.enabled=true" --set "mock.initiator.enabled=true"
assert_traffic "$REL2" "$(( INIT_PF_PORT + 2 ))" "$(( RESP_PF_PORT + 2 ))"

log "MOCK E2E PASSED: both role-config workflows (admin API + pathwardctl) produced RBAC-gated, verified traffic."
log "Inspect: kubectl -n $NS get pods"
