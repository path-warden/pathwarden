#!/usr/bin/env bash
# Validate a running pathwarden environment: control-plane health, relay registration, and connector
# credential issuance. Bounded retries; on failure, dumps pod status and logs and exits non-zero.
# Usage: deploy/scripts/smoke.sh
set -euo pipefail
# shellcheck source=lib.sh disable=SC1091
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

require_tools kubectl

SERVER="deploy/$(printf '%s-server' "$RELEASE")"
RELAY="deploy/$(printf '%s-relay' "$RELEASE")"
CONNECTOR="deploy/$(printf '%s-connector' "$RELEASE")"
TIMEOUT="${SMOKE_TIMEOUT:-180}"

kc() { kubectl -n "$NAMESPACE" "$@"; }

dump_and_fail() {
    log "SMOKE FAILED: $1"
    log "----- pods -----"
    kc get pods -o wide >&2 || true
    for d in "$SERVER" "$RELAY" "$CONNECTOR"; do
        log "----- logs: $d (tail) -----"
        kc logs "$d" --tail=40 >&2 2>/dev/null || true
    done
    exit 1
}

# wait_for_log <deployment> <pattern> <description>
wait_for_log() {
    local target="$1" pattern="$2" desc="$3"
    local deadline=$(( SECONDS + TIMEOUT ))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if kc logs "$target" --tail=-1 2>/dev/null | grep -qF "$pattern"; then
            log "PASS: $desc"
            return 0
        fi
        sleep 3
    done
    dump_and_fail "$desc (pattern '$pattern' not seen within ${TIMEOUT}s)"
}

# 1. Control-plane rollout + health. Readiness gates on GET /healthz, so an available rollout means
#    the health endpoint is returning 200; we also probe it directly for an explicit check.
log "waiting for control-plane rollout"
kc rollout status "$SERVER" --timeout="${TIMEOUT}s" || dump_and_fail "control-plane did not become ready"

if command -v curl >/dev/null 2>&1; then
    log "probing /healthz via port-forward"
    # Port-forward to the pod (the debug port is not exposed on the Service).
    kc port-forward "$SERVER" 13434:3434 >/dev/null 2>&1 &
    pf_pid=$!
    # shellcheck disable=SC2064
    trap "kill $pf_pid 2>/dev/null || true" EXIT
    code=""
    for _ in $(seq 1 10); do
        sleep 1
        code=$(curl -s -o /dev/null -w "%{http_code}" "http://127.0.0.1:13434/healthz" || true)
        [ "$code" = "200" ] && break
    done
    kill "$pf_pid" 2>/dev/null || true
    trap - EXIT
    [ "$code" = "200" ] || dump_and_fail "/healthz returned '$code' (expected 200)"
    log "PASS: control-plane /healthz returns 200"
else
    log "curl not found; relying on readiness-gated rollout for health (PASS)"
fi

# 2. Relay registered with the proxy (logged server-side as "relay tunnel registered").
wait_for_log "$SERVER" "relay tunnel registered" "relay registered with the proxy"

# 3. Connector obtained credentials (logged as "credentials written").
wait_for_log "$CONNECTOR" "credentials written" "connector obtained credentials"

log "SMOKE PASSED: control plane healthy, relay registered, connector credentialed"
