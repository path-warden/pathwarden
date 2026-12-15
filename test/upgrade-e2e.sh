#!/usr/bin/env bash
# End-to-end test for the signed auto-upgrade wiring (Requirement 15) against the real binaries:
# server boot -> admin advertises a target version -> admin registers a cluster-SIGNED artifact ->
# an agent-style `check` fetches the target + artifact + CA JWT key and VERIFIES the signature before
# reporting an upgrade, fail-closed. Exercises the full registry + decide + verify loop over mTLS
# through the proxy (the same door the CLI mTLS port uses). Run: bash test/upgrade-e2e.sh
set -uo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
if [ -f "$HOME/.cargo/env" ]; then . "$HOME/.cargo/env"; fi

AUTH=127.0.0.1:38125
PROXY=127.0.0.1:38543
DEBUG=127.0.0.1:38534
WORK="$(mktemp -d)"
pids=()
fail=0

cleanup() {
    for p in "${pids[@]}"; do kill -TERM "$p" 2>/dev/null; done
    pkill -f 'target/debug/pathward-server' 2>/dev/null
    rm -rf "$WORK"
}
trap cleanup EXIT

check() {
    if [ "$1" = "$2" ]; then
        echo "  PASS: $3"
    else
        echo "  FAIL: $3 (expected '$2', got '$1')"
        fail=1
    fi
}

contains() {
    # contains <haystack> <needle> <label>
    if printf '%s' "$1" | grep -q -- "$2"; then
        echo "  PASS: $3"
    else
        echo "  FAIL: $3 (output did not contain '$2': $1)"
        fail=1
    fi
}

echo "== building binaries =="
cargo build -q -p pathward-server -p pathwardctl 2>&1 | tail -2

echo "== starting server =="
PATHWARD_DEV=true \
    PATHWARD_AUTH_WORKLOAD_ISSUER_ENABLED=false \
    PATHWARD_BOOTSTRAP_ADMIN_DIR="$WORK/admin" \
    PATHWARD_PROXY_LISTEN_ADDR="$PROXY" \
    PATHWARD_DEBUG_LISTEN_ADDR="$DEBUG" PATHWARD_JOIN_TOKEN="upg-token" \
    PATHWARD_JOIN_ROLES="node,app,proxy" \
    ./target/debug/pathward-server >"$WORK/server.log" 2>&1 &
pids+=($!)
sleep 3

echo "== health =="
code=$(curl -s -o /dev/null -w "%{http_code}" "http://$DEBUG/healthz")
check "$code" "200" "healthz returns 200"

# pathwardctl reaches the cluster via mTLS through the proxy, presenting the bootstrap admin cert.
# Connect by hostname (the proxy cert is valid for "localhost", not the bare IP).
PROXY_HOST="localhost:${PROXY##*:}"
ctl() {
    ./target/debug/pathwardctl --proxy-addr "$PROXY_HOST" \
        --cert "$WORK/admin/admin-cert.pem" --key "$WORK/admin/admin-key.pem" --trust "$WORK/admin/trust.json" "$@"
}

echo "== admin advertises a target version =="
out=$(ctl upgrade set-version --kind relay --version 1.2.0 2>&1)
contains "$out" "set to 1.2.0" "set-version succeeds over mTLS"

got=$(ctl upgrade get-version --kind relay 2>&1)
contains "$got" '"version":"1.2.0"' "get-version reflects the advertised target"

echo "== admin registers a cluster-signed artifact =="
printf 'pathward-relay-binary-bytes-v1.2.0' >"$WORK/relay-1.2.0.bin"
out=$(ctl upgrade register --kind relay --version 1.2.0 --file "$WORK/relay-1.2.0.bin" 2>&1)
contains "$out" "registered signed artifact relay@1.2.0" "register signs + stores the artifact"

echo "== agent decide + verify (out of date) =="
out=$(ctl upgrade check --kind relay --current 1.1.0 2>&1)
contains "$out" "upgrade available: 1.1.0 -> 1.2.0" "check reports an available upgrade"
contains "$out" "signature VERIFIED" "check verifies the cluster signature before reporting"

echo "== agent decide (already current) =="
out=$(ctl upgrade check --kind relay --current 1.2.0 2>&1)
contains "$out" "up to date" "check is a no-op when already at the target"

echo "== fail-closed: unknown kind advertises nothing =="
out=$(ctl upgrade check --kind connector --current 0.1.0 2>&1)
contains "$out" "no target version advertised" "check is safe when nothing is advertised"

echo
if [ "$fail" = "0" ]; then
    echo "UPGRADE E2E: ALL PASS"
else
    echo "UPGRADE E2E: FAILURES (see above; server log at $WORK/server.log)"
    cat "$WORK/server.log" 2>/dev/null | tail -20
fi
exit "$fail"
