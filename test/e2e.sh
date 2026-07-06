#!/usr/bin/env bash
# End-to-end test exercising the real pathwarden binaries against a live server:
# server boot -> admin ops -> relay join+register -> user login -> app JWT -> lock + audit.
# Requirement 21 (E2E). Run: bash test/e2e.sh
set -uo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
if [ -f "$HOME/.cargo/env" ]; then . "$HOME/.cargo/env"; fi

AUTH=127.0.0.1:38025
PROXY=127.0.0.1:38443
# The CLI verifies the proxy's server cert by hostname; the cluster cert's SAN is `localhost`, so the
# CLI must reach the proxy as `localhost` (not 127.0.0.1) or the TLS handshake fails on a name mismatch.
PROXYH=localhost:38443
DEBUG=127.0.0.1:38434
TOKEN=e2e-token
WORK="$(mktemp -d)"
export HOME="$WORK/home"
pids=()
fail=0

cleanup() {
    for p in "${pids[@]}"; do kill -TERM "$p" 2>/dev/null; done
    pkill -f 'target/debug/pathward-server' 2>/dev/null
    pkill -f 'target/debug/relay' 2>/dev/null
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

echo "== building binaries =="
cargo build -q -p pathward-server -p pathward -p pathwardctl -p pw-relay-bin 2>&1 | tail -2

echo "== starting server =="
PATHWARD_BOOTSTRAP_ADMIN_DIR="$WORK/admin" \
    PATHWARD_DEV="true" PATHWARD_ENCRYPTION_KEY="e2e-stable-encryption-key" \
    PATHWARD_AUTH_LISTEN_ADDR="$AUTH" PATHWARD_PROXY_LISTEN_ADDR="$PROXY" \
    PATHWARD_DEBUG_LISTEN_ADDR="$DEBUG" PATHWARD_JOIN_TOKEN="$TOKEN" \
    PATHWARD_JOIN_ROLES="node,app,proxy,bot,pathway-user" \
    PATHWARD_PATHWAYS_ENABLED="true" PATHWARD_PATHWAYS_DEFAULT_BACKEND="mock" \
    PATHWARD_PATHWAYS_REQUIRE_TUNNEL="false" \
    ./target/debug/pathward-server >"$WORK/server.log" 2>&1 &
pids+=($!)
sleep 3

echo "== health =="
code=$(curl -s -o /dev/null -w "%{http_code}" "http://$DEBUG/healthz")
check "$code" "200" "healthz returns 200"

echo "== single-port join via ALPN pathward-auth through proxy =="
body="{\"token\":\"$TOKEN\",\"node_name\":\"n1\"}"
req="POST /auth/v1/join HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: ${#body}\r\nConnection: close\r\n\r\n${body}"
join=$( { printf '%b' "$req"; sleep 2; } \
    | openssl s_client -alpn pathward-auth -servername localhost -connect "127.0.0.1:${PROXY##*:}" -quiet -ign_eof 2>/dev/null | grep -c 'cert_pem')
check "$join" "1" "join through single-port proxy issues a cert"

echo "== relay joins and registers =="
# The relay reads non-secret settings from a YAML config file; the join token stays on --token.
cat >"$WORK/relay.yaml" <<EOF
proxy_addr: "localhost:${PROXY##*:}"
proxy_sni: "localhost"
node_name: "relay-e2e"
apps:
  - name: echo
    uri: "tcp://127.0.0.1:39999"
EOF
./target/debug/relay --config "$WORK/relay.yaml" --token "$TOKEN" \
    >"$WORK/relay.log" 2>&1 &
pids+=($!)
sleep 4
reg=$(grep -c 'relay tunnel registered' "$WORK/server.log")
check "$reg" "1" "relay registers in the proxy RelayPool"

echo "== end-user login + whoami + app JWT =="
./target/debug/pathward --proxy-addr "$PROXYH" login --token "$TOKEN" --node-name laptop >/dev/null 2>&1
who=$(./target/debug/pathward --proxy-addr "$PROXYH" whoami 2>/dev/null | grep -c 'user: laptop')
check "$who" "1" "pathward whoami shows the logged-in identity"
jwt=$(./target/debug/pathward --proxy-addr "$PROXYH" app --name grafana 2>/dev/null | grep -c 'eyJ')
check "$jwt" "1" "pathward app issues a JWT"
ssh=$(./target/debug/pathward --proxy-addr "$PROXYH" ssh laptop@node-1 2>/dev/null | grep -c 'ssh -i')
check "$ssh" "1" "pathward ssh issues an SSH certificate"

echo "== pathways: create + list + get + delete (mock backend) =="
PW="./target/debug/pathward --proxy-addr $PROXYH"
created=$($PW pathway create --backend mock 2>/dev/null)
check "$(echo "$created" | grep -c 'is ready')" "1" "pathway create returns a Ready pathway"
pwid=$(echo "$created" | sed -n 's/^pathway \([^ ]*\) is .*/\1/p')
lst=$($PW pathway list 2>/dev/null | grep -c "$pwid")
check "$lst" "1" "pathway list shows the created pathway"
got=$($PW pathway get "$pwid" 2>/dev/null | grep -c '"status": "ready"')
check "$got" "1" "pathway get reports ready status"
adm=$(./target/debug/pathwardctl --proxy-addr "$PROXYH" --cert "$WORK/admin/admin-cert.pem" --key "$WORK/admin/admin-key.pem" pathway list 2>/dev/null | grep -c "$pwid")
check "$adm" "1" "pathwardctl admin sees the pathway across owners"
del=$($PW pathway delete "$pwid" 2>/dev/null | grep -c "deleted pathway $pwid")
check "$del" "1" "pathway delete tears it down"

echo "== admin: lock + audit via pathwardctl =="
CTL="./target/debug/pathwardctl --proxy-addr $PROXYH --cert $WORK/admin/admin-cert.pem --key $WORK/admin/admin-key.pem"
lock=$($CTL lock create --user alice --reason e2e 2>/dev/null)
check "$lock" "locked alice" "pathwardctl locks a user"
aud=$($CTL audit --kind lock.created 2>/dev/null | grep -c 'lock.created')
check "$aud" "1" "audit shows the lock event"
$CTL ca rotate --ca-type tls >/dev/null 2>&1
check "$?" "0" "pathwardctl rotates the CA"

echo "=================================="
if [ "$fail" -eq 0 ]; then
    echo "E2E: ALL CHECKS PASSED"
else
    echo "E2E: FAILURES (see above)"
fi
exit "$fail"
