#!/usr/bin/env bash
# Opt-in, isolated WP1 startup proof. Expects built pathward-server, pathwardctl and relay in $1.
set -euo pipefail
umask 077
bin=$(realpath "${1:?usage: bash test/config-parity.sh <binary-directory>}")
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
server= relay=
cleanup() {
    if [[ -n $relay ]]; then kill "$relay" 2>/dev/null || :; wait "$relay" 2>/dev/null || :; fi
    if [[ -n $server ]]; then kill "$server" 2>/dev/null || :; wait "$server" 2>/dev/null || :; fi
    rm -rf -- "$work"
}
trap cleanup EXIT
# Only substitute ports, so the shipped shapes are exercised without claiming fixed listeners.
read -r proxy debug < <(python3 - <<'PY'
import socket
with socket.socket() as a, socket.socket() as b:
    a.bind(('127.0.0.1', 0)); b.bind(('127.0.0.1', 0))
    print(a.getsockname()[1], b.getsockname()[1])
PY
)
sed "s/:18443/:$proxy/g" "$root/examples/config/pathwarden.yaml" > "$work/pathwarden.yaml"
sed "s/:18443/:$proxy/g" "$root/examples/config/agent.yaml" > "$work/agent.yaml"
mkdir "$work/mount"
cp "$work/agent.yaml" "$work/mount/relay.yaml"
clean=(env -i "PATH=$PATH" "HOME=$work" RUST_LOG=warn)
# The connected-tunnel gauge is exported by the admin metrics source; liveness alone is insufficient.
"${clean[@]}" PATHWARD_BOOTSTRAP_ADMIN_DIR="$work/admin" PATHWARD_JOIN_TOKEN="$(openssl rand -hex 32)" \
    PATHWARD_WEB_ADMIN_USER=admin PATHWARD_WEB_ADMIN_PASSWORD="$(openssl rand -hex 24)" \
    PATHWARD_PROXY_ADMIN_UI_ENABLED=true \
    PATHWARD_DEBUG_LISTEN_ADDR="127.0.0.1:$debug" "$bin/pathward-server" --dev \
    --config "$work/pathwarden.yaml" >"$work/server.log" 2>&1 & server=$!
wait_metric() {
    local metric=$1 child=$2
    for ((n=0; n<100; n++)); do
        kill -0 "$child" 2>/dev/null || break
        if curl -fsS --max-time 1 "http://127.0.0.1:$debug/metrics" 2>/dev/null | awk -v m="$metric" '$1==m && $2>=1 {hit=1} END{exit !hit}'; then return; fi
        sleep 0.1
    done
    echo "$metric not ready; configuration startup proof failed" >&2; return 1
}
wait_metric pathwarden_up "$server"
ctl=("${clean[@]}" "$bin/pathwardctl" --proxy-addr "localhost:$proxy" --cert "$work/admin/admin-cert.pem" --key "$work/admin/admin-key.pem" --trust "$work/admin/trust.json")
# A native DB URI is not a static app target. Exercise the explicit flags (server-side
# registration), then use the same node name for the valid file to prove no partial write.
if "${ctl[@]}" relay create --node-name app-agent-1 --role node,app \
    --app web=http://127.0.0.1:8080 --app ledger=postgres://operator:private-marker@db:5432 \
    >"$work/rejected" 2>&1; then
    echo 'unexpected native DB app registration' >&2; exit 1
fi
grep -Fq 'apps[1].uri' "$work/rejected"
if grep -Fq 'private-marker' "$work/rejected"; then echo 'URI leaked into diagnostic' >&2; exit 1; fi
"${ctl[@]}" relay ls | jq -e 'length == 0' >/dev/null
# Provision with the host file. Start the daemon with the byte-identical key as mounted by the chart.
token=$("${ctl[@]}" relay create --config "$work/agent.yaml" --role node,app |
    jq -er --arg endpoint "localhost:$proxy" 'select(.yaml | contains($endpoint)) | .token | select(length > 0)')
"${ctl[@]}" relay ls | jq -e 'any(.[]; .node_name == "app-agent-1" and ([.apps[] | [.name,.uri]] | sort) == [["metrics","http://127.0.0.1:9090"],["web","http://127.0.0.1:8080"]])' >/dev/null
cp "$work/admin/bootstrap-ca.pem" "$work/root-ca.pem"
"${clean[@]}" PATHWARD_JOIN_TOKEN="$token" "$bin/relay" --config "$work/mount/relay.yaml" \
    --ca "$work/root-ca.pem" --identity-dir "$work/identity" >"$work/relay.log" 2>&1 & relay=$!
wait_metric pathwarden_relays_connected "$relay"
printf 'v2 startup: server ready, both app definitions registered, enrolled relay connected\n'
