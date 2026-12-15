#!/usr/bin/env bash
# Two independent durable clusters: enroll, immediately refresh, then allow/deny real HTTP traffic.
set -euo pipefail
umask 077

bin=$(realpath "${1:?usage: bash test/wp8-federation.sh <binary-directory>}")
[[ -x "$bin/pathward-server" && -x "$bin/pathwardctl" && -x "$bin/pathward" && -x "$bin/relay" ]] || {
    echo "binary directory must contain executable pathward-server, pathwardctl, pathward and relay" >&2
    exit 2
}
for cmd in curl python3 openssl jq; do command -v "$cmd" >/dev/null; done

work=$(mktemp -d)
root_pid='' leaf_pid='' relay='' target=''
cleanup() {
    for pid in "$relay" "$target" "$leaf_pid" "$root_pid"; do
        [[ -n $pid ]] || continue
        kill "$pid" 2>/dev/null || :
        wait "$pid" 2>/dev/null || :
    done
    rm -rf -- "$work"
}
trap cleanup EXIT
mkdir -p "$work/root/data" "$work/leaf/data" "$work/root/admin" "$work/leaf/admin"

read -r root_proxy root_debug leaf_proxy leaf_debug < <(python3 - <<'PY'
import socket
sockets = [socket.socket() for _ in range(4)]
for sock in sockets: sock.bind(('127.0.0.1', 0))
print(*(sock.getsockname()[1] for sock in sockets))
PY
)
common=(env -i "PATH=$PATH" "HOME=$work" RUST_LOG=warn)
start() {
    local cluster=$1 proxy=$2 debug=$3
    "${common[@]}" PATHWARD_CLUSTER_NAME="$cluster" \
        PATHWARD_AUTH_WORKLOAD_ISSUER_ENABLED=false \
        PATHWARD_PROXY_DATA_DIR="$work/$cluster/data" \
        PATHWARD_BOOTSTRAP_ADMIN_DIR="$work/$cluster/admin" \
        PATHWARD_ENCRYPTION_KEY="$(openssl rand -hex 32)" \
        PATHWARD_JOIN_TOKEN="$(openssl rand -hex 32)" \
        PATHWARD_WEB_ADMIN_USER=admin PATHWARD_WEB_ADMIN_PASSWORD="$(openssl rand -hex 24)" \
        PATHWARD_PROXY_ADMIN_UI_ENABLED=true \
        PATHWARD_PROXY_LISTEN_ADDR="127.0.0.1:$proxy" PATHWARD_PROXY_PUBLIC_ADDR="localhost:$proxy" \
        PATHWARD_DEBUG_LISTEN_ADDR="127.0.0.1:$debug" \
        "$bin/pathward-server" >"$work/$cluster/server.log" 2>&1 &
}
ready() {
    local cluster=$1 port=$2
    [[ -s "$work/$cluster/admin/bootstrap-ca.pem" ]] || return 1
    curl --silent --noproxy '*' --http1.1 --max-time 2 \
        --cacert "$work/$cluster/admin/bootstrap-ca.pem" \
        --output /dev/null --write-out '%{http_code}' "https://localhost:$port/readyz" | grep -qx 200
}
wait_ready() {
    local cluster=$1 pid=$2 port=$3
    for ((n=0; n<150; n++)); do
        kill -0 "$pid" 2>/dev/null || { echo "$cluster exited before readiness" >&2; return 1; }
        ready "$cluster" "$port" && return 0
        sleep 0.2
    done
    echo "$cluster readiness deadline exceeded" >&2
    return 1
}
ctl() {
    local cluster=$1 port=$2; shift 2
    env -i "PATH=$PATH" "HOME=$work" "$bin/pathwardctl" --proxy-addr "localhost:$port" \
        --cert "$work/$cluster/admin/admin-cert.pem" --key "$work/$cluster/admin/admin-key.pem" \
        --trust "$work/$cluster/admin/trust.json" "$@"
}

start root "$root_proxy" "$root_debug"; root_pid=$!
wait_ready root "$root_pid" "$root_proxy"
start leaf "$leaf_proxy" "$leaf_debug"; leaf_pid=$!
wait_ready leaf "$leaf_pid" "$leaf_proxy"

# Export the root's two public trust anchors independently of the join response.
cp "$work/root/admin/bootstrap-ca.pem" "$work/root-ca.pem"
jq -jer '.recovery_ca_pem' "$work/root/admin/trust.json" >"$work/root-recovery-ca.pem"
[[ -s "$work/root-ca.pem" && -s "$work/root-recovery-ca.pem" ]] || { echo 'root trust anchors missing' >&2; exit 1; }

token_json=$(ctl root "$root_proxy" federation token --ttl-secs 600)
token=$(jq -er '.token | select(length > 0)' <<<"$token_json")
root_addr=$(jq -er '.root_addr | select(length > 0)' <<<"$token_json")
tunnel_addr=$(jq -er '.tunnel_addr | select(length > 0)' <<<"$token_json")
root_name=$(jq -er '.cluster_name | select(length > 0)' <<<"$token_json")
join_leaf() {
    ctl leaf "$leaf_proxy" federation join --name "$root_name" --root-addr "$root_addr" \
        --tunnel-addr "$tunnel_addr" --root-ca-file "$1" \
        --root-recovery-ca-file "$work/root-recovery-ca.pem" --token "$token" --map 'admin=admin'
}
# Wrong live TLS CA: no token disclosure, consumption or trust record on either side.
if join_leaf "$work/leaf/admin/bootstrap-ca.pem" >"$work/rejected" 2>&1; then
    echo 'join accepted the wrong root TLS CA' >&2; exit 1
fi
ctl root "$root_proxy" federation ls | jq -e '.clusters == []' >/dev/null
ctl leaf "$leaf_proxy" federation trusted | jq -e '.clusters == []' >/dev/null
join_leaf "$work/root-ca.pem"
unset token token_json
ctl leaf "$leaf_proxy" federation trusted | jq -e --arg name "$root_name" 'any(.clusters[]; .name == $name)' >/dev/null

# The first remote trust refresh is the historical failure point. Require both processes to
# remain alive and ready, and require the root's connected-tunnel metric before app traffic.
wait_ready root "$root_pid" "$root_proxy"
wait_ready leaf "$leaf_pid" "$leaf_proxy"
for ((n=0; n<100; n++)); do
    if curl --silent --fail --max-time 1 "http://127.0.0.1:$root_debug/metrics" 2>/dev/null |
        awk '$1 == "pathwarden_relays_connected" && $2 >= 1 {found=1} END {exit !found}'; then
        break
    fi
    kill -0 "$root_pid" 2>/dev/null && kill -0 "$leaf_pid" 2>/dev/null || {
        echo 'server exited while waiting for root tunnel' >&2; exit 1;
    }
    sleep 0.2
done
(( n < 100 )) || { echo 'root tunnel did not become online' >&2; exit 1; }

# Serve a marker on an actual HTTP origin. Publish its port only after binding.
python3 - "$work" <<'PY' &
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import sys
w = Path(sys.argv[1])
class Target(BaseHTTPRequestHandler):
    def do_GET(self):
        with (w / 'hits').open('a') as hits: print(self.path, file=hits)
        body = b'wp8-leaf-origin'
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args): pass
server = HTTPServer(('127.0.0.1', 0), Target)
(w / 'target.port').write_text(str(server.server_port))
server.serve_forever()
PY
target=$!
for ((n=0; n<50; n++)); do [[ -s "$work/target.port" ]] && break; sleep 0.1; done
port=$(<"$work/target.port")
cat >"$work/agent.yaml" <<EOF
version: v2
pathwarden:
  nodename: wp8-app-relay
  proxy_server: localhost:$leaf_proxy
  proxy_sni: localhost
app_service:
  apps:
    - name: wp8-allowed
      uri: http://127.0.0.1:$port
EOF
relay_token=$(ctl leaf "$leaf_proxy" relay create --config "$work/agent.yaml" --role node,app | jq -er .token)
"${common[@]}" PATHWARD_JOIN_TOKEN="$relay_token" "$bin/relay" --config "$work/agent.yaml" \
    --ca "$work/leaf/admin/bootstrap-ca.pem" --identity-dir "$work/relay-id" >"$work/relay.log" 2>&1 &
relay=$!
for ((n=0; n<100; n++)); do
    kill -0 "$relay"
    if curl -fsS --max-time 1 "http://127.0.0.1:$leaf_debug/metrics" |
        awk '$1=="pathwarden_relays_connected" && $2>=1 {found=1} END{exit !found}'; then break; fi
    sleep 0.1
done
(( n < 100 )) || { echo 'leaf app relay failed to connect' >&2; exit 1; }
keys="$work/.pathward/keys/root"
mkdir -p "$keys"
cp "$work/root/admin/admin-cert.pem" "$keys/tls-cert.pem"
cp "$work/root/admin/admin-key.pem" "$keys/tls-key.pem"
cp "$work/root/admin/trust.json" "$keys/trust.json"
for app in wp8-allowed wp8-denied; do
    "${common[@]}" "$bin/pathward" --cluster root --proxy-addr "localhost:$root_proxy" \
        cluster --cluster leaf --app "$app"
    python3 - "$root_proxy" "$work/root-ca.pem" "$keys" "$app" <<'PY'
from http.client import HTTPResponse, RemoteDisconnected
from pathlib import Path
import socket, ssl, sys
port, ca, keys, app = sys.argv[1:]
ctx = ssl.create_default_context(cafile=ca)
ctx.load_cert_chain(Path(keys) / 'cluster-leaf-cert.pem', Path(keys) / 'cluster-leaf-key.pem')
ctx.set_alpn_protocols(['pathward-proxy-app'])
with socket.create_connection(('localhost', int(port)), timeout=5) as tcp, \
     ctx.wrap_socket(tcp, server_hostname='localhost') as stream:
    assert stream.selected_alpn_protocol() == 'pathward-proxy-app'
    stream.sendall(f'GET /{app} HTTP/1.1\r\nHost: {app}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'.encode())
    response = HTTPResponse(stream)
    try:
        response.begin()
    except (RemoteDisconnected, ConnectionResetError):
        if app != 'wp8-denied': raise
    else:
        if app == 'wp8-allowed':
            assert response.status == 200 and response.read() == b'wp8-leaf-origin'
        else:
            assert response.status in (403, 404), response.status
PY
done
[[ $(<"$work/hits") == '/wp8-allowed' ]]
ready root "$root_proxy"; ready leaf "$leaf_proxy"
echo 'WP8 federation PASS: first refresh, root-to-leaf HTTP allow, unknown app denied before origin'
