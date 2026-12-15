#!/usr/bin/env bash
# Destructive scenarios below are confined to a NEW, private, temporary database.
# Never accept a database URL, admin credential, or endpoint from the operator's environment.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
cargo build --locked -p pathward-server -p pathwardctl -p pw-relay-bin
cargo build --locked -p pathward-server --example qualification_login
bin=$(cargo metadata --no-deps --format-version 1 | jq -er .target_directory)/debug
work=$(mktemp -d)
a='' b='' pg='' client=''
cleanup() {
  for pid in "$client" "$b" "$a"; do
    if [[ -n $pid ]]; then kill "$pid" 2>/dev/null || :; wait "$pid" 2>/dev/null || :; fi
  done
  if [[ -n $pg ]]; then docker rm -f "$pg" >/dev/null; fi
  rm -rf -- "$work"
}
trap cleanup EXIT
# Do not run fault injection on a remote Docker context.
unset DOCKER_CONTEXT
export DOCKER_HOST=unix:///var/run/docker.sock
pass=$(openssl rand -hex 32)
pg=$(POSTGRES_PASSWORD="$pass" docker run --pull=never --rm -d -e POSTGRES_PASSWORD \
  --tmpfs /var/lib/postgresql/data -p 127.0.0.1::5432 postgres:16-alpine)
port=$(docker port "$pg" 5432/tcp | cut -d: -f2)
for ((i=0; i<120; i++)); do
  if docker exec "$pg" pg_isready -q -h 127.0.0.1 -U postgres; then break; fi
  sleep 0.25
done
((i < 120)) || { echo 'Disposable PostgreSQL did not start' >&2; exit 1; }
read -r pa da pb db peer_a peer_b < <(python3 - <<'PY'
import socket
sockets = [socket.socket() for _ in range(6)]
for s in sockets: s.bind(('127.0.0.1', 0))
print(*(s.getsockname()[1] for s in sockets))
PY
)
# One isolated destination cluster with distinct process directories. Only A exports a local
# admin identity for this drill; it never goes into the database container or B's directory.
pg_url="postgres://postgres:$pass@127.0.0.1:$port/postgres"
shared=(env -i "PATH=$PATH" "HOME=$work" PATHWARD_CLUSTER_NAME=wp7 PATHWARD_MULTI_INSTANCE=true
  PATHWARD_AUTH_WORKLOAD_ISSUER_ENABLED=false
  "PATHWARD_PROXY_ADMIN_UI_ENABLED=true"
  "PATHWARD_PG_URL=$pg_url"
  "PATHWARD_ENCRYPTION_KEY=$(openssl rand -hex 32)" "PATHWARD_JOIN_TOKEN=$(openssl rand -hex 32)"
  PATHWARD_WEB_ADMIN_USER=lab-recovery "PATHWARD_WEB_ADMIN_PASSWORD=$(openssl rand -hex 32)")
start() {
  local proxy=$1 debug=$2 dir=$3; shift 3
  "${shared[@]}" "PATHWARD_PROXY_LISTEN_ADDR=127.0.0.1:$proxy" "PATHWARD_PROXY_PUBLIC_ADDR=localhost:$proxy" \
    "PATHWARD_DEBUG_LISTEN_ADDR=127.0.0.1:$debug" "PATHWARD_PROXY_DATA_DIR=$work/$dir" "$@" \
    "$bin/pathward-server" >"$work/$dir.log" 2>&1 & started=$!
}
ready() {
  curl --silent --noproxy '*' --http1.1 --max-time 2 --cacert "$work/admin/bootstrap-ca.pem" \
    --output /dev/null --write-out '%{http_code}' "https://localhost:$1/readyz"
}
wait_ready() {
  local pid=$1 proxy=$2
  for ((n=0; n<150; n++)); do
    kill -0 "$pid" || { echo "Server exited before readiness ($proxy)" >&2; return 1; }
    if [[ -s $work/admin/bootstrap-ca.pem && $(ready "$proxy") == 200 ]]; then return; fi
    sleep 0.2
  done
  echo "Server readiness deadline exceeded ($proxy)" >&2; return 1
}
ctl() {
  local port=$1; shift
  env -i "PATH=$PATH" "HOME=$work" "$bin/pathwardctl" --proxy-addr "localhost:$port" \
    --cert "$work/admin/admin-cert.pem" --key "$work/admin/admin-key.pem" --trust "$work/admin/trust.json" "$@"
}
python3 test/wp7-replica-routing.py configure "$work" "$peer_a" "$peer_b"
start "$pa" "$da" a "PATHWARD_BOOTSTRAP_ADMIN_DIR=$work/admin" PATHWARD_RECORDING_ENABLED=true "PATHWARD_REPLICA_PEER_CONFIG=$work/a.json"; a=$started; wait_ready "$a" "$pa"
ctl "$pa" role create wp7-control --allow role:list >/dev/null
start "$pb" "$db" b PATHWARD_RECORDING_ENABLED=true "PATHWARD_REPLICA_PEER_CONFIG=$work/b.json"; b=$started; wait_ready "$b" "$pb"
ctl "$pb" role ls | jq -e 'any(.[]; .name == "wp7-control")' >/dev/null
echo '== independent recording handles: live writer then expired recovery =='
PATHWARD_TEST_PG_URL="$pg_url" cargo test --locked -p pw-recording --test backend_matrix \
  pg_independent_handles_recover_expired_writer -- --ignored --exact --nocapture
# This fixture has no external operator. Lock the subject of the very certificate that just
# succeeded on B. A refused TCP connection or stale certificate is NOT a successful denial.
python3 test/wp7-replica-routing.py access "$work" "$bin" "$pa" "$pb" "$da" "$db" & client=$!
for ((n=0; n<300; n++)); do
  [[ ! -f $work/ready-for-owner-loss ]] || break
  kill -0 "$client" || { wait "$client"; exit 1; }
  sleep 0.1
done
[[ -f $work/ready-for-owner-loss ]] || { echo 'Relay did not reach fault injection point' >&2; exit 1; }
assert_denied() {
  python3 - "$work/admin" "$pb" <<'PY'
import http.client, pathlib, socket, ssl, sys
admin = pathlib.Path(sys.argv[1])
tls = ssl.create_default_context(cafile=str(admin / 'bootstrap-ca.pem'))
tls.load_cert_chain(admin / 'admin-cert.pem', admin / 'admin-key.pem')
tls.set_alpn_protocols(['pathward-auth'])
with socket.create_connection(('127.0.0.1', int(sys.argv[2])), timeout=3) as raw:
    with tls.wrap_socket(raw, server_hostname='localhost') as conn:
        if conn.selected_alpn_protocol() != 'pathward-auth':
            sys.exit('Native auth protocol was not selected')
        conn.sendall(b'GET /auth/v1/roles HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n')
        response = http.client.HTTPResponse(conn)
        response.begin()
        if response.status != 403:
            sys.exit(f'Expected locked credential denial, received {response.status}')
PY
}
assert_denied
start_ns=$(date +%s%N)
kill -KILL "$a"; wait "$a" 2>/dev/null || :; a=''
[[ $(ready "$pb") == 200 ]]; assert_denied
elapsed_ms=$(( ($(date +%s%N) - start_ns) / 1000000 ))
wait "$client"; client=''
docker pause "$pg" >/dev/null
if [[ $(ready "$pb") == 200 ]]; then
  docker unpause "$pg" >/dev/null
  echo 'B remained Ready with its authority store unavailable' >&2; exit 1
fi
docker unpause "$pg" >/dev/null
python3 test/wp7-recorded-server.py "$bin/pathward-server"
printf 'PostgreSQL drill PASS: A-only relay reached through B, live lock, original relay reconnected, revocation persisted; surviving B readiness and denial sampled in %d ms after A loss. Server-owned SSH recording recovered and audited. Not a Kubernetes HA or seamless session failover claim.\n' "$elapsed_ms"
