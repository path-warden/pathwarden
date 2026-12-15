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
SSH_ACCESS=127.0.0.1:33022
KUBE_ACCESS=127.0.0.1:33026
KUBE_UPSTREAM=127.0.0.1:34567
# The remote kube relay path (pathward-proxy-kube): its own upstream + local client-proxy port.
KUBE_RELAY_UPSTREAM=127.0.0.1:34568
LOCAL_KUBE=127.0.0.1:38460
TOKEN=e2e-token
WORK="$(mktemp -d)"
export HOME="$WORK/home"
pids=()
fail=0

cleanup() {
    for p in "${pids[@]}"; do kill -TERM "$p" 2>/dev/null; done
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
cargo build -q -p pw-join --example mint_k8s_join 2>&1 | tail -2

echo "== minting Kubernetes ServiceAccount join material =="
# The K8s SA join validates offline against a static JWKS, so the harness needs no kube-apiserver —
# only a signing key, its published JWKS, and JWTs signed by it (specs/kubernetes-serviceaccount-join).
# One invocation emits a matched JWKS + one allowlisted and one non-allowlisted token.
mkdir -p "$WORK/k8s"
./target/debug/examples/mint_k8s_join --out-dir "$WORK/k8s" \
    --issuer "https://kubernetes.default.svc" --audience "pathwarden" \
    good=system:serviceaccount:pathwarden:e2e \
    bad=system:serviceaccount:pathwarden:intruder
K8S_GOOD_JWT=$(cat "$WORK/k8s/good.jwt")
K8S_BAD_JWT=$(cat "$WORK/k8s/bad.jwt")

echo "== starting server =="
PATHWARD_BOOTSTRAP_ADMIN_DIR="$WORK/admin" \
    PATHWARD_AUTH_WORKLOAD_ISSUER_ENABLED=false \
    PATHWARD_DEV="true" PATHWARD_ENCRYPTION_KEY="e2e-stable-encryption-key" \
    PATHWARD_PROXY_LISTEN_ADDR="$PROXY" \
    PATHWARD_DEBUG_LISTEN_ADDR="$DEBUG" PATHWARD_JOIN_TOKEN="$TOKEN" \
    PATHWARD_JOIN_ROLES="node,app,proxy,bot,pathway-user,kube-user" \
    PATHWARD_JOIN_K8S_JWKS="$WORK/k8s/jwks.json" \
    PATHWARD_JOIN_K8S_ISSUER="https://kubernetes.default.svc" \
    PATHWARD_JOIN_K8S_AUDIENCES="pathwarden" \
    PATHWARD_JOIN_K8S_SUBJECTS="pathwarden:e2e" \
    PATHWARD_JOIN_K8S_ROLES="node,kube-user" \
    PATHWARD_PATHWAYS_ENABLED="true" PATHWARD_PATHWAYS_DEFAULT_BACKEND="mock" \
    PATHWARD_PATHWAYS_REQUIRE_TUNNEL="false" \
    PATHWARD_RECORDING_ENABLED="true" PATHWARD_RECORDING_RETENTION="30d" \
    PATHWARD_SSHACCESS_LISTEN="$SSH_ACCESS" PATHWARD_SSHACCESS_NODE="node-1" \
    PATHWARD_SSHACCESS_HOSTKEY_DIR="$WORK/ssh-host" \
    PATHWARD_KUBEACCESS_LISTEN="$KUBE_ACCESS" PATHWARD_KUBEACCESS_UPSTREAM="$KUBE_UPSTREAM" \
    PATHWARD_KUBEACCESS_CLUSTER="kube-1" PATHWARD_KUBEACCESS_ROLE_GROUPS="kube-user=developers,viewers" \
    ./target/debug/pathward-server >"$WORK/server.log" 2>&1 &
pids+=($!)

echo "== health =="
# Poll for readiness rather than a fixed sleep: the debug listener comes up last (after all service
# wiring), so a 200 here means the whole server — including the recording + retention wiring logged
# just before — is fully started.
code=000
for _ in $(seq 1 40); do
    code=$(curl -s -o /dev/null -w "%{http_code}" "http://$DEBUG/healthz" 2>/dev/null)
    [ "$code" = "200" ] && break
    sleep 0.5
done
check "$code" "200" "healthz returns 200"

echo "== session recording wiring (env-enabled) =="
# The recording subsystem is enabled purely via env (PATHWARD_RECORDING_*), exercising the
# config→recorder→retention-sweep wiring in the real binary (specs/session-recording tasks 2, 11).
rec=$(grep -c 'session recording enabled' "$WORK/server.log")
check "$rec" "1" "server enables session recording from env config"
sweep=$(grep -c 'recording retention sweep enabled' "$WORK/server.log")
check "$sweep" "1" "retention sweep starts when a retention period is configured"

echo "== single-port join via ALPN pathward-auth through proxy =="
body="{\"token\":\"$TOKEN\",\"method\":\"token\",\"target\":{\"kind\":\"node\",\"name\":\"n1\"}}"
req="POST /auth/v1/join HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: ${#body}\r\nConnection: close\r\n\r\n${body}"
join=$( { printf '%b' "$req"; sleep 2; } \
    | openssl s_client -alpn pathward-auth -servername localhost -verify_hostname localhost -verify_return_error -CAfile "$WORK/admin/bootstrap-ca.pem" -connect "127.0.0.1:${PROXY##*:}" -quiet -ign_eof 2>/dev/null | grep -c 'cert_pem')
check "$join" "1" "join through single-port proxy issues a cert"

echo "== Kubernetes ServiceAccount delegated join =="
# The real server read PATHWARD_JOIN_K8S_* at boot and built the join token from the minted JWKS.
k8scfg=$(grep -c 'Kubernetes ServiceAccount join enabled' "$WORK/server.log")
check "$k8scfg" "1" "server enables the Kubernetes join method from env config"

# An allowlisted ServiceAccount JWT joins over the wire and receives a cert (REQ-153/158/163).
kbody="{\"token\":\"$K8S_GOOD_JWT\",\"method\":\"kubernetes\",\"target\":{\"kind\":\"kubernetes_service_account\",\"name\":\"pathwarden:e2e\"}}"
kreq="POST /auth/v1/join HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nIdempotency-Key: k8s-e2e-good\r\nContent-Length: ${#kbody}\r\nConnection: close\r\n\r\n${kbody}"
kjoin=$( { printf '%b' "$kreq"; sleep 2; } \
    | openssl s_client -alpn pathward-auth -servername localhost -verify_hostname localhost -verify_return_error -CAfile "$WORK/admin/bootstrap-ca.pem" -connect "127.0.0.1:${PROXY##*:}" -quiet -ign_eof 2>/dev/null | grep -c 'cert_pem')
check "$kjoin" "1" "allowlisted ServiceAccount JWT joins via the kubernetes method"

# A syntactically-valid token for a non-allowlisted subject is denied — no cert issued (REQ-159).
bbody="{\"token\":\"$K8S_BAD_JWT\",\"method\":\"kubernetes\",\"target\":{\"kind\":\"kubernetes_service_account\",\"name\":\"pathwarden:e2e\"}}"
breq="POST /auth/v1/join HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nIdempotency-Key: k8s-e2e-bad\r\nContent-Length: ${#bbody}\r\nConnection: close\r\n\r\n${bbody}"
bjoin=$( { printf '%b' "$breq"; sleep 2; } \
    | openssl s_client -alpn pathward-auth -servername localhost -verify_hostname localhost -verify_return_error -CAfile "$WORK/admin/bootstrap-ca.pem" -connect "127.0.0.1:${PROXY##*:}" -quiet -ign_eof 2>/dev/null | grep -c 'cert_pem')
check "$bjoin" "0" "a non-allowlisted ServiceAccount subject is denied"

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
./target/debug/relay --config "$WORK/relay.yaml" --token "$TOKEN" --ca "$WORK/admin/bootstrap-ca.pem" \
    >"$WORK/relay.log" 2>&1 &
pids+=($!)
sleep 4
reg=$(grep -c 'relay tunnel registered' "$WORK/server.log")
check "$reg" "1" "relay registers in the proxy RelayPool"

echo "== end-user login + whoami + app JWT =="
./target/debug/pathward --proxy-addr "$PROXYH" login --token "$TOKEN" --node-name laptop --ca "$WORK/admin/bootstrap-ca.pem" >/dev/null 2>&1
who=$(./target/debug/pathward --proxy-addr "$PROXYH" whoami 2>/dev/null | grep -c 'user: laptop')
check "$who" "1" "pathward whoami shows the logged-in identity"
jwt=$(./target/debug/pathward --proxy-addr "$PROXYH" app --name grafana 2>/dev/null | grep -c 'eyJ')
check "$jwt" "1" "pathward app issues a JWT"
sshout=$(./target/debug/pathward --proxy-addr "$PROXYH" ssh laptop@node-1 2>/dev/null)
check "$(printf '%s' "$sshout" | grep -c 'ssh -i')" "1" "pathward ssh issues an SSH certificate"

echo "== SSH access on :3022 with recording (real ssh client) =="
# Drive the real openssh client against the access listener with the minted user certificate, run a
# command, and confirm the session was recorded (recording.closed audit) — the full record path.
sshkey=$(printf '%s\n' "$sshout" | sed -n 's/.*ssh -i \([^ ]*\).*/\1/p')
sshcert=$(printf '%s\n' "$sshout" | sed -n 's/.*CertificateFile=\([^ ]*\).*/\1/p')
sout=$(ssh -i "$sshkey" -o "CertificateFile=$sshcert" -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o LogLevel=ERROR \
    -p "${SSH_ACCESS##*:}" laptop@127.0.0.1 'echo hello-recorded' 2>/dev/null)
check "$(printf '%s' "$sout" | grep -c 'hello-recorded')" "1" "ssh to :3022 runs a command over the access service"
sleep 1
CTLADM="./target/debug/pathwardctl --proxy-addr $PROXYH --cert $WORK/admin/admin-cert.pem --key $WORK/admin/admin-key.pem --trust $WORK/admin/trust.json"
rec=$($CTLADM audit --kind recording.closed 2>/dev/null | grep -c 'recording.closed')
check "$rec" "1" "the SSH session was recorded (recording.closed audit)"

echo "== SSH host-cert provisioning + node inventory registration (task 11.1) =="
# The access service provisions a CA-signed host key + certificate (persisted 0600) and registers
# the node in inventory before serving (pathwarden-rust-port task 11.1).
prov=$(grep -c 'ssh host certificate provisioned' "$WORK/server.log")
check "$prov" "1" "the SSH access service provisions a host certificate from the CA"
key0600=$(stat -f '%Lp' "$WORK/ssh-host/ssh_host_key" 2>/dev/null || stat -c '%a' "$WORK/ssh-host/ssh_host_key" 2>/dev/null)
check "$key0600" "600" "the persisted host key is mode 0600"
node=$(grep -c 'ssh access node registered in inventory' "$WORK/server.log")
check "$node" "1" "the SSH node is registered in inventory"

echo "== kube access: mTLS terminate + cert identity + RBAC + impersonation (real client) =="
# Stand up a mock upstream API server that records the request headers it receives, then drive the
# kube listener with the logged-in user's client certificate. The service must verify the cert, derive
# identity from it (not a header), pass the RBAC kube check (the seeded kube-user role), and forward to
# the upstream injecting Impersonate-* headers (pathwarden-rust-port task 17.1 wiring; Requirement 12).
cat >"$WORK/kube_upstream.py" <<'PY'
import http.server, sys
logf = sys.argv[2]
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        open(logf, 'a').write(str(self.headers))
        self.send_response(200)
        self.send_header('Content-Length', '2')
        self.end_headers()
        self.wfile.write(b'ok')
    def log_message(self, *a):
        pass
http.server.HTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()
PY
python3 "$WORK/kube_upstream.py" "${KUBE_UPSTREAM##*:}" "$WORK/kube-upstream.log" &
pids+=($!)
# Wait for the mock upstream and the kube listener to accept TCP before driving a request.
for _ in $(seq 1 40); do (exec 3<>"/dev/tcp/127.0.0.1/${KUBE_UPSTREAM##*:}") 2>/dev/null && break; sleep 0.25; done
for _ in $(seq 1 40); do (exec 3<>"/dev/tcp/127.0.0.1/${KUBE_ACCESS##*:}") 2>/dev/null && break; sleep 0.25; done
CLIENT_CERT="$HOME/.pathward/keys/pathwarden/tls-cert.pem"
CLIENT_KEY="$HOME/.pathward/keys/pathwarden/tls-key.pem"
kout=$(curl -sk --http1.1 --cert "$CLIENT_CERT" --key "$CLIENT_KEY" \
    "https://127.0.0.1:${KUBE_ACCESS##*:}/api" 2>/dev/null)
check "$kout" "ok" "kube mTLS request is forwarded to the upstream API server"
imp=$(grep -c 'Impersonate-User: laptop' "$WORK/kube-upstream.log")
check "$imp" "1" "the kube service injects Impersonate-User from the verified certificate"
grp=$(grep -c 'Impersonate-Group: developers' "$WORK/kube-upstream.log")
check "$grp" "1" "the kube service injects the mapped Impersonate-Group headers"
kreg=$(grep -c 'kube access cluster registered in inventory' "$WORK/server.log")
check "$kreg" "1" "the kube cluster is registered in inventory"

echo "== kube: finite local bridge with derived Kubernetes identity (Requirement 12.3) =="
# kubectl receives only a loopback endpoint; the owned proxy refreshes finite trust
# and terminates held streams at the immutable source/view deadline.
./target/debug/pathward --proxy-addr "$PROXYH" kube --listen 127.0.0.1:38461 \
    >"$WORK/direct-kube.log" 2>&1 &
pids+=($!)
for _ in $(seq 1 40); do grep -q 'kube proxy listening' "$WORK/direct-kube.log" && break; sleep 0.25; done
kubeconfig_path="$HOME/.pathward/keys/pathwarden/kubeconfig"
direct_endpoint=$(sed -n 's/^[[:space:]]*server: //p' "$kubeconfig_path")
direct_reply=$(curl -s --max-time 3 "$direct_endpoint/api" 2>/dev/null)
check "$direct_reply" "ok" "the generated kubeconfig reaches the authenticated kube upstream through its local bridge"

echo "== kube exec/portforward audit events (Requirement 12.4) =="
# A request to the pod exec subresource path is classified + audited (kube.exec / kube.exec.end),
# independent of the streaming upgrade protocol. Drive one via the kube listener with the user cert.
curl -sk --http1.1 --cert "$CLIENT_CERT" --key "$CLIENT_KEY" \
    "https://127.0.0.1:${KUBE_ACCESS##*:}/api/v1/namespaces/prod/pods/web-0/exec?command=sh" \
    >/dev/null 2>&1
sleep 0.5
kexec=$($CTLADM audit --kind kube.exec 2>/dev/null | grep -c 'kube.exec')
check "$kexec" "1" "a kube exec request emits a kube.exec audit event"
kend=$($CTLADM audit --kind kube.exec.end 2>/dev/null | grep -c 'kube.exec.end')
check "$kend" "1" "the kube exec session emits a kube.exec.end audit event"

echo "== kube remote relay path: user -> proxy (pathward-proxy-kube) -> reverse tunnel -> relay (Requirement 12) =="
# A dedicated kube relay dials the proxy over the reverse tunnel and forwards kube requests to its own
# upstream API server with impersonation. The user reaches it through the SINGLE proxy port via a local
# kube proxy (kubectl cannot speak the custom ALPN), proving the remote path end to end.
#
# This upstream also models the interactive exec path: a request carrying `Connection: Upgrade` gets a
# 101 Switching Protocols and the socket then raw-echoes every byte, so we can prove the forwarder
# splices the two connections and streams both directions (not just Content-Length framed responses).
cat >"$WORK/kube_stream_upstream.py" <<'PY'
import socket, sys
port = int(sys.argv[1]); logf = sys.argv[2]
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(('127.0.0.1', port)); srv.listen(16)
while True:
    conn, _ = srv.accept()
    try:
        data = b''
        while b'\r\n\r\n' not in data:
            c = conn.recv(4096)
            if not c:
                break
            data += c
        head = data.split(b'\r\n\r\n', 1)[0]
        open(logf, 'a').write(head.decode('latin1'))
        if b'upgrade' in head.lower():
            conn.sendall(b'HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: SPDY/3.1\r\n\r\n')
            while True:
                b = conn.recv(4096)
                if not b:
                    break
                conn.sendall(b)
        else:
            conn.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok')
    except Exception:
        pass
    finally:
        conn.close()
PY
python3 "$WORK/kube_stream_upstream.py" "${KUBE_RELAY_UPSTREAM##*:}" "$WORK/kube-relay-upstream.log" &
pids+=($!)
for _ in $(seq 1 40); do (exec 3<>"/dev/tcp/127.0.0.1/${KUBE_RELAY_UPSTREAM##*:}") 2>/dev/null && break; sleep 0.25; done

# Mint a single-use join token that grants ONLY the `kube-relay` role (so the app relay above is not
# misrouted as a kube relay), then start the relay in kube mode against its upstream.
relprov=$($CTLADM relay create --node-name kube-relay-e2e --role kube-relay \
    --app dummy=tcp://127.0.0.1:1 --ttl-secs 3600 2>/dev/null)
kube_relay_token=$(printf '%s' "$relprov" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])' 2>/dev/null)
check "$([ -n "$kube_relay_token" ] && echo yes)" "yes" "admin mints a kube-relay join token"
./target/debug/relay --proxy-addr "localhost:${PROXY##*:}" --proxy-sni localhost \
    --node-name kube-relay-e2e --token "$kube_relay_token" --ca "$WORK/admin/bootstrap-ca.pem" \
    --kube-upstream "$KUBE_RELAY_UPSTREAM" --kube-cluster kube-1 --kube-role kube-user \
    --kube-role-groups "kube-user=developers,viewers" >"$WORK/kube-relay.log" 2>&1 &
pids+=($!)
for _ in $(seq 1 40); do grep -q 'kube relay tunnel registered' "$WORK/server.log" && break; sleep 0.25; done
krelreg=$(grep -c 'kube relay tunnel registered' "$WORK/server.log")
check "$krelreg" "1" "the kube relay registers in the proxy RelayPool"

# Start the local kube proxy (uses the logged-in user's certificate as the tunnel client cert).
./target/debug/pathward --proxy-addr "localhost:${PROXY##*:}" kube --proxy \
    --listen "$LOCAL_KUBE" --proxy-sni localhost >"$WORK/local-kube.log" 2>&1 &
pids+=($!)
for _ in $(seq 1 40); do grep -q 'kube proxy listening' "$WORK/local-kube.log" && break; sleep 0.25; done
lkc=$(grep -c 'kube proxy listening' "$WORK/local-kube.log")
check "$lkc" "1" "the local kube proxy starts and writes a kubeconfig"

# Drive a request through the local proxy → single proxy port → tunnel → relay → upstream.
rkout=$(curl -s "http://${LOCAL_KUBE}/api" 2>/dev/null)
check "$rkout" "ok" "a kube request traverses the remote relay path to the upstream API server"
rimp=$(grep -c 'Impersonate-User: laptop' "$WORK/kube-relay-upstream.log")
check "$rimp" "1" "the remote relay injects Impersonate-User from the forwarded certificate"
rgrp=$(grep -c 'Impersonate-Group: developers' "$WORK/kube-relay-upstream.log")
check "$rgrp" "1" "the remote relay injects the mapped Impersonate-Group headers"

# Interactive exec streaming: an Upgrade request must yield a 101 and then stream raw bytes both ways
# through local proxy -> proxy port -> tunnel -> relay -> upstream (Requirement 12.4). curl can't drive a
# post-upgrade bidirectional stream, so a tiny raw-socket client does: send an upgrade, read the 101,
# write a frame, and expect it echoed back verbatim.
cat >"$WORK/kube_stream_client.py" <<'PY'
import socket, sys
host, port = sys.argv[1].split(':')
s = socket.socket(); s.connect((host, int(port)))
s.sendall(
    b'POST /api/v1/namespaces/prod/pods/web-0/exec?command=sh HTTP/1.1\r\n'
    b'Host: kube\r\nConnection: Upgrade\r\nUpgrade: SPDY/3.1\r\nContent-Length: 0\r\n\r\n')
buf = b''
while b'\r\n\r\n' not in buf:
    c = s.recv(4096)
    if not c:
        break
    buf += c
if b'101' not in buf.split(b'\r\n', 1)[0]:
    print('NO101'); sys.exit(0)
s.sendall(b'ping-stream')
data = b''
while len(data) < len(b'ping-stream'):
    c = s.recv(4096)
    if not c:
        break
    data += c
print('STREAM_OK' if data == b'ping-stream' else 'BAD:' + data.decode('latin1'))
PY
rstream=$(python3 "$WORK/kube_stream_client.py" "$LOCAL_KUBE" 2>/dev/null)
check "$rstream" "STREAM_OK" "an exec Upgrade streams raw bytes bidirectionally through the remote relay"

# The remote relay ships the exec audit event back to the durable cluster audit store, tagged with the
# relay identity (`relay: kube-relay-e2e`) so it is distinguishable from the co-located exec above
# (Requirement 12.4). Shipping is fire-and-forget, so poll the audit endpoint briefly.
rsexec=0
for _ in $(seq 1 40); do
    rsexec=$($CTLADM audit --kind kube.exec 2>/dev/null | grep -c 'kube-relay-e2e')
    [ "$rsexec" -ge 1 ] && break
    sleep 0.25
done
check "$([ "$rsexec" -ge 1 ] && echo yes)" "yes" "the remote relay ships the exec audit event to the durable auth store"

echo "== pathways: create + list + get + delete (mock backend) =="
PW="./target/debug/pathward --proxy-addr $PROXYH"
created=$($PW pathway create --backend mock 2>/dev/null)
check "$(echo "$created" | grep -c 'is ready')" "1" "pathway create returns a Ready pathway"
pwid=$(echo "$created" | sed -n 's/^pathway \([^ ]*\) is .*/\1/p')
lst=$($PW pathway list 2>/dev/null | grep -c "$pwid")
check "$lst" "1" "pathway list shows the created pathway"
got=$($PW pathway get "$pwid" 2>/dev/null | grep -c '"status": "ready"')
check "$got" "1" "pathway get reports ready status"
adm=$(./target/debug/pathwardctl --proxy-addr "$PROXYH" --cert "$WORK/admin/admin-cert.pem" --key "$WORK/admin/admin-key.pem" --trust "$WORK/admin/trust.json" pathway list 2>/dev/null | grep -c "$pwid")
check "$adm" "1" "pathwardctl admin sees the pathway across owners"
del=$($PW pathway delete "$pwid" 2>/dev/null | grep -c "deleted pathway $pwid")
check "$del" "1" "pathway delete tears it down"

echo "== SSH live-session lock kill (real ssh client, Requirement 11.5 / task 11.4) =="
# Start a long-lived SSH session, confirm it is live, then lock the principal and assert the wired
# :3022 access service tears down the IN-FLIGHT session (not merely refusing new connections). Runs
# last among laptop operations so locking `laptop` cannot affect earlier checks.
ssh -i "$sshkey" -o "CertificateFile=$sshcert" -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o LogLevel=ERROR \
    -p "${SSH_ACCESS##*:}" laptop@127.0.0.1 'sleep 30' >/dev/null 2>&1 &
sshpid=$!
sleep 2  # allow auth + session establishment (the lock watcher starts on successful auth)
livebefore=$(kill -0 "$sshpid" 2>/dev/null && echo yes || echo no)
check "$livebefore" "yes" "the interactive SSH session is live before the lock"
$CTLADM lock create --user laptop --reason e2e-live-kill >/dev/null 2>&1
killed=no
for _ in $(seq 1 20); do
    if ! kill -0 "$sshpid" 2>/dev/null; then killed=yes; break; fi
    sleep 0.25
done
check "$killed" "yes" "creating a lock tears down the live SSH session (Requirement 11.5)"
wait "$sshpid" 2>/dev/null

echo "== admin: lock + audit via pathwardctl =="
CTL="./target/debug/pathwardctl --proxy-addr $PROXYH --cert $WORK/admin/admin-cert.pem --key $WORK/admin/admin-key.pem --trust $WORK/admin/trust.json"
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
