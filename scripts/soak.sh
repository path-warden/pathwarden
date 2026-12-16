#!/usr/bin/env bash
# Load/soak validation harness (Phase 3 #15, specs/load-soak-validation; REQ-234..250).
#
# Drives the REAL binaries (like test/e2e.sh): boots one or more pathward-server instances, provisions a
# relay fleet, sustains session + reverse-tunnel churn for a duration, samples the server's /metrics, and
# emits a PASS/FAIL verdict against thresholds. Single-instance is the default; multi-instance Postgres
# HA mode is opt-in (SOAK_INSTANCES>1 + PATHWARD_PG_URL). See docs/installation/operations/load-testing.md for methodology.
#
# Parameters (env, with defaults):
#   SOAK_RELAYS=3               relays provisioned + connected
#   SOAK_SESSIONS=5             concurrent churned session workers (repeated logins)
#   SOAK_DURATION_SECS=60       run length
#   SOAK_SAMPLE_SECS=5          /metrics sample interval
#   SOAK_INSTANCES=1            server instances (>1 => Postgres HA mode)
#   SOAK_SMOKE=                 when 1: relays=1, sessions=2, duration=10s (fast self-check)
#   SOAK_MAX_AUTH_FAILURE_RATE=0  FAIL if auth_failures grows by more than this over the run
#   SOAK_KILL_LEADER=           HA-only: terminate instance 0 mid-run and promote instance 1
#   PATHWARD_PG_URL=            required when SOAK_INSTANCES>1
#   SOAK_SELFTEST=1             run only the verdict-discrimination self-check (no boot) and exit
#   SOAK_ECHO_DEBUG=<file>      diagnostic: dump the tunnel echo bytes + component log tails
set -uo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
if [ -f "$HOME/.cargo/env" ]; then . "$HOME/.cargo/env"; fi

# ---- parameters (REQ-234, REQ-245) ----
RELAYS="${SOAK_RELAYS:-3}"
SESSIONS="${SOAK_SESSIONS:-5}"
DURATION="${SOAK_DURATION_SECS:-60}"
SAMPLE="${SOAK_SAMPLE_SECS:-5}"
INSTANCES="${SOAK_INSTANCES:-1}"
MAX_FAIL_RATE="${SOAK_MAX_AUTH_FAILURE_RATE:-0}"
KILL_LEADER="${SOAK_KILL_LEADER:-}"
if [ "${SOAK_SMOKE:-}" = "1" ]; then
    RELAYS=1; SESSIONS=2; DURATION=10; SAMPLE=2
fi

TOKEN="soak-token"
WORK="$(mktemp -d)"
export CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"
export RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}"
export HOME="$WORK/home"
mkdir -p "$HOME"
pids=()
verdict_fail=0
SERIES="$WORK/metrics.series"
TUNNEL_ECHO_INITIAL="not-probed"
TUNNEL_ECHO_POST="not-probed"
TUNNEL_ECHO="not-probed"

log() { echo "== $* =="; }
fail_out() { echo "SOAK: FAIL — $1" >&2; }

cleanup() {
    local p deadline
    # Every child is recorded when spawned; never match process names globally because
    # unrelated retained fixtures may use the same debug binaries.
    for p in "${pids[@]}"; do
        kill -TERM "$p" 2>/dev/null || true
    done
    deadline=$((SECONDS + 10))
    while [ "$SECONDS" -lt "$deadline" ]; do
        local alive=0
        for p in "${pids[@]}"; do
            if kill -0 "$p" 2>/dev/null; then alive=1; break; fi
        done
        [ "$alive" -eq 0 ] && break
        sleep 0.1
    done
    for p in "${pids[@]}"; do
        kill -KILL "$p" 2>/dev/null || true
    done
    wait 2>/dev/null || true
    if [ "${SOAK_KEEP_ARTIFACTS:-0}" = "1" ] || [ "$verdict_fail" -ne 0 ]; then
        printf '%s\n' "$WORK"
    else
        rm -rf "$WORK"
    fi
}
trap cleanup EXIT

# Port layout: instance i uses base 39000 + i*100 (+25 auth, +43 proxy, +34 debug).
auth_addr() { echo "127.0.0.1:$((39000 + $1 * 100 + 25))"; }
proxy_port() { echo "$((39000 + $1 * 100 + 43))"; }
debug_addr() { echo "127.0.0.1:$((39000 + $1 * 100 + 34))"; }
client_proxy() {
    if [ "$INSTANCES" -gt 1 ]; then echo "localhost:39743"
    else echo "localhost:$(proxy_port 0)"; fi
}

# Prometheus counter/gauge value by exact metric name (0 if absent).
metric() { # $1=debug_addr $2=name
    curl -s "http://$1/metrics" 2>/dev/null | awk -v n="$2" '$1==n {print $2; found=1} END{if(!found) print 0}' | head -1
}

# ---- preflight (REQ-236, REQ-243) ----
preflight() {
    log "preflight: building binaries"
    if ! cargo build -q -p pathward-server -p pathward -p pathwardctl -p pw-relay-bin -p pw-connector-bin -p pw-mock-bin 2>&1 | tail -2; then
        fail_out "binary build failed"; exit 1
    fi
    for b in pathward-server pathward pathwardctl relay connector pathward-mock; do
        if [ ! -x "./target/debug/$b" ]; then fail_out "missing binary: $b"; exit 1; fi
    done
    if [ "$INSTANCES" -gt 1 ] && [ -z "${PATHWARD_PG_URL:-}" ]; then
        fail_out "SOAK_INSTANCES=$INSTANCES requires PATHWARD_PG_URL (multi-instance HA needs a shared Postgres)"; exit 1
    fi
}

# ---- boot N server instances (REQ-242) ----
boot_instances() {
    local backend_env="" dev_mode=true i
    if [ "$INSTANCES" -gt 1 ]; then
        backend_env="PATHWARD_PG_URL=$PATHWARD_PG_URL PATHWARD_MULTI_INSTANCE=true"
        dev_mode=false
    fi
    # Bootstrap instance 0 first; later instances must see a ready schema and
    # shared admin material rather than racing the first bootstrap.
    for (( i=0; i<INSTANCES; i++ )); do
        local auth proxy debug
        auth="$(auth_addr "$i")"; proxy="127.0.0.1:$(proxy_port "$i")"; debug="$(debug_addr "$i")"
        env $backend_env \
            PATHWARD_BOOTSTRAP_ADMIN_DIR="$WORK/admin" \
            PATHWARD_AUTH_WORKLOAD_ISSUER_ENABLED=false \
            PATHWARD_DEV="$dev_mode" PATHWARD_ENCRYPTION_KEY="soak-stable-encryption-key" \
            PATHWARD_CLUSTER_NAME="pathwarden" \
            PATHWARD_PROXY_LISTEN_ADDR="$proxy" \
            PATHWARD_DEBUG_LISTEN_ADDR="$debug" PATHWARD_JOIN_TOKEN="$TOKEN" \
            PATHWARD_JOIN_ROLES="node,app,proxy,bot" \
            PATHWARD_JOIN_IMPERSONATE_ROLES="echo-access" \
            PATHWARD_PROXY_ADMIN_UI_ENABLED="true" \
            ./target/debug/pathward-server >"$WORK/server-$i.log" 2>&1 &
        pids+=($!)
        eval "SERVER_PID_$i=$!"
        local ready=0 _
        for _ in $(seq 1 60); do
            [ "$(metric "$debug" pathwarden_up)" = "1" ] && { ready=1; break; }
            sleep 0.5
        done
        if [ "$ready" != "1" ]; then
            fail_out "server instance $i did not become ready (pathwarden_up) in time"; exit 1
        fi
    done
    if [ "$INSTANCES" -gt 1 ]; then
        printf '0\n' >"$WORK/ha-target"
        # Loopback-only TCP front door lets real clients reconnect to the
        # promoted instance without changing their configured proxy address.
        python3 - "$WORK/ha-target" "$WORK/ha-ready" >"$WORK/ha-proxy.log" 2>&1 <<'PY' &
import socket, sys, threading
target_file, ready_file = sys.argv[1:]
def target():
    try:
        with open(target_file) as f: return 39000 + int(f.read().strip()) * 100 + 43
    except Exception: return None
def pipe(a, b):
    try:
        while True:
            d = a.recv(65536)
            if not d: break
            b.sendall(d)
    except OSError: pass
    finally:
        for s in (a, b):
            try: s.shutdown(socket.SHUT_RDWR)
            except OSError: pass
            s.close()
def serve(c):
    t = target()
    if t is None: c.close(); return
    try:
        u = socket.create_connection(("127.0.0.1", t), 5)
        u.settimeout(None)
        threading.Thread(target=pipe, args=(c, u), daemon=True).start()
        pipe(u, c)
    except OSError: c.close()
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", 39743)); s.listen(128)
with open(ready_file, "x") as ready: ready.write("ready\n")
while True:
    c, _ = s.accept()
    threading.Thread(target=serve, args=(c,), daemon=True).start()
PY
        pids+=($!)
        local front_deadline=$((SECONDS + 5))
        while [ ! -f "$WORK/ha-ready" ] && [ "$SECONDS" -lt "$front_deadline" ]; do sleep 0.1; done
        local front_pid="${pids[${#pids[@]}-1]}"
        if [ ! -f "$WORK/ha-ready" ] || ! kill -0 "$front_pid" 2>/dev/null ||
           ! python3 - "$WORK/ha-target" <<'PY'
import socket
try:
    s = socket.create_connection(("127.0.0.1", 39743), 1); s.close()
except OSError: raise SystemExit(1)
PY
        then
            fail_out "HA front door failed to start"; return 1
        fi
    fi
}

# ---- provision + start relays, each backed by a pathward-mock echo upstream (REQ-238) ----
# Each relay is provisioned with `pathwardctl relay create` (admin mTLS) so its advertised app
# targets are recorded in the cluster's /relay_defs; the proxy's target resolver reads that def by
# node name to route proxy-app connections. Joining with the shared token alone leaves the def
# empty (targets=[]) and app data has nowhere to route.
start_relays() {
    local proxy0; proxy0="$(client_proxy)"
    local adm=(--proxy-addr "$proxy0" --cert "$WORK/admin/admin-cert.pem"
        --key "$WORK/admin/admin-key.pem" --trust "$WORK/admin/trust.json")
    ./target/debug/pathwardctl "${adm[@]}" role create echo-access --allow app:read \
        >"$WORK/role-create.log" 2>&1 || {
        fail_out "role create for echo-access failed: $(cat "$WORK/role-create.log" 2>/dev/null)"
        return 1
    }
    for (( i=0; i<RELAYS; i++ )); do
        local mockport=$((39900 + i))
        ./target/debug/pathward-mock respond --bind "127.0.0.1:$mockport" >"$WORK/mock-resp-$i.log" 2>&1 &
        pids+=($!)
        # Provision the relay def (roles node,app; advertises the echo app) and mint its join token.
        local prov rtoken
        prov="$(./target/debug/pathwardctl "${adm[@]}" relay create \
            --node-name "soak-relay-$i" --role node,app \
            --app "echo=tcp://127.0.0.1:$mockport" --ttl-secs 3600 2>"$WORK/relay-create-$i.log")"
        rtoken="$(printf '%s' "$prov" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("token",""))' 2>/dev/null)"
        if [ -z "$rtoken" ]; then
            fail_out "relay create for soak-relay-$i failed: $(cat "$WORK/relay-create-$i.log" 2>/dev/null)"; return 1
        fi
        cat >"$WORK/relay-$i.yaml" <<EOF
proxy_addr: "$proxy0"
proxy_sni: "localhost"
node_name: "soak-relay-$i"
apps:
  - name: echo
    uri: "tcp://127.0.0.1:$mockport"
EOF
        mkdir -p "$WORK/relay-identity-$i"
        ./target/debug/relay --config "$WORK/relay-$i.yaml" \
            --identity-dir "$WORK/relay-identity-$i" --token "$rtoken" \
            --ca "$WORK/admin/bootstrap-ca.pem" >"$WORK/relay-$i.log" 2>&1 &
        pids+=($!)
    done
    # Wait until all relays register (pathwarden_relays_connected == RELAYS).
    local d0; d0="$(debug_addr 0)"
    local got=0 _
    for _ in $(seq 1 60); do
        got="$(metric "$d0" pathwarden_relays_connected)"
        [ "${got:-0}" -ge "$RELAYS" ] 2>/dev/null && break
        sleep 0.5
    done
    if [ "${got:-0}" -lt "$RELAYS" ] 2>/dev/null; then
        fail_out "only $got/$RELAYS relays connected"; return 1
    fi
    echo "  $got/$RELAYS relays connected"
}

# ---- sustained data-path traffic through the reverse tunnel (connector local-forward + mock) ----
start_tunnel_traffic() {
    local proxy0; proxy0="$(client_proxy)"
    local fwd=39800
    # --app mints the per-app cert (into <dest>/echo/) that --forward then presents to bridge through
    # the tunnel; both are required for the local-forward data path.
    env ${SOAK_ECHO_DEBUG:+RUST_LOG=connector=debug,pw_connector=debug,info} \
        ./target/debug/connector --proxy-addr "$proxy0" --proxy-sni localhost \
        --token "$TOKEN" --bot-name soak-connector --dest-dir "$WORK/connector-creds" --ca "$WORK/admin/bootstrap-ca.pem" \
        --app "echo:echo-access" --forward "echo=127.0.0.1:$fwd" \
        >"$WORK/connector.log" 2>&1 &
    pids+=($!)
    local connector_pid=$!
    # Wait for the credential-gated listener, not a guessed enrollment duration.
    if ! python3 - "$fwd" "$connector_pid" <<'PY'
import os, socket, sys, time
deadline = time.monotonic() + 30
while time.monotonic() < deadline:
    try:
        os.kill(int(sys.argv[2]), 0)
    except ProcessLookupError:
        sys.exit(1)
    try:
        with socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=0.2):
            sys.exit(0)
    except OSError:
        time.sleep(0.1)
sys.exit(1)
PY
    then
        fail_out "connector did not publish its credential-gated listener within 30s"
        return 1
    fi
    ./target/debug/pathward-mock initiate --target "echo=127.0.0.1:$fwd" --interval-ms 200 \
        >"$WORK/mock-init.log" 2>&1 &
    pids+=($!)
    # Confirm bytes actually traverse the reverse tunnel: one synchronous echo round-trip through the
    # connector forward → proxy → tunnel → relay → mock echo upstream (REQ-238).
    TUNNEL_ECHO=$(python3 - "$fwd" <<'PY'
import socket, sys
payload = b'soak-ping'
try:
    s = socket.socket(); s.settimeout(5); s.connect(('127.0.0.1', int(sys.argv[1])))
    s.sendall(payload)
    # Read exactly len(payload) bytes; a single recv() can return a short read through the tunnel.
    data = b''
    while len(data) < len(payload):
        chunk = s.recv(len(payload) - len(data))
        if not chunk:
            break
        data += chunk
    dbg = __import__('os').environ.get('SOAK_ECHO_DEBUG')
    if dbg:
        open(dbg, 'w').write(repr(data))
    print('ok' if data == payload else 'mismatch')
except Exception as e:
    dbg = __import__('os').environ.get('SOAK_ECHO_DEBUG')
    if dbg:
        open(dbg, 'w').write('EXC ' + repr(e))
    print('fail')
PY
)
    TUNNEL_ECHO_INITIAL="$TUNNEL_ECHO"
    if [ -n "${SOAK_ECHO_DEBUG:-}" ]; then
        echo "  [debug] received bytes: $(cat "$SOAK_ECHO_DEBUG" 2>/dev/null)" >&2
        echo "  [debug] --- connector.log tail ---" >&2
        tail -25 "$WORK/connector.log" >&2 2>/dev/null
        echo "  [debug] --- mock-resp-0.log tail ---" >&2
        tail -10 "$WORK/mock-resp-0.log" >&2 2>/dev/null
        echo "  [debug] --- relay-0.log tail ---" >&2
        tail -15 "$WORK/relay-0.log" >&2 2>/dev/null
        echo "  [debug] --- server-0.log tail ---" >&2
        tail -25 "$WORK/server-0.log" >&2 2>/dev/null
    fi
    if [ "$TUNNEL_ECHO_INITIAL" != "ok" ]; then return 1; fi
}

# ---- session churn: SOAK_SESSIONS workers each re-login in a loop (REQ-237) ----
start_churn() {
    local proxyh="$(client_proxy)"
    local end=$(( $(now) + DURATION ))
    local w
    for (( w=0; w<SESSIONS; w++ )); do
        (
            local whome="$WORK/w$w"; mkdir -p "$whome"
            local n=0
            while [ "$(now)" -lt "$end" ]; do
                HOME="$whome" ./target/debug/pathward --proxy-addr "$proxyh" \
                    login --token "$TOKEN" --node-name "soak-w$w-c$n" --ca "$WORK/admin/bootstrap-ca.pem" >/dev/null 2>&1
                n=$((n+1))
                sleep 0.5
            done
        ) &
        pids+=($!)
    done
}

now() { date +%s; }

# ---- sampler: poll /metrics + liveness every SAMPLE secs for DURATION (REQ-239) ----
run_sampler() {
    local d0; d0="$(debug_addr 0)"
    local end=$(( $(now) + DURATION ))
    local killed_leader=0 cert_total=0 fail_total=0 postkill_base=0
    local -a cert_base fail_base
    : >"$SERIES"
    while [ "$(now)" -lt "$end" ]; do
        local up relays live expected i raw delta
        up="$(metric "$d0" pathwarden_up)"
        relays="$(metric "$d0" pathwarden_relays_connected)"
        for (( i=0; i<INSTANCES; i++ )); do
            if [ "$killed_leader" = "1" ] && [ "$i" -eq 0 ]; then continue; fi
            raw="$(metric "$(debug_addr "$i")" pathwarden_auth_certs_issued)"
            [ -z "${cert_base[$i]+set}" ] && cert_base[$i]="$raw"
            delta=$(( raw - cert_base[$i] ))
            if [ "$delta" -lt 0 ]; then
                fail_out "instance $i certificate counter regressed"; verdict_fail=1
            else
                cert_total=$((cert_total + delta))
            fi
            cert_base[$i]="$raw"
            raw="$(metric "$(debug_addr "$i")" pathwarden_auth_failures)"
            [ -z "${fail_base[$i]+set}" ] && fail_base[$i]="$raw"
            delta=$(( raw - fail_base[$i] ))
            if [ "$delta" -lt 0 ]; then
                fail_out "instance $i auth failure counter regressed"; verdict_fail=1
            else
                fail_total=$((fail_total + delta))
            fi
            fail_base[$i]="$raw"
        done
        live=0
        for (( i=0; i<INSTANCES; i++ )); do
            local v; eval "v=\${SERVER_PID_$i:-}"
            [ -n "$v" ] && kill -0 "$v" 2>/dev/null && live=$((live+1))
        done
        expected=$INSTANCES
        [ "$killed_leader" = "1" ] && expected=$((INSTANCES - 1))
        echo "$(now) up=${up:-0} relays=${relays:-0} certs=$cert_total failures=$fail_total live=$live expected_live=$expected killed=$killed_leader postkill_certs=$((killed_leader ? cert_total - postkill_base : 0))" >>"$SERIES"
        if [ -n "$KILL_LEADER" ] && [ "$INSTANCES" -gt 1 ] && [ "$killed_leader" = "0" ] \
           && [ "$(now)" -ge $(( end - DURATION * 6 / 10 )) ]; then
            local lead; eval "lead=\${SERVER_PID_0:-}"
            if [ -n "$lead" ] && kill -TERM "$lead" 2>/dev/null; then
                echo "  killed leader (instance 0) for failover observation"
                printf '1\n' >"$WORK/ha-target"; d0="$(debug_addr 1)"
                local deadline=$((SECONDS + 10))
                while kill -0 "$lead" 2>/dev/null && [ "$SECONDS" -lt "$deadline" ]; do sleep 0.1; done
                wait "$lead" 2>/dev/null || true
                killed_leader=1; postkill_base=$cert_total
                # Admission is unavailable until the authenticated relay has registered
                # with the surviving authority. Wait for that control-plane transition,
                # then send exactly one payload; never retry failed application bytes.
                local recovered=0
                deadline=$((SECONDS + 30))
                while [ "$SECONDS" -lt "$deadline" ]; do
                    if [ "$(metric "$d0" pathwarden_relays_connected)" -ge "$RELAYS" ] 2>/dev/null; then
                        recovered=1; break
                    fi
                    kill -0 "$SERVER_PID_1" 2>/dev/null || break
                    sleep 0.5
                done
                if [ "$recovered" -ne 1 ]; then
                    fail_out "surviving authority did not recover its relay registrations"
                    TUNNEL_ECHO_POST="not-ready"; verdict_fail=1
                    break
                fi
                local post_echo
                post_echo=$(python3 - <<'PY'
import socket
p=b'soak-failover-ping'
try:
 s=socket.create_connection(('127.0.0.1',39800),8); s.sendall(p); d=b''
 while len(d)<len(p):
  x=s.recv(len(p)-len(d))
  if not x: break
  d+=x
 print('ok' if d==p else 'mismatch')
except Exception: print('fail')
PY
)
                TUNNEL_ECHO_POST="$post_echo"
            fi
        fi
        sleep "$SAMPLE"
    done
}

# ---- verdict (REQ-240, REQ-241) ----
verdict() {
    local samples; samples=$(wc -l <"$SERIES" | tr -d ' ')
    if [ "${samples:-0}" -lt 1 ]; then fail_out "no metric samples recorded"; verdict_fail=1; return; fi

    # Every sample must report the active authority up and exactly the owned
    # process count expected before/after an intentional leader termination.
    local up_lost; up_lost=$(awk '$2!="up=1"' "$SERIES" | wc -l | tr -d ' ')
    local live_bad; live_bad=$(awk '{for(i=1;i<=NF;i++){if($i~/^live=/)l=$i;if($i~/^expected_live=/)e=$i} sub("live=","",l); sub("expected_live=","",e); if(l!=e)n++} END{print n+0}' "$SERIES")
    # relays must have reached target at some point.
    local relays_max; relays_max=$(awk -F'relays=' '{split($2,a," "); if(a[1]>m)m=a[1]} END{print m+0}' "$SERIES")
    # Counters are per-process deltas accumulated across all instances, so a
    # leader restart/reset cannot hide failures or fabricate certificate growth.
    local certs_first certs_last
    certs_first=$(awk -F'certs=' 'NR==1{split($2,a," "); print a[1]+0}' "$SERIES")
    certs_last=$(awk -F'certs=' 'END{split($2,a," "); print a[1]+0}' "$SERIES")
    local certs_grew=$(( certs_last - certs_first ))
    local fail_first fail_last
    fail_first=$(awk -F'failures=' 'NR==1{split($2,a," "); print a[1]+0}' "$SERIES")
    fail_last=$(awk -F'failures=' 'END{split($2,a," "); print a[1]+0}' "$SERIES")
    local fail_delta=$(( fail_last - fail_first ))
    local postkill_samples postkill_certs
    postkill_samples=$(awk '$8=="killed=1"{n++} END{print n+0}' "$SERIES")
    postkill_certs=$(awk -F'postkill_certs=' '$2!=""{if($2>m)m=$2} END{print m+0}' "$SERIES")

    echo "-- soak summary --------------------------------------------------"
    echo "  scale: relays=$RELAYS sessions=$SESSIONS instances=$INSTANCES duration=${DURATION}s samples=$samples"
    echo "  relays_connected(max)=$relays_max  certs_issued(+$certs_grew, postkill=+$postkill_certs)  auth_failures(+$fail_delta)  up_lost_samples=$up_lost  live_count_mismatches=$live_bad  tunnel_echo_initial=$TUNNEL_ECHO_INITIAL tunnel_echo_postkill=$TUNNEL_ECHO_POST"

    if [ "$up_lost" -ne 0 ]; then fail_out "active server liveness lost in $up_lost sample(s)"; verdict_fail=1; fi
    if [ "$live_bad" -ne 0 ]; then fail_out "owned server PID count violated expected HA state in $live_bad sample(s)"; verdict_fail=1; fi
    if [ "$relays_max" -lt "$RELAYS" ]; then fail_out "relays never reached target ($relays_max/$RELAYS)"; verdict_fail=1; fi
    if [ "$certs_grew" -le 0 ]; then fail_out "no cert issuance observed — churn did not exercise the system"; verdict_fail=1; fi
    if [ "$fail_delta" -gt "$MAX_FAIL_RATE" ]; then fail_out "auth failures (+$fail_delta) exceeded threshold ($MAX_FAIL_RATE)"; verdict_fail=1; fi
    if [ "$TUNNEL_ECHO_INITIAL" != "ok" ]; then fail_out "initial reverse-tunnel data path echo failed (tunnel_echo=$TUNNEL_ECHO_INITIAL)"; verdict_fail=1; fi
    if [ -n "$KILL_LEADER" ] && [ "$INSTANCES" -gt 1 ]; then
        if [ "$postkill_samples" -lt 1 ]; then fail_out "leader kill requested but no surviving-instance sample recorded"; verdict_fail=1; fi
        if [ "$postkill_certs" -le 0 ]; then fail_out "surviving instance issued no certificates after leader kill"; verdict_fail=1; fi
        if [ "$TUNNEL_ECHO_POST" != "ok" ]; then fail_out "post-leader-kill reverse-tunnel echo failed (tunnel_echo=$TUNNEL_ECHO_POST)"; verdict_fail=1; fi
    fi
}

# ---- negative self-check (REQ-246): prove the verdict discriminates PASS from FAIL ----
# Runs the real verdict() over two synthetic series — a healthy one that must PASS and a broken one
# (server down, no cert growth, failures over threshold) that must FAIL — so a green smoke run is
# meaningful rather than a verdict that always passes. No binaries or boot required.
self_test() {
    log "self-check: verdict discrimination (no boot)"
    RELAYS=1; MAX_FAIL_RATE=0; KILL_LEADER=""; TUNNEL_ECHO="ok"; TUNNEL_ECHO_INITIAL="ok"; TUNNEL_ECHO_POST="not-probed"
    local rc_good rc_bad
    printf '%s\n' "1 up=1 relays=1 certs=5 failures=0 live=1 expected_live=1 killed=0" \
                  "2 up=1 relays=1 certs=9 failures=0 live=1 expected_live=1 killed=0" >"$SERIES"
    verdict_fail=0; verdict >/dev/null 2>&1; rc_good=$verdict_fail
    printf '%s\n' "1 up=0 relays=0 certs=5 failures=3 live=0 expected_live=1 killed=0" \
                  "2 up=0 relays=0 certs=5 failures=9 live=0 expected_live=1 killed=0" >"$SERIES"
    verdict_fail=0; verdict >/dev/null 2>&1; rc_bad=$verdict_fail
    if [ "$rc_good" = "0" ] && [ "$rc_bad" = "1" ]; then
        echo "SELFTEST: PASS (healthy series -> PASS, broken series -> FAIL)"; exit 0
    fi
    echo "SELFTEST: FAIL (healthy verdict_fail=$rc_good expected 0; broken verdict_fail=$rc_bad expected 1)" >&2
    exit 1
}

# ---- orchestrate ----
if [ "${SOAK_SELFTEST:-}" = "1" ]; then self_test; fi
preflight
log "booting $INSTANCES server instance(s)"
boot_instances
log "starting $RELAYS relay(s)"
start_relays || verdict_fail=1
log "starting reverse-tunnel data traffic (connector + mock echo)"
start_tunnel_traffic || verdict_fail=1
log "starting $SESSIONS churn worker(s) for ${DURATION}s"
start_churn
log "sampling /metrics every ${SAMPLE}s for ${DURATION}s"
run_sampler
verdict

echo "=================================================================="
if [ "$verdict_fail" -eq 0 ]; then
    echo "SOAK: PASS"
    exit 0
else
    echo "SOAK: FAIL"
    exit 1
fi
