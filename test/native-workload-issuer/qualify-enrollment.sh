#!/usr/bin/env bash
# Issue real Pod-bound TokenRequest credentials using an isolated Kubernetes API server.
# No host kubeconfig, privileged container, host mounts or token output.
set -euo pipefail
umask 077
root=$(cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$root"
image=${K3S_IMAGE:-rancher/k3s:v1.36.4-k3s1}
fixture=$(mktemp -d)
server=''
pg=''
cleanup() {
    if [[ -n "$server" ]]; then docker rm -fv "$server" >/dev/null; fi
    if [[ -n "$pg" ]]; then docker rm -fv "$pg" >/dev/null; fi
    rm -rf -- "$fixture"
}
trap cleanup EXIT
# Build the test before requesting a short-lived token, not during its freshness window.
test_bin=$(cargo test --locked -p pw-auth --lib --no-run --message-format=json-render-diagnostics |
    jq -ers '[.[] | select(.reason=="compiler-artifact" and .profile.test and .executable != null) | .executable]
             | if length == 1 then .[0] else error("expected one pw-auth test binary") end')
unset PATHWARD_WI08_CONNECTOR PATHWARD_WI08_CLIENT
unset PATHWARD_WI11_CHECK_EXPIRY PATHWARD_WI11_BOUNDARY PATHWARD_WI11_DATABASE_URL
case "${1:-}" in
    --socket)
        cargo build --locked -p pw-connector-bin
        target=$(cargo metadata --format-version=1 --no-deps | jq -er .target_directory)
        export PATHWARD_WI08_CONNECTOR="$target/debug/connector" PATHWARD_WI08_CLIENT="$fixture/client"
        ;;
    --verifier) export PATHWARD_WI11_CHECK_EXPIRY=1 ;;
    --policy-boundary)
        # Only this lane needs PostgreSQL. Publish a password-protected random loopback port.
        password=$(openssl rand -hex 32)
        pg=$(docker run -d --pull=never -p 127.0.0.1::5432 -e "POSTGRES_PASSWORD=$password" \
            "${POSTGRES_IMAGE:-postgres:16-alpine}")
        for ((i=0; i<60; i++)); do
            docker exec "$pg" pg_isready -q -h 127.0.0.1 && break
            sleep 1
        done
        docker exec "$pg" pg_isready -q -h 127.0.0.1
        pg_address=$(docker port "$pg" 5432/tcp)
        printf 'WI11 boundary test binary: '; sha256sum "$test_bin"
        docker inspect --format 'WI11 boundary PostgreSQL image: {{.Image}}' "$pg"
        ;;
    '') ;;
    *) echo 'usage: qualify-enrollment.sh [--socket|--verifier|--policy-boundary]' >&2; exit 2 ;;
esac
if [[ ${1:-} != --policy-boundary ]]; then
    (cd test/native-workload-issuer && go test -mod=readonly -c -o "$fixture/client")
fi
server=$(docker run -d --pull=never "$image" server --disable-agent --disable=traefik,servicelb,metrics-server,local-storage,coredns --disable-network-policy --write-kubeconfig-mode=600)
kube() { docker exec -i "$server" kubectl --kubeconfig=/etc/rancher/k3s/k3s.yaml --request-timeout=5s "$@"; }
for ((i=0; i<90; i++)); do
    if kube get --raw /readyz >/dev/null 2>&1; then break; fi
    if [[ $(docker inspect -f '{{.State.Running}}' "$server") != true ]]; then echo 'temporary Kubernetes API stopped' >&2; exit 1; fi
    sleep 1
done
kube get --raw /readyz >/dev/null
kube create namespace wi03 >/dev/null
kube -n wi03 create serviceaccount payments >/dev/null
# Scheduling is deliberately unnecessary: WI03 exercises the API-server-issued projection
# and its signed UIDs, not kubelet volume placement (qualified separately in WI10).
for name in first second; do
    kube -n wi03 create -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: $name}
spec:
  serviceAccountName: payments
  automountServiceAccountToken: false
  containers: [{name: workload, image: busybox:1.37.0, command: [sleep, '3600']}]
EOF
done
printf '%s\n' wi03 >"$fixture/namespace.txt"
printf '%s\n' payments >"$fixture/service-account.txt"
kube get --raw '/.well-known/openid-configuration' | jq -er .issuer >"$fixture/issuer.txt"
kube get --raw '/openid/v1/jwks' >"$fixture/jwks.json"
kube -n wi03 get sa payments -o jsonpath='{.metadata.uid}' >"$fixture/service-account-uid.txt"
kube -n wi03 get pod first -o jsonpath='{.metadata.uid}' >"$fixture/pod-uid.txt"
kube -n wi03 get pod second -o jsonpath='{.metadata.uid}' >"$fixture/second-pod-uid.txt"
projection() {
    kube -n wi03 create token payments --duration=10m --audience="pathwarden-workload-$1-v1" \
        --bound-object-kind=Pod --bound-object-name="$2" --bound-object-uid="$(<"$fixture/$3")"
}
refresh_projections() {
    projection enroll first pod-uid.txt >"$fixture/join.jwt"
    projection issue first pod-uid.txt >"$fixture/issue.jwt"
    projection enroll second second-pod-uid.txt >"$fixture/second-join.jwt"
    projection issue second second-pod-uid.txt >"$fixture/second-issue.jwt"
}
qualify() {
    PATHWARD_WI03_FIXTURE="$fixture" "$test_bin" workload_real_projection --ignored --nocapture |
        tee "$fixture/test.log" || return 1
    grep -Eq '^test .*workload_real_projection \.\.\. ok$' "$fixture/test.log"
}
unset PATHWARD_WI04_RACE PATHWARD_WI06_FIXTURE_DIR
if [[ ${1:-} == --policy-boundary ]]; then
    rc=0
    for resource in definition role; do
        for profile in x509 jwt; do
            db="wi11_${resource}_${profile}"
            docker exec "$pg" createdb -U postgres "$db"
            refresh_projections
            printf 'WI11 boundary: %s/%s\n' "$resource" "$profile"
            PATHWARD_WI11_DATABASE_URL="postgres://postgres:$password@$pg_address/$db" \
                PATHWARD_WI11_BOUNDARY="$resource:$profile" qualify || rc=1
            sed -n 's/^WI11_BOUNDARY //p' "$fixture/test.log" |
                jq -se --arg resource "$resource" --arg profile "$profile" \
                    'length == 2 and all(.[]; .format == $profile) and
                     (map(.case) | sort) == (["control", $resource] | sort)' >/dev/null || rc=1
        done
    done
    exit "$rc"
fi
refresh_projections
if [[ -n "${PATHWARD_WI08_CONNECTOR:-}" ]]; then qualify; exit; fi
mkdir -m 700 "$fixture/svid"
PATHWARD_WI06_FIXTURE_DIR="$fixture/svid" qualify
PATHWARD_WI06_FIXTURE_DIR="$fixture/svid" "$fixture/client" -test.v -test.run '^TestRustIssuer$'
if [[ "${1:-}" == --verifier ]]; then exit; fi
for race in rotation owner definition bot instance binding claim role lock epoch child grant; do
    printf 'Qualifying in-flight %s change\n' "$race"
    PATHWARD_WI04_RACE="$race" qualify
done
