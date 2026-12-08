#!/usr/bin/env bash
# Dedicated fixture lane. Prestage may fetch pinned public artifacts; smoke never pulls.
set -euo pipefail
umask 077
root=$(cd "$(dirname "$0")/.." && pwd)
lab=$root/test/okta
usage() {
    # Offline acceptance (all A01-A07 fixture lanes):
    #   bash scripts/run-okta-integration.sh acceptance IMAGE PATHWARD PATHWARDCTL
    echo 'Declarative lifecycle: declarative IMAGE PATHWARD PATHWARDCTL [LOCAL_ACCEPTANCE_DRIVER]' >&2
    echo 'Usage: run-okta-integration.sh {workforce|scim-profile|scheduled|faults|governance|writes|drain} | {prestage|smoke|candidate|assurance|saml-assurance|saml-interop} IMAGE | {device|issuers} IMAGE PATHWARD | {candidates|keycloak-oidc|saml-pilot|cross-provider|operator|acceptance} IMAGE PATHWARD PATHWARDCTL' >&2
    exit 2
}
case "${1-}:$#" in declarative:4|declarative:5|workforce:1|scim-profile:1|scheduled:1|faults:1|governance:1|writes:1|drain:1|cross-provider:4|candidates:4|keycloak-oidc:4|saml-pilot:4|prestage:2|smoke:2|candidate:2|assurance:2|saml-assurance:2|saml-interop:2|issuers:3|device:3|operator:4|acceptance:4) ;;
    *) usage ;;
esac
[[ ${2-} != -* ]] || usage
mode=$1
# Reuse the candidate deployment; only the provider under qualification is selected.
if [[ $mode == keycloak-oidc || $mode == saml-pilot || $mode == declarative ]]; then mode=candidates; fi
image=${2-}
device_cli=${3-}
operator_cli=${4-}
if [[ -n $device_cli && ! -x $device_cli ]]; then
    echo 'OKTA-INTEGRATION: BLOCKED: device mode requires an executable local pathward CLI' >&2
    exit 2
fi
if [[ $mode == operator || $mode == acceptance || $mode == cross-provider || $mode == candidates ]]; then
    [[ -x $operator_cli ]] || usage
    operator_cli=$(realpath "$operator_cli")
fi
if [[ -n $device_cli ]]; then
    device_cli=$(realpath "$device_cli")
fi
# The lane has no configurable Okta tenant. Reject overrides instead of silently ignoring them.
for key in OKTA_ORG_URL OKTA_BASE_URL OKTA_ISSUER OKTA_API_TOKEN OKTA_CLIENT_SECRET; do
    if [[ -n ${!key-} ]]; then
        echo "OKTA-INTEGRATION: BLOCKED: unset $key; only disposable fixture inputs are accepted" >&2
        exit 2
    fi
done
if [[ $mode == acceptance ]]; then
    exec bash "$root/scripts/okta-acceptance.sh" "$image" "$device_cli" "$operator_cli"
fi
if [[ $mode == governance ]]; then
    cd "$root"
    exec env -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u http_proxy -u https_proxy -u all_proxy \
        NO_PROXY='*' no_proxy='*' \
        cargo test --locked --offline -p pw-auth -p pw-webadmin -p pw-adminops -p pw-okta-client a05_ -- --nocapture
fi
if [[ $mode == writes ]]; then
    cd "$root"
    exec env -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u http_proxy -u https_proxy -u all_proxy \
        NO_PROXY='*' no_proxy='*' \
        cargo test --locked --offline -p pw-auth -p pw-webadmin -p pw-adminops -p pw-okta-client a06_ -- --nocapture
fi
if [[ $mode == drain ]]; then
    cd "$root"
    exec env -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u http_proxy -u https_proxy -u all_proxy \
        NO_PROXY='*' no_proxy='*' \
        cargo test --locked --offline -p pw-auth -p pw-webadmin -p pw-adminops -p pw-okta-client a07_ -- --nocapture
fi
if [[ $mode == faults ]]; then
    cd "$root"
    # Management traffic must go directly to the disposable loopback provider,
    # never through an inherited HTTPS proxy. No provider credentials are required.
    exec env -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u http_proxy -u https_proxy -u all_proxy \
        NO_PROXY='*' no_proxy='*' \
        cargo test --locked --offline -p pw-auth -p pw-okta-client -p pw-adminops a04_ -- --nocapture
fi
if [[ $mode == workforce || $mode == scim-profile ]]; then
    # No compose deployment or browser required. The SDK has no network interface;
    # it sees only a disposable Unix socket leading to the scoped provisioning API.
    socket=/var/run/docker.sock
    if [[ -S ${XDG_RUNTIME_DIR:-/nonexistent}/docker.sock ]]; then socket=$XDG_RUNTIME_DIR/docker.sock; fi
    cd "$root"
    scenario=workforce_missed_push_reconciles_at_certificate_issuer
    if [[ $mode == scim-profile ]]; then scenario=okta09_; fi
    exec env -u DOCKER_CONTEXT -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY \
        DOCKER_HOST="unix://$socket" PATHWARD_TEST_SCIM_SDK=1 \
        cargo test --locked --offline -p pw-auth "$scenario" -- --nocapture
fi
if [[ $mode == scheduled ]]; then
    # OKTA08 runs the offline scheduler against the loopback management fixture.
    cd "$root"
    exec env -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u http_proxy -u https_proxy -u all_proxy \
        NO_PROXY='*' no_proxy='*' \
        cargo test --locked --offline -p pw-auth -p pw-adminops okta08 -- --nocapture
fi
work=$(mktemp -d)
project=okta-$(basename "$work" | tr -cd '[:alnum:]' | tr '[:upper:]' '[:lower:]')
role_seed=''
started=0
mkdir "$work/home" "$work/docker"
# Ignore caller's Docker context, ~/.docker/config.json proxy settings, Compose .env files,
# tenant secrets and agent sockets. Only use a local daemon (including rootless Docker).
socket=/var/run/docker.sock
if [[ -S ${XDG_RUNTIME_DIR:-/nonexistent}/docker.sock ]]; then socket=$XDG_RUNTIME_DIR/docker.sock; fi
clean=(env -i "PATH=$PATH" "HOME=$work/home" "DOCKER_CONFIG=$work/docker" "DOCKER_HOST=unix://$socket" COMPOSE_DISABLE_ENV_FILE=1)
clean+=("FIXTURE_DIR=$work/fixture" "COMPOSE_PROJECT_NAME=$project" "PATHWARD_OKTA_SCENARIO=$mode")
if [[ $mode == candidates ]]; then clean+=(COMPOSE_PROFILES=entra); fi
if [[ $1 == keycloak-oidc ]]; then clean+=(PATHWARD_KEYCLOAK_QUALIFICATION=1); fi
if [[ $1 == saml-pilot ]]; then clean+=(PATHWARD_SAML_PILOT=1); fi
if [[ $1 == declarative ]]; then
    clean+=(PATHWARD_DECLARATIVE=1)
    if [[ -n ${5:-} ]]; then
        [[ -f $5 && -x $5 ]] || usage
        clean+=("PATHWARD_DECLARATIVE_DRIVER=$(realpath "$5")")
    fi
fi
compose_files=(-f "$lab/compose.yaml")
compose() {
    "${clean[@]}" "PATHWARD_IMAGE=$image_id" docker compose --env-file /dev/null \
        --project-directory "$lab" -p "$project" "${compose_files[@]}" "$@"
}
cleanup() {
    local rc=$?
    trap - EXIT
    if ((started && rc != 0)); then
        compose ps -a >&2 || :
        if [[ -n ${role_seed:-} ]]; then
            "${clean[@]}" docker logs "$role_seed" 2>&1 | grep -E 'pathward-server failed:' >&2 || :
        fi
        # Print only known startup diagnostics, never callback URLs, provider bodies or credentials.
        compose logs --no-color pathward-a pathward-b 2>&1 |
            grep -E 'pathward-server failed:|loaded [0-9]+ SSO connector\(s\)|admin web console enabled on the proxy ingress' >&2 || :
        compose logs --no-color pathward-a pathward-b 2>&1 |
            grep -oE 'sso callback failed category=[A-Za-z]+|OIDC callback rejected: (token exchange|signing keys|signature or claims|nonce|username claim)' >&2 || :
        if [[ $mode == candidates ]]; then compose logs --no-color entra | grep -oE 'Entra fixture: [a-z]+ [0-9]{3}' >&2 || :; fi
        compose logs --no-color pathward-a pathward-b 2>&1 |
            grep -oE 'TLS (trust refresh|authority reload) deadline exceeded|proxy identity refresh deadline exceeded|conditional batch check failed: /ca/tls/trust-ledger' | sort | uniq -c >&2 || :
        compose exec -T postgres psql -U pathwarden -At -c "
            SELECT 'database wait: ' || coalesce(state,'unknown') || ' ' ||
                   coalesce(wait_event,'running') || ' connections=' || count(*)
            FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid()
            GROUP BY state, wait_event
        " >&2 2>/dev/null || :
        compose logs --no-color idp 2>&1 |
            grep -oE 'error="(invalid_client_credentials|invalid_redirect_uri|invalid_code|invalid_request|invalid_user_credentials|user_not_found|invalid_scope)"|(POST|GET) /realms/pathwarden-offline/protocol/openid-connect/(token|certs) [0-9]{3}' >&2 || :
        compose logs --no-color idp 2>&1 |
            grep -oE 'Updating the configuration and installing your custom providers|Quarkus augmentation completed in [0-9]+ms|Server configuration updated and persisted|Failed to start server|Failed to import realm|Listening on: https://0.0.0.0:8443' >&2 || :
        compose exec -T postgres psql -U pathwarden -At -c "
            WITH events AS MATERIALIZED (SELECT convert_from(value,'UTF8')::jsonb e FROM kv WHERE key LIKE '/audit/events/%')
            SELECT DISTINCT 'callback audit: ' || (e->'fields'->>'category')
            FROM events
            WHERE e->>'type' = 'sso.login_failure' AND e->'fields'->>'category' IN
            ('configuration','state','upstreamdenied','upstreamunavailable','protocol','token','mapping')
        " >&2 2>/dev/null || :
    fi
    if [[ -n ${role_seed:-} ]] && ((started)); then "${clean[@]}" docker rm -f "$role_seed" >/dev/null 2>&1 || :; fi
    if ((started)); then
        compose --profile '*' down --remove-orphans -v || rc=1
        # Native clients are docker run helpers, not Compose services. Own their
        # disposable homes here as well, after all users of the volumes have exited.
        local homes home
        if homes=$("${clean[@]}" docker volume ls -q --filter "label=pathwarden.fixture.device-home=$project"); then
            while IFS= read -r home; do
                [[ -z $home ]] || "${clean[@]}" docker volume rm "$home" >/dev/null || rc=1
            done <<<"$homes"
        else
            rc=1
        fi
        # Include the CLI home volumes and one-off containers outside Compose.
        local owned resource
        local -a options
        for resource in container network volume; do
            options=(--filter "name=^/?${project}[-_]" -q)
            if [[ $resource == container ]]; then options+=(-a); fi
            if ! owned=$("${clean[@]}" docker "$resource" ls "${options[@]}"); then
                rc=1
            elif [[ -n $owned ]]; then
                echo "Fixture teardown retained project $resource resources" >&2
                rc=1
            fi
        done
    fi
    rm -rf -- "$work" || rc=1
    if ((started && rc == 0)); then
        echo "Fixture teardown: project containers, networks, volumes and local fixture files removed"
    fi
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
image_id=$("${clean[@]}" docker image inspect --format '{{.Id}}' "$image") || {
    echo 'OKTA-INTEGRATION: BLOCKED: build or load a local Pathwarden server image first' >&2
    exit 2
}
if [[ $mode == prestage ]]; then
    "${clean[@]}" "PATHWARD_IMAGE=$image_id" bash "$lab/prestage.sh"
    "${clean[@]}" bash "$lab/clients/prestage.sh"
    exit 0
fi
if [[ $mode == issuers ]]; then
    "${clean[@]}" "PATHWARD_IMAGE=$image_id" "PATHWARD_DEVICE_CLI=$device_cli" bash "$lab/issuers.sh"
    echo "OKTA-INTEGRATION: offline issuer contracts passed (not tenant acceptance)"
    exit 0
fi
# Serialize startup and teardown for this checkout. A hard-killed runner
# releases the lock but can leave Docker services consuming CPU indefinitely.
exec 9<"$lab/compose.yaml"
if ! flock -n 9; then
    echo "OKTA-INTEGRATION: BLOCKED: another fixture runner holds this checkout's lock" >&2
    exit 2
fi
prior=$("${clean[@]}" docker ps --filter status=running --filter "label=com.docker.compose.project.working_dir=$lab" \
    --format '{{.Label "com.docker.compose.project"}}' | sort -u)
if [[ -n $prior ]]; then
    printf 'OKTA-INTEGRATION: BLOCKED: existing fixture project(s) still running (pause to preserve tmpfs data):\n%s\n' "$prior" >&2
    exit 2
fi
"${clean[@]}" bash "$lab/verify-images.sh"
"${clean[@]}" bash "$lab/setup.sh"
profiles=(--profile scim)
peers=(provider idp)
if [[ $mode == candidates ]]; then profiles+=(--profile entra); peers+=(entra); fi
compose "${profiles[@]}" config --format json | python3 -IB "$root/scripts/okta-isolation.py" "$lab" "$work/fixture" "$root/test/cross-provider/entra_fixture.py"
# Set before up: partial provisioning also needs removal. A fresh project owns its resources.
started=1
# Bootstrap the cluster once before a second replica loads its shared authority.
# Realm import performs JVM augmentation. Do not contend with the browser
# startup until the real HTTPS discovery document is available.
compose up -d --pull never --no-build "${peers[@]}"
# A configured connector performs discovery at startup; do not race realm import.
compose exec -T provider python -I - <<'PY'
import json, ssl, time
from urllib.request import urlopen
origin = "https://idp.test:8443/realms/pathwarden-offline"
ctx = ssl.create_default_context(cafile="/tls/ca.pem")
# The pinned upstream image performs cold Quarkus augmentation before it
# binds HTTPS. Keep a bounded bootstrap window independent of login timeouts.
deadline = time.monotonic() + 240
failure = "no response"
while True:
    try:
        with urlopen(origin + "/.well-known/openid-configuration", context=ctx, timeout=3) as r:
            if r.status == 200 and json.load(r).get("issuer") == origin: break
            failure = "discovery issuer mismatch"
    except (OSError, ValueError) as err:
        failure = type(getattr(err, "reason", err)).__name__
    if time.monotonic() >= deadline: raise SystemExit(f"fixture issuer did not bootstrap ({failure})")
    time.sleep(1)
PY
cat >"$work/fixture/bootstrap.yaml" <<'YAML'
version: v1
cluster_name: okta-offline
proxy:
  listen_addr: 0.0.0.0:443
  public_addr: pw-a.test:443
  admin_ui_enabled: true
debug:
  listen_addr: 0.0.0.0:3434
YAML
role_seed=$(compose run -d --pull never --use-aliases \
    -v "$work/fixture/bootstrap.yaml:/fixture/bootstrap.yaml:ro" \
    pathward-a --config /fixture/bootstrap.yaml)
compose exec -T provider python -I - <<'PY'
import time
from urllib.request import urlopen
deadline = time.monotonic() + 90
while True:
    try:
        if urlopen("http://pathward-a:3434/healthz", timeout=2).status == 200: break
    except OSError:
        pass
    if time.monotonic() >= deadline: raise SystemExit("role bootstrap server did not start")
    time.sleep(1)
PY
"${clean[@]}" docker cp "$role_seed:/run/pathwarden/admin/bootstrap-ca.pem" "$work/fixture/cluster-ca.pem"
python_image=$(grep '^python:' "$lab/images.lock")
"${clean[@]}" docker run --rm -i --pull never --network "${project}_okta" \
    -v "$work/fixture/cluster-ca.pem:/cluster-ca.pem:ro" -e ROLE_BOOTSTRAP=1 -e "PATHWARD_OKTA_SCENARIO=$mode" \
    "$python_image" python -I - <"$lab/seed-operators.py"
"${clean[@]}" docker rm -f "$role_seed" >/dev/null
role_seed=''
# The role seed used a local-only session policy. Replace exactly that accepted
# policy on the first full replica, after the bootstrap issuer is gone.
prior_policy=$(compose exec -T postgres psql -U pathwarden -At -v ON_ERROR_STOP=1 -c \
    "SELECT convert_from(value,'UTF8')::jsonb->>'fingerprint' FROM kv WHERE key='/web_session_configuration/current'")
[[ $prior_policy =~ ^[0-9a-f]{64}$ ]] || { echo 'Missing bootstrap policy fingerprint' >&2; exit 1; }
printf 'services:\n  pathward-a:\n    command: ["--config", "/fixture/server.yaml", "--replace-session-policy", "%s"]\n' \
    "$prior_policy" >"$work/cutover.yaml"
compose_files+=(-f "$work/cutover.yaml")
start_replica() {
compose up -d --pull never --no-build "$1"
compose exec -T provider python -I - "$1" <<'PY'
import sys, time
from urllib.request import urlopen
deadline = time.monotonic() + 60
while True:
    try:
        with urlopen(f"http://{sys.argv[1]}:3434/healthz", timeout=2) as response:
            if response.status == 200: break
    except OSError:
        pass
    if time.monotonic() >= deadline: raise SystemExit(f"{sys.argv[1]} did not bootstrap")
    time.sleep(1)
PY
}
start_replica pathward-a
start_replica pathward-b
# Keep the Selenium JVM's cold startup out of both authority-readiness windows.
compose up -d --pull never --no-build management browser
"${clean[@]}" "PATHWARD_IMAGE=$image_id" "PATHWARD_DEVICE_CLI=$device_cli" "PATHWARD_OPERATOR_CLI=$operator_cli" "PATHWARD_OKTA_SCENARIO=$mode" bash "$lab/check.sh"
echo "OKTA-INTEGRATION: offline $1 passed (not tenant acceptance)"
# Verify disposal before returning success to a declarative acceptance driver.
cleanup
