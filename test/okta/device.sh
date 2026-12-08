#!/usr/bin/env bash
set -euo pipefail
root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
: "${COMPOSE_PROJECT_NAME:?set unique COMPOSE_PROJECT_NAME}"
: "${PATHWARD_DEVICE_CLI:?set PATHWARD_DEVICE_CLI to a locally built pathward binary}"
[[ -x "$PATHWARD_DEVICE_CLI" ]] || { echo "device CLI is not executable: $PATHWARD_DEVICE_CLI" >&2; exit 2; }
: "${PATHWARD_IMAGE:?set PATHWARD_IMAGE to local server image}"
compose=(docker compose --env-file /dev/null --project-directory "$root" -f "$root/compose.yaml")
network="${COMPOSE_PROJECT_NAME}_okta"
device_name="${COMPOSE_PROJECT_NAME}_device_${PATHWARD_DEVICE_AUTH:-default}"
home_volume="${device_name}_home"
out=$(mktemp)
trap 'rm -f "$out"; docker rm -f "$device_name" >/dev/null 2>&1 || :; docker volume rm "$home_volume" >/dev/null 2>&1 || :' EXIT
auth_args=()
if [[ -n ${PATHWARD_DEVICE_AUTH:-} ]]; then auth_args=(--auth "$PATHWARD_DEVICE_AUTH"); fi
if [[ ${PATHWARD_DEVICE_AUTH:-} == test-entra ]]; then auth_args+=(--identifier member@routing.example); fi
binary="$(realpath "$PATHWARD_DEVICE_CLI"):/usr/local/bin/pathward-device:ro"
docker volume create --label "pathwarden.fixture.device-home=$COMPOSE_PROJECT_NAME" "$home_volume" >/dev/null
docker run --rm --name "$device_name" --network "$network" \
  --entrypoint /usr/local/bin/pathward-device -e HOME=/run/device-home \
  -v "$binary" \
  -v "$FIXTURE_DIR/certs/offline-ca.pem:/run/device/ca.pem:ro" \
  -v "$home_volume:/run/device-home" "$PATHWARD_IMAGE" \
  --proxy-addr pw.test:443 --cluster okta-offline \
  login --browser "${auth_args[@]}" --ca /run/device/ca.pem >"$out" 2>&1 &
cli_pid=$!
url=''
for _ in $(seq 1 60); do
  url=$(grep -oE 'https://pw\.test(:443)?/web/sso/[a-zA-Z0-9_-]+/login\?login_token_id=[0-9a-f]{64}' "$out" | head -n1 || :)
  [[ -n "$url" ]] && break
  if ! kill -0 "$cli_pid" 2>/dev/null; then
    echo 'device CLI exited before producing its login URL' >&2
    exit 1
  fi
  sleep 1
done
[[ -n "$url" ]] || { echo 'device CLI did not produce a login URL' >&2; exit 1; }
expected=${PATHWARD_DEVICE_AUTH:-workforce}
[[ $url == */web/sso/"$expected"/login\?login_token_id=* ]] || { echo 'Incorrect connector selection' >&2; exit 1; }
# A copied browser link contains only the public token ID; it cannot poll.
token_id=${url##*=}
# Capture the device's public key before the browser authorizes issuance.
csr_public=$(printf '%s\n' \
  "SELECT convert_from(value,'UTF8')::jsonb->>'client_csr_pem' FROM kv WHERE key='/web_login_tokens/' || :'id';" |
  "${compose[@]}" exec -T postgres psql -U pathwarden -At -v ON_ERROR_STOP=1 -v "id=$token_id" |
  openssl req -noout -pubkey)
${compose[@]} exec -T -e TOKEN_ID="$token_id" provider python -I - <<'PY'
import os, socket, ssl
ctx = ssl.create_default_context(cafile="/tls/ca.pem")
ctx.set_alpn_protocols(["pathward-auth"])
with socket.create_connection(("pw.test", 443), timeout=5) as raw:
    with ctx.wrap_socket(raw, server_hostname="pw.test") as tls:
        tls.sendall(("GET /auth/v1/login_tokens/" + os.environ["TOKEN_ID"] +
                     " HTTP/1.1\r\nHost: pw.test\r\nConnection: close\r\n\r\n").encode())
        status = tls.recv(128).split(b" ", 2)[1]
if status != b"401":
    raise SystemExit("browser link alone unexpectedly polled a device token")
PY
subject=sso:9f849671396a72675fb3da517f5aa2400358c836a2b66a700b63d1d7b6328450
[[ $expected == workforce ]] && subject=sso:539561136290d42ad92df88cf002d248d6b2511424677452bf9d5372a39e5c4c
[[ $expected == test-entra ]] && subject=sso:803a76afb2cea8c5572676b477b702d9a5c007c90e38db26689b4e55189a8858
[[ $expected == test-saml ]] && subject=sso:ec34bd8bda8fc24895ec36ebf4ca69464650e9c84962b4f55915dc0eff8156ac
[[ ${PARITY_DEPARTMENT:-} == finance ]] && subject=sso:483f79bd7b1ebc939f67fc0ba5bb5170b948afbdbc082c79cf40cd4359cdf7ec
if [[ ${PARITY_DEPARTMENT:-} ]]; then
  # Run renewal before device issuance, so revocation is tested with an unexpired certificate.
  "${compose[@]}" exec -T -e EXPECTED_SUBJECT="$subject" -e PARITY_RENEW=1 -e PARITY_DEPARTMENT="$PARITY_DEPARTMENT" \
    management node --input-type=module - <"$root/device-browser.mjs"
fi
"${compose[@]}" exec -T -e DEVICE_URL="$url" -e EXPECTED_SUBJECT="$subject" -e PARITY_DEPARTMENT="${PARITY_DEPARTMENT:-}" \
  management node --input-type=module - <"$root/device-browser.mjs"
wait "$cli_pid"
# The private key stays in the isolated device home. OpenSSL checks the local
# key/certificate pair; only the public certificate crosses this process boundary.
issued_public=$(docker run --rm --pull never --network none -v "$home_volume:/home:ro" \
  "$(grep '^python:' "$root/images.lock")" python -Ic '
import ssl
from pathlib import Path
profile = Path("/home/.pathward/keys/okta-offline")
cert = profile / "tls-cert.pem"
ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_cert_chain(cert, profile / "tls-key.pem")
print(cert.read_text(), end="")
' | openssl x509 -noout -pubkey)
[[ $issued_public == "$csr_public" ]] || { echo 'device certificate does not match the pre-approval CSR' >&2; exit 1; }
echo 'Device: signed certificate matches the pre-approval CSR and the local private key'
profile_cli=(docker run --rm --pull never --network none --entrypoint /usr/local/bin/pathward-device -v "$binary" \
  -e HOME=/run/device-home -v "$home_volume:/run/device-home" "$PATHWARD_IMAGE" \
  --proxy-addr pw.test:443 --cluster okta-offline)
got=$("${profile_cli[@]}" whoami)
grep -Fxq "user: $subject" <<<"$got" || { echo 'device whoami did not report mapped subject' >&2; exit 1; }
! grep -q 'fixture-admin' <<<"$got" || { echo 'device identity unexpectedly used local administrator' >&2; exit 1; }
echo "Device: $expected granted only the initiating CLI a credential for $subject"
if [[ $expected == test-saml ]]; then
  docker run --rm -i --pull never --network "$network" -v "$home_volume:/home:ro" \
    -v "$FIXTURE_DIR/cluster-ca.pem:/cluster-ca.pem:ro" "$(grep '^python:' "$root/images.lock")" \
    python -I - <"$root/saml-app-decisions.py"
fi
if [[ -n ${PARITY_DEPARTMENT:-} ]]; then
  cred=/run/device-home/.pathward/keys/okta-offline
  # Select only public provenance and times, never serialized session rows or JWTs.
  statement="SELECT json_build_object('subject', s->>'username', 'connector', s->>'connector_id',
    'roles', s->'roles', 'role_revision', guard->'Revision'->>'revision',
    'issued', s->'issued_at'->'secs_since_epoch', 'expires', s->'expires_at'->'secs_since_epoch')
    FROM (SELECT convert_from(value,'UTF8')::jsonb s FROM kv WHERE key LIKE '/web_sessions/%') sessions
    CROSS JOIN LATERAL jsonb_array_elements(s->'authority_checks') guard
    WHERE guard->'Revision'->>'key'='/roles/parity-status'
      AND s->>'username'=:'subject' AND s->>'connector_id'='okta'
    ORDER BY (s->'issued_at'->>'secs_since_epoch')::bigint DESC LIMIT 1;"
  receipt=$(printf '%s\n' "$statement" | "${compose[@]}" exec -T postgres \
    psql -U pathwarden -At -v ON_ERROR_STOP=1 -v "subject=$subject")
  jq -sce 'if length == 1 and (.[0] | .role_revision != null and (.roles|sort) == ["admin","parity-status"] and .issued > 0 and .expires > .issued and .expires <= .issued + 40)
    then .[0] else error("missing or invalid session authority receipt") end' <<<"$receipt"
  cert_until=$(docker run --rm --pull never --network none -v "$home_volume:/run/device-home:ro" \
    "$(grep '^python:' "$root/images.lock")" python -Ic \
    'import ssl,sys; c=ssl._ssl._test_decode_cert(sys.argv[1]); print("native certificate UTC:", c["notBefore"], "to", c["notAfter"], file=sys.stderr); print(ssl.cert_time_to_seconds(c["notAfter"]))' \
    "$cred/tls-cert.pem")
  (( cert_until <= $(jq -r .expires <<<"$receipt") && cert_until > $(date +%s) )) || {
    echo 'native certificate: expired or exceeds web-session authority' >&2; exit 1;
  }
  # pathwardctl reconciles its local trust cache even for a read-only status call.
  cmd=(docker run --rm --pull never --network "$network" -v "$home_volume:/run/device-home" \
    -v "$PATHWARD_OPERATOR_CLI:/bin/pathwardctl:ro" --entrypoint /bin/pathwardctl "$PATHWARD_IMAGE" \
    --proxy-addr pw-a.test:443 --cert "$cred/tls-cert.pem" --key "$cred/tls-key.pem" --trust "$cred/trust.json" \
    okta status --tenant engineering --integration parity)
  if [[ $PARITY_DEPARTMENT == engineering ]]; then
    "${cmd[@]}" | jq -e '.tenant == "engineering" and .integration_id == "parity" and .revision == 1' >/dev/null
    echo 'native certificate: engineering/parity revision 1 allowed'
    docker run --rm -i --pull never --network "$network" \
      -e PARITY_LOCK_SUBJECT="$subject" -v "$FIXTURE_DIR/cluster-ca.pem:/cluster-ca.pem:ro" \
      "$(grep '^python:' "$root/images.lock")" python -I - <"$root/seed-operators.py"
    if "${cmd[@]}" >"$out" 2>&1 || ! grep -Eiq '(401|403|locked|access denied)' "$out"; then
      echo 'native certificate: expected existing certificate to be denied after lock' >&2; exit 1
    fi
    (( cert_until > $(date +%s) )) || { echo 'certificate expired during revocation test' >&2; exit 1; }
    echo 'native certificate: previously allowed resource now denied after lock'
  elif "${cmd[@]}" >"$out" 2>&1 || ! grep -Fq 'HTTP 403' "$out"; then
    echo 'native certificate: expected an authenticated resource denial' >&2; exit 1
  else
    echo 'native certificate: engineering/parity forbidden (HTTP 403)'
  fi
fi
# Logout must work offline; local removal is not upstream signout or revocation.
"${profile_cli[@]}" logout
if "${profile_cli[@]}" whoami >"$out" 2>&1 || ! grep -Fq 'run `login` first' "$out"; then
  echo 'device logout did not leave the selected profile logged out' >&2; exit 1
fi
docker run --rm --pull never --network none -v "$home_volume:/home:ro" \
  "$(grep '^python:' "$root/images.lock")" python -Ic '
from pathlib import Path
root = Path("/home/.pathward/keys/okta-offline")
if any((root / name).exists() for name in ("tls-key.pem", "tls-cert.pem", "trust.json", ".operations.json")):
    raise SystemExit("device logout retained credential or operation state")
'
echo 'Device: local profile removed offline'
