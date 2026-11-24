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
binary="$(realpath "$PATHWARD_DEVICE_CLI"):/usr/local/bin/pathward-device:ro"
docker volume create "$home_volume" >/dev/null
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
${compose[@]} exec -T -e DEVICE_URL="$url" management node --input-type=module - <"$root/device-browser.mjs"
wait "$cli_pid"
got=$(docker run --rm --network none --entrypoint /usr/local/bin/pathward-device -v "$binary" \
  -e HOME=/run/device-home -v "$home_volume:/run/device-home" "$PATHWARD_IMAGE" \
  --proxy-addr pw.test:443 --cluster okta-offline whoami)
subject='synthetic.operator'
[[ $expected == workforce ]] && subject='saml.operator@offline.invalid'
grep -Fxq "user: $subject" <<<"$got" || { echo 'device whoami did not report mapped subject' >&2; exit 1; }
! grep -q 'fixture-admin' <<<"$got" || { echo 'device identity unexpectedly used local administrator' >&2; exit 1; }
echo "Device: $expected granted only the initiating CLI a credential for $subject"
