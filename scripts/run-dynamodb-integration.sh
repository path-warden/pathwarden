#!/usr/bin/env bash
# Run excluded DynamoDB Clippy plus the live DynamoDB-Local conformance owner.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

cargo_bin="${CARGO_BIN:-cargo}"
curl_bin="${CURL_BIN:-curl}"
container_name=""

blocked() {
    printf 'DYNAMODB-INTEGRATION: BLOCKED: %s\n' "$*" >&2
    exit 2
}

cleanup() {
    if [ -n "$container_name" ]; then
        docker rm -f "$container_name" >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT

if [ -z "${DYNAMODB_ENDPOINT:-}" ]; then
    if [ "${DYNAMO_RUNNER_DISABLE_PROVISION:-0}" = "1" ]; then
        blocked 'DYNAMODB_ENDPOINT is unset and automatic provisioning is disabled'
    fi
    command -v docker >/dev/null 2>&1 || blocked \
        'DYNAMODB_ENDPOINT is unset and Docker is unavailable for automatic provisioning'
    container_name="pathwarden-dynamodb-test-$$"
    if ! docker run --rm -d \
        --name "$container_name" \
        -p 127.0.0.1::8000 \
        amazon/dynamodb-local:latest >/dev/null; then
        blocked 'failed to provision DynamoDB-Local with Docker'
    fi
    port="$(docker port "$container_name" 8000/tcp 2>/dev/null | tail -n 1 | sed 's/.*://')"
    [ -n "$port" ] || blocked 'provisioned DynamoDB-Local has no published port'
    export DYNAMODB_ENDPOINT="http://127.0.0.1:${port}"
else
    if [ "$curl_bin" = "curl" ]; then
        command -v curl >/dev/null 2>&1 || blocked \
            'curl is required to check the configured DYNAMODB_ENDPOINT'
    fi
fi

ready=0
for _ in $(seq 1 "${DYNAMO_RUNNER_PROBE_ATTEMPTS:-60}"); do
    if "$curl_bin" --silent --output /dev/null --max-time 1 "$DYNAMODB_ENDPOINT"; then
        ready=1
        break
    fi
    sleep 0.5
done
[ "$ready" -eq 1 ] || blocked 'DynamoDB-Local did not become reachable within 30 seconds'
printf 'DYNAMODB-INTEGRATION: service probe passed at %s\n' "$DYNAMODB_ENDPOINT"

if ! "$cargo_bin" clippy \
    --manifest-path "$root/crates/backend-dynamo/Cargo.toml" \
    --all-targets -- -D warnings; then
    printf 'DYNAMODB-INTEGRATION: FAIL: excluded-manifest Clippy failed\n' >&2
    exit 1
fi
printf 'DYNAMODB-INTEGRATION: PASS: excluded-manifest Clippy\n'

log="$(mktemp "${TMPDIR:-/tmp}/pathwarden-dynamo-tests.XXXXXX")"
set +e
"$cargo_bin" test \
    --manifest-path "$root/crates/backend-dynamo/Cargo.toml" \
    -- --ignored 2>&1 | tee "$log"
status="${PIPESTATUS[0]}"
set -e
if [ "$status" -ne 0 ]; then
    rm -f "$log"
    printf 'DYNAMODB-INTEGRATION: FAIL: live conformance suite exited %s\n' "$status" >&2
    exit 1
fi
passed="$(awk '/test result:/ { sum += $4 } END { print sum + 0 }' "$log")"
rm -f "$log"
if [ "$passed" -ne 1 ]; then
    printf 'DYNAMODB-INTEGRATION: FAIL: selected %s live tests; expected 1\n' "$passed" >&2
    exit 1
fi

printf 'DYNAMODB-INTEGRATION: PASS: live conformance executed (1/1 test)\n'
