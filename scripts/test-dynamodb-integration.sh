#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
runner="$root/scripts/run-dynamodb-integration.sh"
fake_cargo="$root/scripts/fixtures/dynamodb-runner-cargo.sh"
fake_curl="$root/scripts/fixtures/dynamodb-runner-curl.sh"

run_expect() {
    expected="$1"
    label="$2"
    shift 2
    set +e
    output="$($@ 2>&1)"
    status="$?"
    set -e
    if [ "$status" -ne "$expected" ]; then
        printf 'FAIL: %s returned %s, expected %s\n%s\n' "$label" "$status" "$expected" "$output" >&2
        exit 1
    fi
    printf 'PASS: %s\n' "$label"
}

run_expect 0 pass env \
    DYNAMODB_ENDPOINT=http://fixture \
    CARGO_BIN="$fake_cargo" CURL_BIN="$fake_curl" \
    FAKE_DYNAMO_CARGO_MODE=pass FAKE_DYNAMO_CURL_MODE=pass \
    bash "$runner"

run_expect 1 test-failure env \
    DYNAMODB_ENDPOINT=http://fixture \
    CARGO_BIN="$fake_cargo" CURL_BIN="$fake_curl" \
    FAKE_DYNAMO_CARGO_MODE=fail FAKE_DYNAMO_CURL_MODE=pass \
    bash "$runner"

run_expect 2 missing-service env -u DYNAMODB_ENDPOINT \
    DYNAMO_RUNNER_DISABLE_PROVISION=1 \
    CARGO_BIN="$fake_cargo" CURL_BIN="$fake_curl" \
    bash "$runner"

run_expect 2 unreachable-service env \
    DYNAMODB_ENDPOINT=http://fixture \
    CARGO_BIN="$fake_cargo" CURL_BIN="$fake_curl" \
    FAKE_DYNAMO_CURL_MODE=fail DYNAMO_RUNNER_PROBE_ATTEMPTS=1 \
    bash "$runner"

run_expect 1 zero-tests-selected env \
    DYNAMODB_ENDPOINT=http://fixture \
    CARGO_BIN="$fake_cargo" CURL_BIN="$fake_curl" \
    FAKE_DYNAMO_CARGO_MODE=zero FAKE_DYNAMO_CURL_MODE=pass \
    bash "$runner"

printf 'DynamoDB integration runner self-test: PASS\n'
