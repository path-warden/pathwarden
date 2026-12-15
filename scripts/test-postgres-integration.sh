#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
runner="$root/scripts/run-postgres-integration.sh"
fake_cargo="$root/scripts/fixtures/postgres-runner-cargo.sh"
fake_psql="$root/scripts/fixtures/postgres-runner-psql.sh"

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

run_expect 1 test-failure env \
    PATHWARD_TEST_PG_URL=postgres://fixture/test \
    CARGO_BIN="$fake_cargo" PSQL_BIN="$fake_psql" \
    FAKE_CARGO_MODE=fail FAKE_PSQL_MODE=pass \
    bash "$runner"

run_expect 2 missing-service env -u PATHWARD_TEST_PG_URL \
    PG_RUNNER_DISABLE_PROVISION=1 \
    CARGO_BIN="$fake_cargo" PSQL_BIN="$fake_psql" \
    bash "$runner"

run_expect 2 unreachable-service env \
    PATHWARD_TEST_PG_URL=postgres://fixture/test \
    CARGO_BIN="$fake_cargo" PSQL_BIN="$fake_psql" \
    FAKE_PSQL_MODE=fail \
    bash "$runner"

run_expect 1 zero-tests-selected env \
    PATHWARD_TEST_PG_URL=postgres://fixture/test \
    CARGO_BIN="$fake_cargo" PSQL_BIN="$fake_psql" \
    FAKE_CARGO_MODE=zero FAKE_PSQL_MODE=pass \
    bash "$runner"

printf 'postgres integration runner self-test: PASS\n'
