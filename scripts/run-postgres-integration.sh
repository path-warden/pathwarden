#!/usr/bin/env bash
# Run every live-PostgreSQL contract and prove that the expected tests were selected.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

cargo_bin="${CARGO_BIN:-cargo}"
psql_bin="${PSQL_BIN:-psql}"
container_name=""

blocked() {
    printf 'POSTGRES-INTEGRATION: BLOCKED: %s\n' "$*" >&2
    exit 2
}

cleanup() {
    if [ -n "$container_name" ]; then
        docker rm -f "$container_name" >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT

if [ -z "${PATHWARD_TEST_PG_URL:-}" ]; then
    if [ "${PG_RUNNER_DISABLE_PROVISION:-0}" = "1" ]; then
        blocked 'PATHWARD_TEST_PG_URL is unset and automatic provisioning is disabled'
    fi
    command -v docker >/dev/null 2>&1 || blocked \
        'PATHWARD_TEST_PG_URL is unset and Docker is unavailable for automatic provisioning'
    container_name="pathwarden-pg-test-$$"
    if ! docker run --rm -d \
        --name "$container_name" \
        -e POSTGRES_PASSWORD=pathwarden \
        -e POSTGRES_DB=pathwarden_test \
        -p 127.0.0.1::5432 \
        postgres:16-alpine >/dev/null; then
        blocked 'failed to provision PostgreSQL 16 with Docker'
    fi
    port="$(docker port "$container_name" 5432/tcp 2>/dev/null | tail -n 1 | sed 's/.*://')"
    [ -n "$port" ] || blocked 'provisioned PostgreSQL has no published port'
    export PATHWARD_TEST_PG_URL="postgres://postgres:pathwarden@127.0.0.1:${port}/pathwarden_test"
    ready=0
    for _ in $(seq 1 60); do
        # Initialization briefly accepts Unix sockets before the final TCP listener exists.
        if docker exec "$container_name" pg_isready -h 127.0.0.1 -U postgres -d pathwarden_test >/dev/null 2>&1; then
            ready=1
            break
        fi
        sleep 0.5
    done
    [ "$ready" -eq 1 ] || blocked 'provisioned PostgreSQL did not become ready within 30 seconds'
    printf 'POSTGRES-INTEGRATION: provisioned PostgreSQL 16 at %s\n' "$PATHWARD_TEST_PG_URL"
else
    if [ "$psql_bin" = "psql" ]; then
        command -v psql >/dev/null 2>&1 || blocked \
            'psql is required to check the configured PATHWARD_TEST_PG_URL'
    fi
    probe="$($psql_bin "$PATHWARD_TEST_PG_URL" -v ON_ERROR_STOP=1 -Atqc 'SELECT 1' 2>/dev/null)" ||
        blocked 'configured PostgreSQL service is unreachable or rejected the probe'
    [ "$probe" = "1" ] || blocked "PostgreSQL probe returned unexpected output: $probe"
    printf 'POSTGRES-INTEGRATION: configured PostgreSQL probe passed\n'
fi

run_suite() {
    label="$1"
    expected="$2"
    shift 2
    log="$(mktemp "${TMPDIR:-/tmp}/pathwarden-pg-${label}.XXXXXX")"
    set +e
    "$cargo_bin" "$@" 2>&1 | tee "$log"
    status="${PIPESTATUS[0]}"
    set -e
    if [ "$status" -ne 0 ]; then
        rm -f "$log"
        printf 'POSTGRES-INTEGRATION: FAIL: %s exited %s\n' "$label" "$status" >&2
        exit 1
    fi
    passed="$(awk '/test result:/ { sum += $4 } END { print sum + 0 }' "$log")"
    rm -f "$log"
    if [ "$passed" -ne "$expected" ]; then
        printf 'POSTGRES-INTEGRATION: FAIL: %s selected %s passing tests; expected %s\n' \
            "$label" "$passed" "$expected" >&2
        exit 1
    fi
    printf 'POSTGRES-INTEGRATION: PASS: %s (%s/%s tests)\n' "$label" "$passed" "$expected"
}

run_suite backend 10 test -p pw-backend-pg -- --ignored --skip tests::pg_commit_worker
run_suite audit 1 test -p pw-audit --test postgres -- --ignored --skip pg_audit_worker
run_suite database-resource-store 1 test -p pw-database --test resource_store -- --ignored
run_suite recording-matrix 1 test -p pw-recording --test backend_matrix -- --ignored

printf 'POSTGRES-INTEGRATION: PASS: all 13 live PostgreSQL contracts executed\n'
