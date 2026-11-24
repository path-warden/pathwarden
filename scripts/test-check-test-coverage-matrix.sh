#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
checker="$root/scripts/check-test-coverage-matrix.sh"
matrix="$root/specs/clippy-error-handling-hardening/test-coverage-matrix.md"
fake_cargo="$root/scripts/fixtures/coverage-matrix-cargo.sh"

run_expect() {
    expected="$1"
    label="$2"
    shift 2
    set +e
    output="$($@ 2>&1)"
    status="$?"
    set -e
    if [ "$status" -ne "$expected" ]; then
        printf 'FAIL: %s returned %s, expected %s\n%s\n' \
            "$label" "$status" "$expected" "$output" >&2
        exit 1
    fi
    printf 'PASS: %s\n' "$label"
}

run_expect 0 pass env MATRIX_FILE="$matrix" CARGO_BIN="$fake_cargo" \
    FAKE_MATRIX_CARGO_MODE=pass bash "$checker"
run_expect 1 command-failure env MATRIX_FILE="$matrix" CARGO_BIN="$fake_cargo" \
    FAKE_MATRIX_CARGO_MODE=fail bash "$checker"
run_expect 1 zero-selection env MATRIX_FILE="$matrix" CARGO_BIN="$fake_cargo" \
    FAKE_MATRIX_CARGO_MODE=zero bash "$checker"

printf 'Coverage matrix checker self-test: PASS\n'
