#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
runner="$root/scripts/run-ssh-cli-integration.sh"
fake_cargo="$root/scripts/fixtures/ssh-cli-runner-cargo.sh"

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

run_expect 0 pass env CARGO_BIN="$fake_cargo" FAKE_SSH_CLI_CARGO_MODE=pass bash "$runner"
run_expect 1 test-failure env CARGO_BIN="$fake_cargo" FAKE_SSH_CLI_CARGO_MODE=fail bash "$runner"
run_expect 2 missing-prerequisite env CARGO_BIN="$fake_cargo" SSH_SHELL_BIN=/missing/pathward-shell bash "$runner"
run_expect 1 zero-tests-selected env CARGO_BIN="$fake_cargo" FAKE_SSH_CLI_CARGO_MODE=zero bash "$runner"

printf 'SSH/CLI integration runner self-test: PASS\n'
