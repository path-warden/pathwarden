#!/usr/bin/env bash
# Run the mandatory SSH wire and pathward CLI contracts and prove their expected tests executed.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

cargo_bin="${CARGO_BIN:-cargo}"
ssh_shell_bin="${SSH_SHELL_BIN:-/usr/bin/bash}"

blocked() {
    printf 'SSH-CLI-INTEGRATION: BLOCKED: %s\n' "$*" >&2
    exit 2
}

[ -x "$ssh_shell_bin" ] || blocked "required SSH command shell is unavailable: $ssh_shell_bin"
if [ "$cargo_bin" = "cargo" ]; then
    command -v cargo >/dev/null 2>&1 || blocked 'cargo is unavailable'
elif [ ! -x "$cargo_bin" ]; then
    blocked "configured cargo runner is not executable: $cargo_bin"
fi

run_suite() {
    label="$1"
    shift
    log="$(mktemp "${TMPDIR:-/tmp}/pathwarden-ssh-cli-${label}.XXXXXX")"
    set +e
    "$cargo_bin" "$@" 2>&1 | tee "$log"
    status="${PIPESTATUS[0]}"
    set -e
    if [ "$status" -ne 0 ]; then
        rm -f "$log"
        printf 'SSH-CLI-INTEGRATION: FAIL: %s exited %s\n' "$label" "$status" >&2
        exit 1
    fi
    passed="$(awk '/test result:/ { sum += $4 } END { print sum + 0 }' "$log")"
    rm -f "$log"
    if [ "$passed" -eq 0 ]; then
        printf 'SSH-CLI-INTEGRATION: FAIL: %s selected no passing tests\n' "$label" >&2
        exit 1
    fi
    printf 'SSH-CLI-INTEGRATION: PASS: %s (%s tests)\n' "$label" "$passed"
}

run_suite ssh-wire test -p pw-ssh
run_suite pathward-cli test -p pathward

printf 'SSH-CLI-INTEGRATION: PASS: host wire and CLI suites executed; run run-ssh-os-integration.sh for OS isolation qualification\n'
