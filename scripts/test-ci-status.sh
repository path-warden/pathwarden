#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
export CI_STATUS_FILE="$work/status.tsv"

# shellcheck source=ci-status.sh
. "$root/scripts/ci-status.sh"

run_required "passing-step" bash -c 'exit 0'
if run_required "missing-step" pathwarden-command-that-does-not-exist; then
    printf 'FAIL: missing command was reported as successful\n' >&2
    exit 1
fi
if require_executed "never-started-step"; then
    printf 'FAIL: unexecuted required step was reported as successful\n' >&2
    exit 1
fi

grep -F $'passing-step\tpass\t0' "$CI_STATUS_FILE" >/dev/null
grep -F $'missing-step\tblocked\t127' "$CI_STATUS_FILE" >/dev/null
grep -F $'never-started-step\tblocked\t125' "$CI_STATUS_FILE" >/dev/null

printf 'CI status tests: pass\n'
