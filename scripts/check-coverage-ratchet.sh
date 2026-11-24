#!/usr/bin/env bash
# Compare a complete coverage summary to the reviewed line/branch baseline.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=coverage.env
. "$root/scripts/coverage.env"
summary="${COVERAGE_SUMMARY:-$root/target/coverage/coverage-summary.json}"
baseline="${COVERAGE_BASELINE:-$root/specs/clippy-error-handling-hardening/coverage-baseline.json}"

[ -f "$summary" ] || {
    printf 'COVERAGE-RATCHET: BLOCKED: summary not found: %s\n' "$summary" >&2
    exit 2
}
[ -f "$baseline" ] || {
    printf 'COVERAGE-RATCHET: BLOCKED: reviewed baseline not found: %s\n' "$baseline" >&2
    exit 2
}

for document in "$summary" "$baseline"; do
    jq -e --arg version "$CARGO_LLVM_COV_VERSION" '
        .schema_version == 1 and .toolchain.cargo_llvm_cov == $version and
        (.workspace.lines | type == "number") and
        (.workspace.branches | type == "number")
    ' "$document" >/dev/null || {
        printf 'COVERAGE-RATCHET: FAIL: invalid schema/tool version: %s\n' "$document" >&2
        exit 1
    }
done

for required_job in $COVERAGE_REQUIRED_JOBS; do
    for document in "$summary" "$baseline"; do
        status="$(jq -r --arg job "$required_job" '.jobs[] | select(.name == $job) | .status' "$document")"
        if [ "$status" != "pass" ]; then
            printf 'COVERAGE-RATCHET: FAIL: required job %s is %s in %s\n' \
                "$required_job" "${status:-missing}" "$document" >&2
            exit 1
        fi
    done
done

expected_packages="$(printf '%s\n' $COVERAGE_EXECUTABLE_PACKAGES | sort)"
for document in "$summary" "$baseline"; do
    actual_packages="$(jq -r '.packages[].package' "$document" | sort)"
    if [ "$actual_packages" != "$expected_packages" ]; then
        printf 'COVERAGE-RATCHET: FAIL: executable package set mismatch in %s\n' "$document" >&2
        exit 1
    fi
done

jq -e --slurpfile baseline "$baseline" '
    .toolchain == $baseline[0].toolchain and
    .workspace.lines >= $baseline[0].workspace.lines and
    .workspace.branches >= $baseline[0].workspace.branches and
    all(.packages[] as $current;
        ($baseline[0].packages[] | select(.package == $current.package)) as $prior |
        $current.lines >= $prior.lines and $current.branches >= $prior.branches)
' "$summary" >/dev/null || {
    printf 'COVERAGE-RATCHET: FAIL: toolchain changed or line/branch coverage regressed\n' >&2
    exit 1
}

printf 'COVERAGE-RATCHET: PASS: workspace and 8 executable packages meet the reviewed baseline\n'
