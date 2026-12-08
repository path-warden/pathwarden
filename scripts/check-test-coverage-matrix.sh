#!/usr/bin/env bash
# Execute every named local security contract in the coverage matrix with exact selection.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
matrix="${MATRIX_FILE:-$root/specs/clippy-error-handling-hardening/test-coverage-matrix.md}"
cargo_bin="${CARGO_BIN:-cargo}"

[ -f "$matrix" ] || {
    printf 'COVERAGE-MATRIX: FAIL: matrix not found: %s\n' "$matrix" >&2
    exit 1
}
if [ "$cargo_bin" = "cargo" ]; then
    command -v cargo >/dev/null 2>&1 || {
        printf 'COVERAGE-MATRIX: BLOCKED: cargo is unavailable\n' >&2
        exit 2
    }
elif [ ! -x "$cargo_bin" ]; then
    printf 'COVERAGE-MATRIX: BLOCKED: cargo runner is not executable: %s\n' "$cargo_bin" >&2
    exit 2
fi

rows="$(mktemp "${TMPDIR:-/tmp}/pathwarden-coverage-matrix.XXXXXX")"
trap 'rm -f "$rows"' EXIT
awk -F '|' '
    /^\| REQ-SEC-/ {
        for (i = 2; i <= 8; i++) {
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", $i)
        }
        printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", $2, $3, $4, $5, $6, $7, $8
    }
' "$matrix" >"$rows"

expected_criteria='REQ-SEC-AUTHENTICATION REQ-SEC-AUTHORIZATION REQ-SEC-CREDENTIAL-ISSUANCE REQ-SEC-LOCKS REQ-SEC-AUDIT-DURABILITY REQ-SEC-BACKEND-ATOMICITY-WATCHERS REQ-SEC-PROTOCOL-IDENTITY'
for criterion in $expected_criteria; do
    count="$(awk -F '\t' -v criterion="$criterion" '$1 == criterion { count++ } END { print count + 0 }' "$rows")"
    if [ "$count" -ne 1 ]; then
        printf 'COVERAGE-MATRIX: FAIL: criterion %s has %s rows; expected 1\n' \
            "$criterion" "$count" >&2
        exit 1
    fi
done

row_count=0
while IFS=$'\t' read -r criterion positive_package positive_test negative_package negative_test owner prerequisites; do
    [ -n "$criterion" ] || continue
    row_count=$((row_count + 1))
    if [ "$positive_test" = "$negative_test" ] && [ "$positive_package" = "$negative_package" ]; then
        printf 'COVERAGE-MATRIX: FAIL: %s reuses one test as positive and negative evidence\n' \
            "$criterion" >&2
        exit 1
    fi
    if [ "$owner" != "workspace-tests" ] || [ "$prerequisites" != "none" ]; then
        printf 'COVERAGE-MATRIX: FAIL: unsupported local owner/prerequisite for %s: %s/%s\n' \
            "$criterion" "$owner" "$prerequisites" >&2
        exit 1
    fi

    for polarity_package_test in \
        "positive|$positive_package|$positive_test" \
        "negative|$negative_package|$negative_test"; do
        polarity="${polarity_package_test%%|*}"
        rest="${polarity_package_test#*|}"
        package="${rest%%|*}"
        test_name="${rest#*|}"
        log="$(mktemp "${TMPDIR:-/tmp}/pathwarden-matrix-test.XXXXXX")"
        set +e
        "$cargo_bin" test -p "$package" --lib "$test_name" -- --exact 2>&1 | tee "$log"
        status="${PIPESTATUS[0]}"
        set -e
        if [ "$status" -ne 0 ]; then
            rm -f "$log"
            printf 'COVERAGE-MATRIX: FAIL: %s %s test failed: %s::%s\n' \
                "$criterion" "$polarity" "$package" "$test_name" >&2
            exit 1
        fi
        passed="$(awk '/test result:/ { sum += $4 } END { print sum + 0 }' "$log")"
        ignored="$(awk '/test result:/ { sum += $8 } END { print sum + 0 }' "$log")"
        rm -f "$log"
        if [ "$passed" -ne 1 ] || [ "$ignored" -ne 0 ]; then
            printf 'COVERAGE-MATRIX: FAIL: %s %s selected passed=%s ignored=%s; expected 1/0: %s::%s\n' \
                "$criterion" "$polarity" "$passed" "$ignored" "$package" "$test_name" >&2
            exit 1
        fi
        printf 'COVERAGE-MATRIX: PASS: %s %s %s::%s\n' \
            "$criterion" "$polarity" "$package" "$test_name"
    done
done <"$rows"

if [ "$row_count" -ne 7 ]; then
    printf 'COVERAGE-MATRIX: FAIL: found %s security rows; expected 7\n' "$row_count" >&2
    exit 1
fi
printf 'COVERAGE-MATRIX: PASS: 14/14 named security contracts executed\n'
