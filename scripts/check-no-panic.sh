#!/usr/bin/env bash
# Enforce the repository-wide ban on panic shortcuts and local lint exemptions.
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/.." && pwd)"
root="${PATHWARD_SOURCE_ROOT:-$repo_root}"
mode="zero"
baseline=""

usage() {
    printf 'usage: %s [--ratchet BASELINE | --write-baseline BASELINE]\n' "$0" >&2
}

case "${1:-}" in
    "")
        ;;
    --ratchet|--write-baseline)
        mode="${1#--}"
        baseline="${2:-}"
        if [ -z "$baseline" ] || [ "$#" -ne 2 ]; then
            usage
            exit 2
        fi
        ;;
    *)
        usage
        exit 2
        ;;
esac

if [ "$mode" = "ratchet" ] && [ ! -f "$baseline" ]; then
    printf 'ERROR: no-panic baseline does not exist: %s\n' "$baseline" >&2
    exit 2
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
current="$work/current.tsv"
diagnostics="$work/diagnostics.txt"
: >"$current"
: >"$diagnostics"

roots=()
for directory in crates services bins; do
    if [ -d "$root/$directory" ]; then
        roots+=("$root/$directory")
    fi
done

if [ "${#roots[@]}" -eq 0 ]; then
    printf 'ERROR: no first-party Rust source roots found beneath %s\n' "$root" >&2
    exit 2
fi

while IFS= read -r -d '' file; do
    relative="${file#"$root"/}"
    awk -v path="$relative" -v diagnostics="$diagnostics" '
        function occurrences(text, expression, count) {
            count = 0
            while (match(text, expression)) {
                count++
                text = substr(text, RSTART + RLENGTH)
            }
            return count
        }
        {
            source = $0
            trimmed = source
            sub(/^[[:space:]]+/, "", trimmed)
            if (trimmed ~ /^\/\//) {
                next
            }

            unwraps = occurrences(source, "\\.unwrap[[:space:]]*\\(")
            expects = occurrences(source, "\\.expect[[:space:]]*\\(")
            allowances = 0
            if (source ~ /allow[[:space:]]*\(/ &&
                source ~ /clippy::unwrap_used|clippy::expect_used/) {
                allowances = 1
            }

            if (unwraps + expects + allowances > 0) {
                printf "%s:%d: %s\n", path, FNR, source >> diagnostics
            }
            unwrap_count += unwraps
            expect_count += expects
            allowance_count += allowances
        }
        END {
            if (unwrap_count + expect_count + allowance_count > 0) {
                printf "%s\t%d\t%d\t%d\n", path, unwrap_count, expect_count, allowance_count
            }
        }
    ' "$file" >>"$current"
done < <(find "${roots[@]}" -type f -name '*.rs' -not -path '*/target/*' -print0)

LC_ALL=C sort -o "$current" "$current"

if [ "$mode" = "write-baseline" ]; then
    mkdir -p "$(dirname "$baseline")"
    cp "$current" "$baseline"
    printf 'no-panic baseline written: %s\n' "$baseline"
    exit 0
fi

if [ "$mode" = "ratchet" ]; then
    ratchet_errors="$work/ratchet-errors.txt"
    if ! awk -F '\t' '
        NR == FNR {
            baseline_unwrap[$1] = $2
            baseline_expect[$1] = $3
            baseline_allowance[$1] = $4
            known[$1] = 1
            next
        }
        {
            if (!known[$1]) {
                printf "new violating file: %s (unwrap=%d expect=%d allowance=%d)\n", $1, $2, $3, $4
                failed = 1
                next
            }
            if ($2 > baseline_unwrap[$1]) {
                printf "%s unwrap count increased: %d -> %d\n", $1, baseline_unwrap[$1], $2
                failed = 1
            }
            if ($3 > baseline_expect[$1]) {
                printf "%s expect count increased: %d -> %d\n", $1, baseline_expect[$1], $3
                failed = 1
            }
            if ($4 > baseline_allowance[$1]) {
                printf "%s allowance count increased: %d -> %d\n", $1, baseline_allowance[$1], $4
                failed = 1
            }
        }
        END { exit failed }
    ' "$baseline" "$current" >"$ratchet_errors"; then
        while IFS= read -r line; do
            printf '%s\n' "$line" >&2
        done <"$diagnostics"
        while IFS= read -r line; do
            printf 'ERROR: %s\n' "$line" >&2
        done <"$ratchet_errors"
        exit 1
    fi
    printf 'no-panic ratchet: clean\n'
    exit 0
fi

if [ -s "$current" ]; then
    while IFS= read -r line; do
        printf '%s\n' "$line"
    done <"$diagnostics"
    printf 'ERROR: prohibited .unwrap()/.expect() calls or lint overrides found.\n' >&2
    exit 1
fi

printf 'no-panic gate: clean\n'
