#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
scanner="$root/scripts/check-no-panic.sh"
fixture="$(mktemp -d)"
trap 'rm -rf "$fixture"' EXIT

mkdir -p "$fixture/crates/demo/src" "$fixture/crates/demo/tests" \
    "$fixture/services/demo/src" "$fixture/bins/demo/src"

write_file() {
    local path="$1"
    shift
    mkdir -p "$(dirname "$path")"
    printf '%s\n' "$@" >"$path"
}

run_scanner() {
    PATHWARD_SOURCE_ROOT="$fixture" bash "$scanner" "$@"
}

expect_failure() {
    local description="$1"
    shift
    if "$@" >"$fixture/output" 2>&1; then
        printf 'FAIL: %s unexpectedly passed\n' "$description" >&2
        exit 1
    fi
}

write_file "$fixture/crates/demo/src/lib.rs" \
    'pub fn clean(value: Option<u8>) -> Option<u8> {' \
    '    value' \
    '}'
run_scanner >"$fixture/output"

write_file "$fixture/crates/demo/src/lib.rs" \
    'pub fn production(value: Option<u8>) -> u8 {' \
    '    value.unwrap()' \
    '}' \
    '#[cfg(test)]' \
    'mod tests {' \
    '    fn inline() { Some(1).expect ("inline"); }' \
    '}' \
    'pub fn after(value: Option<u8>) -> u8 {' \
    '    value.unwrap ()' \
    '}'
write_file "$fixture/crates/demo/tests/integration.rs" \
    'fn integration() { Some(1).expect("integration"); }'
write_file "$fixture/services/demo/src/lib.rs" \
    '#![allow(clippy::unwrap_used)]' \
    'pub fn service() { Some(1).unwrap(); }'
write_file "$fixture/bins/demo/src/main.rs" \
    '#![cfg_attr(test, allow(clippy::expect_used))]' \
    'fn main() { Some(1).expect("binary"); }'

expect_failure "absolute scan with violations" run_scanner
for expected in \
    'crates/demo/src/lib.rs:2' \
    'crates/demo/src/lib.rs:6' \
    'crates/demo/src/lib.rs:9' \
    'crates/demo/tests/integration.rs:1' \
    'services/demo/src/lib.rs:1' \
    'services/demo/src/lib.rs:2' \
    'bins/demo/src/main.rs:1' \
    'bins/demo/src/main.rs:2'; do
    if ! grep -F "$expected" "$fixture/output" >/dev/null; then
        printf 'FAIL: scanner output omitted %s\n' "$expected" >&2
        exit 1
    fi
done

baseline="$fixture/no-panic-baseline.tsv"
run_scanner --write-baseline "$baseline"
run_scanner --ratchet "$baseline" >"$fixture/output"

write_file "$fixture/services/demo/src/lib.rs" \
    'pub fn service() { Some(1).unwrap(); }'
run_scanner --ratchet "$baseline" >"$fixture/output"

write_file "$fixture/services/demo/src/lib.rs" \
    'pub fn service() { Some(1).unwrap(); Some(2).unwrap(); }'
expect_failure "ratchet increase" run_scanner --ratchet "$baseline"

write_file "$fixture/services/demo/src/lib.rs" \
    'pub fn service() { Some(1).unwrap(); }'
write_file "$fixture/crates/new/src/lib.rs" \
    'pub fn new_violation() { Some(1).unwrap(); }'
expect_failure "new violating file" run_scanner --ratchet "$baseline"

rm -rf "$fixture/crates/new"
write_file "$fixture/crates/demo/src/lib.rs" \
    'pub fn clean(value: Option<u8>) -> Option<u8> { value }'
write_file "$fixture/crates/demo/tests/integration.rs" \
    'fn integration() {}'
write_file "$fixture/services/demo/src/lib.rs" \
    'pub fn service() {}'
write_file "$fixture/bins/demo/src/main.rs" \
    'fn main() {}'
run_scanner >"$fixture/output"

printf 'no-panic scanner tests: pass\n'
