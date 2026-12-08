#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "$0")/../../.." && pwd)"
fixtures="$root/deploy/scripts/tests/fixtures"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

python3 "$root/deploy/scripts/redact-artifacts.py" \
    "$fixtures/redaction-input.txt" "$work/output.txt" \
    --values "$fixtures/redaction-values.yaml" --limit 4096
cmp "$fixtures/redaction-expected.txt" "$work/output.txt"

set +e
python3 "$root/deploy/scripts/redact-artifacts.py" \
    "$fixtures/redaction-input.txt" "$work/truncated.txt" \
    --values "$fixtures/redaction-values.yaml" --limit 24
status=$?
set -e
[ "$status" -eq 3 ] || { printf 'expected truncation exit 3, got %s\n' "$status" >&2; exit 1; }
grep -F '[truncated: retained final 24 bytes]' "$work/truncated.txt" >/dev/null
if grep -F 'plainsecret' "$work/output.txt" >/dev/null; then
    printf 'known secret remained in redacted output\n' >&2
    exit 1
fi

printf 'redaction tests: pass\n'
