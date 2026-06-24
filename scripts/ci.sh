#!/usr/bin/env bash
# Workspace CI gate: lint (warnings = errors), no-panic gate, and tests.
# Reference: tasks.md 1.3; Requirement 23.1-2.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

# Make the rustup toolchain available in non-login shells.
if [ -f "$HOME/.cargo/env" ]; then
    # shellcheck disable=SC1091
    . "$HOME/.cargo/env"
fi

echo "== clippy =="
cargo clippy --workspace --all-targets -- -D warnings

echo "== no-panic gate =="
bash "$root/scripts/check-no-panic.sh"

echo "== tests =="
cargo test --workspace

echo "CI: all checks passed"
