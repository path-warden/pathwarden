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

echo "== frontend (admin console SPA) =="
# Build, type-check, and unit-test the SvelteKit console, then verify the committed embed folder
# (services/webadmin/ui/build) is in sync with source. The Rust build embeds ui/build via rust-embed,
# so a stale commit would ship an out-of-date console. Requires Node/npm.
if ! command -v npm >/dev/null 2>&1; then
    echo "ERROR: npm is required to build the admin console frontend (install Node 20+)" >&2
    exit 1
fi
(
    cd "$root/services/webadmin/ui"
    npm ci
    npm run check
    npm test
    npm run build
)
echo "== frontend embed in sync =="
# Use porcelain so NEW (untracked) hashed assets are caught too, not just modified tracked files.
# Note: this assumes a reproducible build — pin the CI Node version to match deploy/docker/Dockerfile
# (node:22) so Vite emits stable content hashes.
if [ -n "$(git status --porcelain -- services/webadmin/ui/build)" ]; then
    echo "ERROR: services/webadmin/ui/build is out of sync with source." >&2
    echo "Run: (cd services/webadmin/ui && npm run build) and commit the result." >&2
    git --no-pager status --porcelain -- services/webadmin/ui/build >&2 || true
    exit 1
fi

echo "== clippy =="
cargo clippy --workspace --all-targets -- -D warnings

echo "== no-panic gate =="
bash "$root/scripts/check-no-panic.sh"

echo "== tests =="
cargo test --workspace

echo "CI: all checks passed"
