#!/usr/bin/env bash
# Workspace CI gate with explicit status for every required verification target.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

if [ -f "$HOME/.cargo/env" ]; then
    # shellcheck disable=SC1091
    . "$HOME/.cargo/env"
fi

export CI_STATUS_FILE="${CI_STATUS_FILE:-$root/target/ci-status.tsv}"
mkdir -p "$(dirname "$CI_STATUS_FILE")"
# shellcheck source=ci-status.sh
. "$root/scripts/ci-status.sh"

frontend_verify() (
    if ! command -v npm >/dev/null 2>&1; then
        printf 'ERROR: npm is required to build the admin console frontend (install Node 20+)\n' >&2
        return 127
    fi
    local output
    output="$(mktemp -d)" || return
    trap 'rm -rf -- "$output"' EXIT
    cd "$root/services/webadmin/ui" || return
    npm ci || return
    npm run check || return
    npm test || return
    PATHWARDEN_UI_BUILD_DIR="$output/build" npm run build || return
    if ! diff -qr -- build "$output/build"; then
        printf 'ERROR: services/webadmin/ui/build is out of sync with source.\n' >&2
        printf 'Run the frontend build and commit the generated assets.\n' >&2
        printf 'The checked assets were not overwritten.\n' >&2
        return 1
    fi
)

supply_chain_deny() {
    if ! command -v cargo-deny >/dev/null 2>&1; then
        printf 'ERROR: cargo-deny is required (run: cargo install cargo-deny)\n' >&2
        return 127
    fi
    cargo deny check
}

supply_chain_audit() {
    if ! command -v cargo-audit >/dev/null 2>&1; then
        printf 'ERROR: cargo-audit is required (run: cargo install cargo-audit)\n' >&2
        return 127
    fi
    cargo audit
}

run_required frontend frontend_verify
run_required okta-isolation python3 -IB "$root/scripts/test-okta-isolation.py"
run_required okta-provider python3 -IB -m unittest discover -s "$root/test/okta/management" -t "$root/test/okta"
run_required source-policy-self-test bash "$root/scripts/test-check-no-panic.sh"
run_required source-policy-ratchet bash "$root/scripts/check-no-panic.sh" \
    --ratchet "$root/scripts/no-panic-baseline.tsv"
run_required workspace-clippy cargo clippy --workspace --all-targets -- -D warnings
run_required dynamodb-clippy cargo clippy \
    --manifest-path "$root/crates/backend-dynamo/Cargo.toml" --all-targets -- -D warnings
run_required workspace-tests cargo test --workspace --no-fail-fast
run_required supply-chain-deny supply_chain_deny
run_required supply-chain-audit supply_chain_audit

for required_step in \
    frontend \
    okta-isolation \
    okta-provider \
    source-policy-self-test \
    source-policy-ratchet \
    workspace-clippy \
    dynamodb-clippy \
    workspace-tests \
    supply-chain-deny \
    supply-chain-audit; do
    require_executed "$required_step"
done

printf 'CI: all required checks passed\n'
