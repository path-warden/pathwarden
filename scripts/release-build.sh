#!/usr/bin/env bash
# Reproducible release build (Phase 3 #14, specs/supply-chain-hardening; REQ-225, REQ-226, REQ-227).
#
# Determinism controls:
#   - pinned toolchain      via rust-toolchain.toml (same rustc everywhere)
#   - locked dependencies   `--locked` (fails if Cargo.lock would change)
#   - stable timestamps     SOURCE_DATE_EPOCH derived from the release commit, never "now"
#   - path canonicalization --remap-path-prefix strips machine-specific absolute paths
#   - no incremental        CARGO_INCREMENTAL=0 (incremental caches are non-deterministic)
#
# Two runs on the same source + toolchain should produce byte-identical binaries; the hashes are
# written to target/release-sha256.txt so a third party can reproduce and compare. See RELEASING.md
# for the full procedure and known residual non-determinism.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

if [ -f "$HOME/.cargo/env" ]; then
    # shellcheck disable=SC1091
    . "$HOME/.cargo/env"
fi

# Release commit time (UTC seconds). Falls back to 0 outside a git checkout so the build stays
# deterministic rather than embedding the wall clock.
: "${SOURCE_DATE_EPOCH:=$(git -C "$root" log -1 --pretty=%ct 2>/dev/null || echo 0)}"
export SOURCE_DATE_EPOCH

# Strip absolute build/registry paths from the binary so it does not depend on where it was built.
export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=${root}=/build --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"
export CARGO_INCREMENTAL=0

echo "== reproducible release build =="
echo "   SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH"
echo "   RUSTFLAGS=$RUSTFLAGS"
cargo build --release --locked --workspace

# Hash the shipped binaries for the release manifest.
sha() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi; }
out="$root/target/release"
manifest="$root/target/release-sha256.txt"
: > "$manifest"
echo "== sha256 of release binaries =="
for b in pathward-server pathwardctl pathward relay connector pathway-agent pathways-host; do
    if [ -x "$out/$b" ] && [ ! -d "$out/$b" ]; then
        sha "$out/$b" | tee -a "$manifest"
    fi
done
echo "release binaries + hashes written under target/ (manifest: $manifest)"
