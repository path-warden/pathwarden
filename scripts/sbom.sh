#!/usr/bin/env bash
# Generate a CycloneDX Software Bill of Materials for the workspace (Phase 3 #14,
# specs/supply-chain-hardening; REQ-223, REQ-224). Emits JSON and XML enumerating the full resolved
# dependency tree. cargo-cyclonedx writes one SBOM next to each package's Cargo.toml; this collects
# them under target/sbom/.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

# Make the rustup toolchain available in non-login shells.
if [ -f "$HOME/.cargo/env" ]; then
    # shellcheck disable=SC1091
    . "$HOME/.cargo/env"
fi

if ! cargo cyclonedx --help >/dev/null 2>&1; then
    echo "ERROR: cargo-cyclonedx is required (run: cargo install cargo-cyclonedx)" >&2
    exit 1
fi

out="$root/target/sbom"
rm -rf "$out"
mkdir -p "$out"

echo "== generating CycloneDX SBOM (json + xml, full dependency tree) =="
cargo cyclonedx --all --format json
cargo cyclonedx --all --format xml

# cargo-cyclonedx writes each SBOM as <crate>.cdx.{json,xml} beside its Cargo.toml. MOVE them into
# target/sbom/ so the source tree is left clean (no stray generated artifacts to accidentally commit).
found=0
while IFS= read -r -d '' f; do
    mv "$f" "$out/"
    found=1
done < <(find "$root" -path "$root/target" -prune -o \( -name '*.cdx.json' -o -name '*.cdx.xml' \) -print0)

if [ "$found" -eq 0 ]; then
    echo "ERROR: cargo-cyclonedx produced no SBOM files" >&2
    exit 1
fi

echo "SBOM written under $out ($(find "$out" -type f | wc -l | tr -d ' ') files)"
