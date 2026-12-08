#!/usr/bin/env bash
# Signed-release orchestrator (Phase 3 #17, specs/supply-chain-ci-release; REQ-270..283).
#
# One ordered, fail-closed pipeline that composes the existing release primitives and ends in a
# verified, publishable manifest:
#
#   1. scripts/release-build.sh   reproducible build + target/release-sha256.txt
#   2. scripts/sbom.sh            CycloneDX SBOM under target/sbom/
#   3. presence check             every built binary exists and is non-empty        (REQ-279)
#   4. sign each binary           pathwardctl release sign  (dogfoods the built binary)
#   5. verify each signature      pathwardctl release verify (fail-closed)           (REQ-277)
#   6. assemble MANIFEST          written atomically only after all signatures verify (REQ-271/278)
#
# This script adds NO trust logic of its own — the build determinism, SBOM generation, and ES256
# sign/verify all live in the primitives above, unchanged. It orchestrates and self-verifies.
#
# Modes:
#   RELEASE (default)  requires RELEASE_KEY and RELEASE_PUBKEY (PEM paths) in the environment.
#                      The production key is never generated or stored by this script.
#   REHEARSAL          RELEASE_REHEARSAL=1 — generates an EPHEMERAL P-256 keypair (removed on exit) so
#                      the full path can be exercised end-to-end without the production key. The
#                      manifest is tagged `mode: REHEARSAL` so it can never be mistaken for a real one.
#
# See RELEASING.md for the full procedure and the recorded rehearsal.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

if [ -f "$HOME/.cargo/env" ]; then
    # shellcheck disable=SC1091
    . "$HOME/.cargo/env"
fi

sha() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi; }
sha_hex() { sha "$1" | awk '{print $1}'; }

# --- 1. Key material + mode selection (REQ-272) -----------------------------------------------------
if [ "${RELEASE_REHEARSAL:-}" = "1" ]; then
    MODE="REHEARSAL"
    if ! command -v openssl >/dev/null 2>&1; then
        echo "ERROR: rehearsal mode needs openssl to mint an ephemeral keypair (install openssl)" >&2
        exit 1
    fi
    keydir="$(mktemp -d)"
    # Remove the ephemeral private key on ANY exit path — a rehearsal key never lingers on disk.
    trap 'rm -rf "$keydir"' EXIT
    priv="$keydir/release-priv.pem"
    pub="$keydir/release-pub.pem"
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$priv" >/dev/null 2>&1
    openssl pkey -in "$priv" -pubout -out "$pub" >/dev/null 2>&1
    echo "== REHEARSAL: minted ephemeral release keypair in $keydir =="
else
    MODE="RELEASE"
    priv="${RELEASE_KEY:-}"
    pub="${RELEASE_PUBKEY:-}"
    if [ -z "$priv" ] || [ -z "$pub" ]; then
        echo "ERROR: real release needs RELEASE_KEY and RELEASE_PUBKEY (paths to the ES256 private/public PEMs)." >&2
        echo "       For a dry run of the full path, use: RELEASE_REHEARSAL=1 scripts/release.sh" >&2
        exit 1
    fi
    if [ ! -s "$priv" ] || [ ! -s "$pub" ]; then
        echo "ERROR: RELEASE_KEY ($priv) and RELEASE_PUBKEY ($pub) must be existing non-empty PEM files." >&2
        exit 1
    fi
fi

# GitHub signs on a clean native runner, after the unprivileged job transferred its
# outputs. Local runs still build, generate the SBOM and sign in one command.
case "$#:${1:-}" in
    0:) bash "$root/scripts/release-build.sh"; bash "$root/scripts/sbom.sh" ;;
    1:--sign-built) ;;
    *) echo "usage: scripts/release.sh [--sign-built]" >&2; exit 2 ;;
esac

out="$root/target/release"
sha_manifest="$root/target/release-sha256.txt"
pwctl="$out/pathwardctl"

if [ ! -s "$sha_manifest" ]; then
    echo "ERROR: $sha_manifest is missing or empty — release-build.sh produced no binaries." >&2
    exit 1
fi
if [ ! -x "$pwctl" ]; then
    echo "ERROR: $pwctl not found — cannot sign with the built pathwardctl." >&2
    exit 1
fi

# Validate the complete portable build manifest, not arbitrary paths named by a build artifact.
# shellcheck source=release-binaries.sh
source "$root/scripts/release-binaries.sh"
[[ $(wc -l < "$sha_manifest") -eq ${#release_binaries[@]} ]] || { echo 'wrong binary count' >&2; exit 1; }
for b in "${release_binaries[@]}"; do
    [[ -s "$out/$b" && -x "$out/$b" && ! -L "$out/$b" ]] || { echo "missing executable $b" >&2; exit 1; }
    grep -Fxq "$(sha_hex "$out/$b")  $b" "$sha_manifest" || { echo "incorrect hash for $b" >&2; exit 1; }
done
if ! compgen -G "$root/target/sbom/*.cdx.json" >/dev/null || ! compgen -G "$root/target/sbom/*.cdx.xml" >/dev/null; then
    echo 'missing CycloneDX JSON or XML output' >&2
    exit 1
fi
# --- 4 & 5. Sign + verify each binary, accumulating manifest body lines (REQ-277, 278) --------------
# Body lines are staged in a temp file; the final manifest is written only after every signature has
# verified, so an aborted run leaves no manifest (fail-closed).
body="$(mktemp)"
trap 'rm -f "$body"; [ "$MODE" = "REHEARSAL" ] && rm -rf "${keydir:-}"' EXIT
echo "== [4/5] sign + [5/5] verify =="
for b in "${release_binaries[@]}"; do
    hash="$(sha_hex "$out/$b")"
    sig="$("$pwctl" release sign --artifact "$out/$b" --key "$priv")"
    # Verify the signature we just produced against the public key BEFORE trusting it (REQ-277).
    "$pwctl" release verify --artifact "$out/$b" --signature "$sig" --pubkey "$pub" >/dev/null
    printf '%s  %s  %s\n' "$hash" "$b" "$sig" >> "$body"
    echo "   signed + verified: $b"
done

# --- 6. Assemble the manifest atomically (REQ-271, 273-276) -----------------------------------------
commit="$(git -C "$root" rev-parse HEAD 2>/dev/null || echo unknown)"
epoch="${SOURCE_DATE_EPOCH:-$(git -C "$root" log -1 --pretty=%ct 2>/dev/null || echo 0)}"
pub_fp="$(sha_hex "$pub")"

tmp_manifest="$(mktemp)"
{
    echo "# PathWarden release manifest"
    echo "mode: $MODE"
    echo "commit: $commit"
    echo "source_date_epoch: $epoch"
    echo "release_pubkey_sha256: $pub_fp"
    echo "sbom:"
    if [ -d "$root/target/sbom" ]; then
        for f in "$root"/target/sbom/*; do
            [ -e "$f" ] && echo "  sbom/$(basename "$f")"
        done
    fi
    echo "# <sha256>  <binary>  <es256-signature>"
    cat "$body"
} > "$tmp_manifest"

manifest="$out/MANIFEST.txt"
mv "$tmp_manifest" "$manifest"
rm -f "$body"

echo "== release manifest written: $manifest (mode: $MODE) =="
echo "   ${#release_binaries[@]} binaries signed + verified; SBOM under target/sbom/"
if [ "$MODE" = "REHEARSAL" ]; then
    echo "   REHEARSAL: signatures were made with an ephemeral key (now discarded); NOT a publishable release."
fi
