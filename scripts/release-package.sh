#!/usr/bin/env bash
# Run on a native signing worker. The private key never enters the archive context.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
version=${1:?usage: release-package.sh VERSION ARCH OUTPUT_DIR}
arch=${2:?missing architecture}
outdir=${3:?missing output directory}
case "$(uname -s)/$(uname -m)/$arch" in Linux/x86_64/amd64|Linux/aarch64/arm64) ;; *) echo "not a native Linux $arch signer" >&2; exit 1 ;; esac
[[ $(python3 "$root/scripts/release-version.py" "$version") == "$version" ]] || exit 1
[[ ${RELEASE_REHEARSAL:-0} != 1 ]] || { echo 'refusing rehearsal key for publication' >&2; exit 1; }
mkdir -p "$outdir"
archive="pathwarden-$version-linux-$arch.tar.gz"
[[ ! -e $outdir/$archive && ! -e $outdir/$archive.sha256 ]] || { echo "asset already exists: $archive" >&2; exit 1; }
# shellcheck source=release-binaries.sh
source "$root/scripts/release-binaries.sh"
"$root/scripts/release.sh" --sign-built
stage=$(mktemp -d "$outdir/.stage.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
cp "$RELEASE_PUBKEY" "$stage/release-pub.pem"
tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -czf "$stage/$archive" \
    -C "$root/target/release" MANIFEST.txt "${release_binaries[@]}" \
    -C "$stage" release-pub.pem -C "$root/target" sbom
(cd "$stage" && sha256sum "$archive" > "$archive.sha256")
mv "$stage/$archive" "$stage/$archive.sha256" "$outdir/"
