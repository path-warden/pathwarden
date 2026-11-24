#!/usr/bin/env bash
set -euo pipefail
root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
command -v docker >/dev/null || { echo 'prestage requires docker' >&2; exit 2; }
# This is the only command in the topology allowed to resolve registries. CI runs it
# with network access; subsequent launch uses --pull=never and the recorded digests.
while IFS= read -r image; do
  [[ -z "$image" || "$image" == \#* ]] && continue
  docker pull "$image"
done < "$root/images.lock"
printf 'prestaged public images from %s/images.lock\n' "$root"
