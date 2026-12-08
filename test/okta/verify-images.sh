#!/usr/bin/env bash
set -euo pipefail
root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
lock="$root/images.lock"
command -v docker >/dev/null || exit 2
while IFS= read -r digest; do
  [[ -z "$digest" || "$digest" == \#* ]] && continue
  docker image inspect "$digest" >/dev/null 2>&1 || {
    echo "prestaged image missing locally: $digest" >&2; exit 1;
  }
done < "$lock"
printf '%s\n' 'all fixture images are locally present; offline launch may use --pull=never'
