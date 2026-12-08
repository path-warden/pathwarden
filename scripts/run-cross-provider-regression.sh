#!/usr/bin/env bash
set -euo pipefail
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
if [[ $# != 3 ]]; then
  echo "Usage: $0 CACHED_SERVER_IMAGE PATHWARD PATHWARDCTL" >&2
  exit 2
fi
exec bash "$root/scripts/run-okta-integration.sh" cross-provider "$@"
