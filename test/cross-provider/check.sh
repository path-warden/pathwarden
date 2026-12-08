#!/usr/bin/env bash
set -euo pipefail
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
# Run inside the isolated project after CA installation. Each login uses a fresh browser
# and CLI home. Both call the same protected target, never a fixture-only authorization route.
for department in engineering finance; do
  PARITY_DEPARTMENT=$department PATHWARD_DEVICE_AUTH=okta bash "$root/test/okta/device.sh"
done
docker compose --env-file /dev/null --project-directory "$root/test/okta" -f "$root/test/okta/compose.yaml" \
  exec -T -e PARITY_UNMAPPED=1 management node --input-type=module - <"$root/test/okta/device-browser.mjs"
