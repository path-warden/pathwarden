#!/usr/bin/env bash
# Tear down the entire local environment by deleting the kind cluster (which removes the release and
# all resources with it). Idempotent: a no-op (success) when the cluster does not exist.
# Usage: deploy/scripts/clean.sh
set -euo pipefail
# shellcheck source=lib.sh disable=SC1091
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

require_tools kind

if kind_cluster_exists; then
    log "deleting kind cluster '$CLUSTER_NAME'"
    kind delete cluster --name "$CLUSTER_NAME"
    log "cluster deleted"
else
    log "kind cluster '$CLUSTER_NAME' does not exist; nothing to do"
fi
