#!/usr/bin/env bash
# Stand up the full local pathwarden integration environment:
#   build images -> create kind cluster -> load images -> install/upgrade Helm release -> smoke test.
# Idempotent: re-running converges to a running environment.
# Usage: deploy/scripts/up.sh [--no-build]
set -euo pipefail
# shellcheck source=lib.sh disable=SC1091
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

require_tools docker kind kubectl helm

NO_BUILD=0
for arg in "$@"; do
    case "$arg" in
        --no-build) NO_BUILD=1 ;;
        *) die "unknown argument: $arg (usage: up.sh [--no-build])" ;;
    esac
done

# 1. Build images (unless skipped).
if [ "$NO_BUILD" -eq 0 ]; then
    log "step 1/5: building images"
    "$LIB_DIR/build-images.sh"
else
    log "step 1/5: skipping image build (--no-build)"
fi

# 2. Create the kind cluster if it does not already exist.
if kind_cluster_exists; then
    log "step 2/5: kind cluster '$CLUSTER_NAME' already exists; reusing"
else
    log "step 2/5: creating kind cluster '$CLUSTER_NAME'"
    kind create cluster --name "$CLUSTER_NAME" --config "$KIND_CONFIG"
fi

# 3. Load images into the cluster nodes (so pods can use imagePullPolicy: Never).
log "step 3/5: loading images into kind"
kind load docker-image --name "$CLUSTER_NAME" "$IMG_SERVER" "$IMG_RELAY" "$IMG_CONNECTOR"

# 4. Install or upgrade the Helm release. Image prefix/tag flow from lib.sh so overrides propagate.
log "step 4/5: installing/upgrading Helm release '$RELEASE' in namespace '$NAMESPACE'"
helm upgrade --install "$RELEASE" "$CHART_DIR" \
    --namespace "$NAMESPACE" --create-namespace \
    --set "image.prefix=${IMAGE_PREFIX}" \
    --set "image.tag=${IMAGE_TAG}" \
    --set "server.proxyPort=${PROXY_PORT}" \
    --wait --timeout 5m

# 5. Smoke test.
log "step 5/5: running smoke validation"
"$LIB_DIR/smoke.sh"

log "environment is up. Inspect with: kubectl -n $NAMESPACE get pods"
