#!/usr/bin/env bash
# Uninstall the pathwarden Helm release, leaving the kind cluster intact for a fast restart.
# Idempotent: a no-op (success) when the release is not installed.
# Usage: deploy/scripts/down.sh
set -euo pipefail
# shellcheck source=lib.sh disable=SC1091
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

require_tools helm

if helm status "$RELEASE" --namespace "$NAMESPACE" >/dev/null 2>&1; then
    log "uninstalling Helm release '$RELEASE' from namespace '$NAMESPACE'"
    helm uninstall "$RELEASE" --namespace "$NAMESPACE"
    log "release uninstalled (kind cluster '$CLUSTER_NAME' left running; use clean.sh to delete it)"
else
    log "release '$RELEASE' is not installed in namespace '$NAMESPACE'; nothing to do"
fi
