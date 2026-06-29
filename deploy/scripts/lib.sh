#!/usr/bin/env bash
# Shared helpers and configuration for the pathwarden deploy scripts. Source this from each script:
#   set -euo pipefail; source "$(dirname "$0")/lib.sh"
# All config vars are overridable from the environment.

# Resolve repo paths relative to this file regardless of the caller's CWD.
LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$LIB_DIR/../.." && pwd)"
DEPLOY_DIR="$REPO_ROOT/deploy"
DOCKERFILE="$DEPLOY_DIR/docker/Dockerfile"
KIND_CONFIG="$DEPLOY_DIR/kind/cluster.yaml"
CHART_DIR="$DEPLOY_DIR/helm/pathwarden"
export REPO_ROOT DEPLOY_DIR DOCKERFILE KIND_CONFIG CHART_DIR

# Overridable configuration (defaults suit local integration testing).
CLUSTER_NAME="${CLUSTER_NAME:-pathwarden-dev}"
IMAGE_PREFIX="${IMAGE_PREFIX:-pathwarden}"
IMAGE_TAG="${IMAGE_TAG:-dev}"
NAMESPACE="${NAMESPACE:-pathwarden}"
RELEASE="${RELEASE:-pathwarden}"
# Proxy port used by the Service and all clients. Overridable, but the kind NodePort host mapping
# (deploy/kind/cluster.yaml) is fixed for 8443: a non-default value still works via ClusterIP +
# `kubectl port-forward`, just not via the NodePort host shortcut.
PROXY_PORT="${PROXY_PORT:-8443}"
export CLUSTER_NAME IMAGE_PREFIX IMAGE_TAG NAMESPACE RELEASE PROXY_PORT

# Fully-qualified image references derived from the prefix/tag.
IMG_SERVER="${IMAGE_PREFIX}/pathward-server:${IMAGE_TAG}"
IMG_RELAY="${IMAGE_PREFIX}/relay:${IMAGE_TAG}"
IMG_CONNECTOR="${IMAGE_PREFIX}/connector:${IMAGE_TAG}"
IMG_MOCK="${IMAGE_PREFIX}/pathward-mock:${IMAGE_TAG}"
IMG_CTL="${IMAGE_PREFIX}/pathwardctl:${IMAGE_TAG}"
export IMG_SERVER IMG_RELAY IMG_CONNECTOR IMG_MOCK IMG_CTL

log()  { printf '[deploy] %s\n' "$*" >&2; }
die()  { printf '[deploy] ERROR: %s\n' "$*" >&2; exit 1; }

# require_tools docker kind kubectl helm — fail fast naming the first missing tool.
require_tools() {
    local missing=()
    local t
    for t in "$@"; do
        command -v "$t" >/dev/null 2>&1 || missing+=("$t")
    done
    if [ "${#missing[@]}" -gt 0 ]; then
        die "required tool(s) not found on PATH: ${missing[*]} (install them and retry)"
    fi
}

# kind_cluster_exists — true if a kind cluster named $CLUSTER_NAME already exists.
kind_cluster_exists() {
    kind get clusters 2>/dev/null | grep -qx "$CLUSTER_NAME"
}
