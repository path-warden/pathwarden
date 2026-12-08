#!/usr/bin/env bash
# Shared helpers and configuration for the pathwarden deploy scripts. Source this from each script:
#   set -euo pipefail; source "$(dirname "$0")/lib.sh"
# All config vars are overridable from the environment.

# Resolve repo paths relative to this file regardless of the caller's CWD.
LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$LIB_DIR/../.." && pwd)"
DEPLOY_DIR="$REPO_ROOT/deploy"
DOCKERFILE="$DEPLOY_DIR/docker/Dockerfile"
K3D_CONFIG="$DEPLOY_DIR/k3d/cluster.yaml"
KIND_CONFIG="$DEPLOY_DIR/kind/cluster.yaml"
CHART_DIR="$DEPLOY_DIR/helm/pathwarden"

K3D_VERSION="${K3D_VERSION:-v5.9.0}"
K3S_NODE_IMAGE="${K3S_NODE_IMAGE:-rancher/k3s:v1.36.4-k3s1}"
KIND_VERSION="${KIND_VERSION:-v0.31.0}"
KIND_NODE_IMAGE="${KIND_NODE_IMAGE:-kindest/node:v1.35.0@sha256:452d707d4862f52530247495d180205e029056831160e22870e37e3f6c1ac31f}"
KUBECTL_VERSION="${KUBECTL_VERSION:-v1.36.4}"
HELM_VERSION="${HELM_VERSION:-v3.19.0}"
PW_IT_PROVIDER="${PW_IT_PROVIDER:-k3d}"

# Overridable configuration (defaults suit local integration testing).
CLUSTER_NAME="${CLUSTER_NAME:-pathwarden-dev}"
IMAGE_PREFIX="${IMAGE_PREFIX:-pathwarden}"
IMAGE_TAG="${IMAGE_TAG:-dev}"
NAMESPACE="${NAMESPACE:-pathwarden}"
RELEASE="${RELEASE:-pathwarden}"
PROXY_PORT="${PROXY_PORT:-8443}"

configure_image_refs() {
    IMG_SERVER="${IMAGE_PREFIX}/pathward-server:${IMAGE_TAG}"
    IMG_RELAY="${IMAGE_PREFIX}/relay:${IMAGE_TAG}"
    IMG_CONNECTOR="${IMAGE_PREFIX}/connector:${IMAGE_TAG}"
    IMG_MOCK="${IMAGE_PREFIX}/pathward-mock:${IMAGE_TAG}"
    IMG_CTL="${IMAGE_PREFIX}/pathwardctl:${IMAGE_TAG}"
    export IMG_SERVER IMG_RELAY IMG_CONNECTOR IMG_MOCK IMG_CTL
}
configure_image_refs

export REPO_ROOT DEPLOY_DIR DOCKERFILE K3D_CONFIG KIND_CONFIG CHART_DIR
export K3D_VERSION K3S_NODE_IMAGE KIND_VERSION KIND_NODE_IMAGE KUBECTL_VERSION HELM_VERSION PW_IT_PROVIDER
export CLUSTER_NAME IMAGE_PREFIX IMAGE_TAG NAMESPACE RELEASE PROXY_PORT
export IMG_SERVER IMG_RELAY IMG_CONNECTOR IMG_MOCK IMG_CTL

log()  { printf '[deploy] %s\n' "$*" >&2; }
die()  { printf '[deploy] ERROR: %s\n' "$*" >&2; exit 1; }

# require_tools docker k3d kubectl helm — fail fast naming the first missing tool.
require_tools() {
    local missing=()
    local tool
    for tool in "$@"; do
        command -v "$tool" >/dev/null 2>&1 || missing+=("$tool")
    done
    if [ "${#missing[@]}" -gt 0 ]; then
        die "required tool(s) not found on PATH: ${missing[*]} (install them and retry)"
    fi
}

provider_validate() {
    case "$PW_IT_PROVIDER" in
        k3d|kind) ;;
        *) die "unknown cluster provider '$PW_IT_PROVIDER' (expected k3d or kind)" ;;
    esac
}

provider_require_tools() {
    provider_validate
    require_tools docker kubectl helm timeout "$PW_IT_PROVIDER"
}

provider_node_image() {
    provider_validate
    case "$PW_IT_PROVIDER" in
        k3d) printf '%s\n' "$K3S_NODE_IMAGE" ;;
        kind) printf '%s\n' "$KIND_NODE_IMAGE" ;;
    esac
}

provider_cluster_exists() {
    provider_validate
    case "$PW_IT_PROVIDER" in
        k3d)
            k3d cluster list --no-headers 2>/dev/null |
                awk -v name="$CLUSTER_NAME" '$1 == name { found = 1 } END { exit !found }'
            ;;
        kind)
            kind get clusters 2>/dev/null |
                awk -v name="$CLUSTER_NAME" '$0 == name { found = 1 } END { exit !found }'
            ;;
    esac
}

provider_cluster_create() {
    provider_validate
    case "$PW_IT_PROVIDER" in
        k3d)
            k3d cluster create "$CLUSTER_NAME" \
                --config "$K3D_CONFIG" \
                --image "$K3S_NODE_IMAGE" \
                --kubeconfig-update-default=false \
                --kubeconfig-switch-context=false
            ;;
        kind)
            kind create cluster \
                --name "$CLUSTER_NAME" \
                --config "$KIND_CONFIG" \
                --image "$KIND_NODE_IMAGE"
            ;;
    esac
}

provider_write_kubeconfig() {
    provider_validate
    [ "$#" -eq 1 ] || die "provider_write_kubeconfig requires an output path"
    local output="$1"
    local temporary="${output}.tmp.$$"
    mkdir -p "$(dirname "$output")"
    umask 077
    case "$PW_IT_PROVIDER" in
        k3d) k3d kubeconfig get "$CLUSTER_NAME" >"$temporary" ;;
        kind) kind get kubeconfig --name "$CLUSTER_NAME" >"$temporary" ;;
    esac
    mv "$temporary" "$output"
}

provider_cluster_node_image() {
    local container_id=""
    while IFS= read -r container_id; do
        [ -n "$container_id" ] && break
    done < <(provider_runtime_container_ids)
    [ -n "$container_id" ] || die "cluster '$CLUSTER_NAME' has no provider runtime container"
    docker inspect --format '{{.Config.Image}}' "$container_id"
}

provider_assert_matching_cluster() {
    local expected actual
    expected="$(provider_node_image)"
    actual="$(provider_cluster_node_image)"
    [ "$actual" = "$expected" ] ||
        die "$PW_IT_PROVIDER cluster '$CLUSTER_NAME' uses node image '$actual'; expected '$expected'"
}

provider_import_images() {
    provider_validate
    [ "$#" -gt 0 ] || die "provider_import_images requires at least one image"
    case "$PW_IT_PROVIDER" in
        k3d) k3d image import --cluster "$CLUSTER_NAME" "$@" ;;
        kind) kind load docker-image --name "$CLUSTER_NAME" "$@" ;;
    esac
}

provider_cluster_delete() {
    provider_validate
    if ! provider_cluster_exists; then
        log "$PW_IT_PROVIDER cluster '$CLUSTER_NAME' does not exist; nothing to delete"
        return 0
    fi
    case "$PW_IT_PROVIDER" in
        k3d) k3d cluster delete "$CLUSTER_NAME" ;;
        kind) kind delete cluster --name "$CLUSTER_NAME" ;;
    esac
}

provider_runtime_container_ids() {
    provider_validate
    case "$PW_IT_PROVIDER" in
        k3d)
            timeout --kill-after=1s "${PW_IT_TIMEOUT_SECONDS:-300}s" docker ps --filter "label=app=k3d" \
                --filter "label=k3d.cluster=$CLUSTER_NAME" --format '{{.ID}}' "$@"
            ;;
        kind)
            timeout --kill-after=1s "${PW_IT_TIMEOUT_SECONDS:-300}s" docker ps --filter "label=io.x-k8s.kind.cluster=$CLUSTER_NAME" \
                --format '{{.ID}}' "$@"
            ;;
    esac
}

provider_versions() {
    provider_validate
    case "$PW_IT_PROVIDER" in
        k3d) printf 'provider=k3d\ntool=%s\nnodeImage=%s\n' "$(k3d version | awk 'NR == 1 { print $3 }')" "$K3S_NODE_IMAGE" ;;
        kind) printf 'provider=kind\ntool=%s\nnodeImage=%s\n' "$(kind version | awk '{ print $2 }')" "$KIND_NODE_IMAGE" ;;
    esac
}
