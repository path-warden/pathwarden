#!/usr/bin/env bash
# Build the three pathwarden images from the workspace using the shared multi-stage Dockerfile.
# The builder stage is cached by BuildKit, so deps compile once across the three target builds.
# Usage: deploy/scripts/build-images.sh
# Override IMAGE_PREFIX / IMAGE_TAG to change the produced tags.
set -euo pipefail
# shellcheck source=lib.sh disable=SC1091
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

require_tools docker

export DOCKER_BUILDKIT=1

build_one() {
    local target="$1" image="$2"
    log "building $image (target: $target)"
    docker build \
        --file "$DOCKERFILE" \
        --target "$target" \
        --tag "$image" \
        "$REPO_ROOT"
}

build_one server    "$IMG_SERVER"
build_one relay     "$IMG_RELAY"
build_one connector "$IMG_CONNECTOR"
build_one mock      "$IMG_MOCK"
build_one ctl       "$IMG_CTL"

log "built images:"
log "  $IMG_SERVER"
log "  $IMG_RELAY"
log "  $IMG_CONNECTOR"
log "  $IMG_MOCK"
log "  $IMG_CTL"
