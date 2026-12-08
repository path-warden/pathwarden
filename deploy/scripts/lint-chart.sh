#!/usr/bin/env bash
# Static validation of the Helm chart: `helm lint` (schema-checked) plus `helm template` with the
# default values and a NodePort override. Renders without applying — safe to run anywhere helm is
# installed. Usage: deploy/scripts/lint-chart.sh
set -euo pipefail
# shellcheck source=lib.sh disable=SC1091
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

require_tools helm

relay_config=(
    --set relay.config.existingConfigMap=operator-relay-v1
    --set relay.config.key=relay.yaml
)

log "helm lint (external relay config)"
helm lint "$CHART_DIR" "${relay_config[@]}"

log "helm template (external relay config)"
helm template "$RELEASE" "$CHART_DIR" "${relay_config[@]}" >/dev/null

log "helm template (NodePort override)"
helm template "$RELEASE" "$CHART_DIR" "${relay_config[@]}" \
    --set server.service.type=NodePort >/dev/null

log "chart validation passed"
