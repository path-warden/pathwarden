#!/usr/bin/env bash
# Static validation of the Helm chart: `helm lint` (schema-checked) plus `helm template` with the
# default values and a NodePort override. Renders without applying — safe to run anywhere helm is
# installed. Usage: deploy/scripts/lint-chart.sh
set -euo pipefail
# shellcheck source=lib.sh disable=SC1091
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

require_tools helm

log "helm lint (default values)"
helm lint "$CHART_DIR"

log "helm template (default values)"
helm template "$RELEASE" "$CHART_DIR" >/dev/null

log "helm template (NodePort override)"
helm template "$RELEASE" "$CHART_DIR" --set server.service.type=NodePort >/dev/null

log "chart validation passed"
