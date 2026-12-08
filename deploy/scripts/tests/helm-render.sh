#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "$0")/../../.." && pwd)"
chart="$root/deploy/helm/pathwarden"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

fail() {
    printf 'FAIL: %s\n' "$1" >&2
    exit 1
}

values=(
    --set image.tag=it-render-test
    --set server.dev=false
    --set server.pathways.enabled=false
    --set image.pullPolicy=Never
    --set connector.apps[0]=echo:app
    --set connector.forwards[0].app=echo
    --set connector.forwards[0].port=9100
    --set relay.config.existingConfigMap=operator-relay-v1
    --set relay.config.key=relay.yaml
    --set mock.responder.enabled=true
    --set mock.initiator.enabled=true
    --set mock.initiator.correlation=render-test
)

helm lint "$chart" "${values[@]}" >/dev/null
helm template pathwarden "$chart" "${values[@]}" >"$work/all.yaml"
helm template pathwarden "$chart" "${values[@]}" \
    --show-only templates/connector-deployment.yaml >"$work/connector.yaml"
helm template pathwarden "$chart" "${values[@]}" \
    --show-only templates/relay-deployment.yaml >"$work/relay.yaml"
helm template pathwarden "$chart" "${values[@]}" --set roleSetup.enabled=true \
    --show-only templates/role-setup-job.yaml >"$work/role-setup.yaml"

[ "$(grep -c '^kind: Deployment$' "$work/connector.yaml")" -eq 1 ] ||
    fail "connector did not render as exactly one Deployment"
[ "$(grep -c '^kind: Deployment$' "$work/relay.yaml")" -eq 1 ] ||
    fail "relay did not render as exactly one Deployment"
grep -F -- '- name: connector' "$work/connector.yaml" >/dev/null ||
    fail "connector container is missing"
grep -F -- '- name: traffic-generator' "$work/connector.yaml" >/dev/null ||
    fail "traffic generator sidecar is missing"
grep -F -- 'pathwarden.dev/integration-correlation: "render-test"' "$work/connector.yaml" >/dev/null ||
    fail "correlation rollout annotation is missing"
grep -F -- '- name: relay' "$work/relay.yaml" >/dev/null ||
    fail "relay container is missing"
grep -F -- '- name: target-recorder' "$work/relay.yaml" >/dev/null ||
    fail "target recorder sidecar is missing"
grep -F -- '127.0.0.1:9000' "$work/relay.yaml" >/dev/null ||
    fail "target recorder is not loopback-only"
grep -F -- 'name: "operator-relay-v1"' "$work/relay.yaml" >/dev/null ||
    fail "relay does not mount the operator-owned ConfigMap"
grep -F -- 'key: "relay.yaml"' "$work/relay.yaml" >/dev/null ||
    fail "relay does not select the configured ConfigMap key"
grep -F -- 'path: relay.yaml' "$work/relay.yaml" >/dev/null ||
    fail "relay does not mount the selected key as relay.yaml"
grep -F -- 'mountPath: /var/lib/pathwarden/relay' "$work/relay.yaml" >/dev/null ||
    fail "relay identity directory is not writable"
grep -F -- 'persistentVolumeClaim:' "$work/relay.yaml" >/dev/null ||
    fail "relay identity volume is not durable"
grep -F -- 'pathwarden-server-data' "$work/all.yaml" >/dev/null ||
    fail "server durable data claim is missing"
if grep -F 'checksum/config:' "$work/relay.yaml" >/dev/null; then
    fail "relay Deployment still claims automatic config-content rollout"
fi
grep -F -- '- "--config"' "$work/role-setup.yaml" >/dev/null ||
    fail "relay provisioning does not consume the mounted YAML"
grep -F -- 'name: "operator-relay-v1"' "$work/role-setup.yaml" >/dev/null ||
    fail "relay provisioning does not mount the operator-owned ConfigMap"
if helm template pathwarden "$chart" \
    --set relay.config.existingConfigMap=operator-relay-v1 >/dev/null 2>&1; then
    fail "chart accepted a missing relay.config.key"
fi
if helm template pathwarden "$chart" \
    --set relay.config.key=relay.yaml >/dev/null 2>&1; then
    fail "chart accepted a missing relay.config.existingConfigMap"
fi
if grep -E 'mock-(responder|initiator)|targetPort: 9000' "$work/all.yaml" >/dev/null; then
    fail "obsolete mock workload or target network exposure rendered"
fi
if helm template pathwarden "$chart" "${values[@]}" --set image.tag=latest >/dev/null 2>&1; then
    fail "schema accepted the mutable latest tag"
fi
if helm template pathwarden "$chart" "${values[@]}" --set unexpected.value=true >/dev/null 2>&1; then
    fail "schema accepted an unknown root value"
fi

printf 'helm topology tests: pass\n'
