#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/../../.." && pwd)"
chart="$root/deploy/helm/pathwarden-kube-agent"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
base=(
  --set roles=app
  --set proxyAddr=pathwarden.example.com:443
  --set joinParams.existingSecret=app-agent-token
  --set ca.existingConfigMap=pathwarden-cluster-ca-v1
  --set relay.config.existingConfigMap=app-agent-relay-v1
  --set relay.config.key=relay.yaml
)
helm lint "$chart" "${base[@]}" >/dev/null
helm template app-agent "$chart" "${base[@]}" >"$work/all.yaml"
# Render the default: overriding image.ref here would hide a chart/builder mismatch.
app_version=$(awk -F'"' '/^appVersion:/ {print $2}' "$chart/Chart.yaml")
grep -Fq "image: \"pathwarden/relay:$app_version\"" "$work/all.yaml"
grep -q 'replicas: 1' "$work/all.yaml"
grep -q 'type: Recreate' "$work/all.yaml"
grep -q 'automountServiceAccountToken: false' "$work/all.yaml"
grep -q 'mountPath: /etc/pathwarden/relay.yaml' "$work/all.yaml"
grep -q 'subPath: relay.yaml' "$work/all.yaml"
grep -q 'mountPath: /etc/pathwarden/trust/ca.pem' "$work/all.yaml"
grep -q 'subPath: ca.pem' "$work/all.yaml"
grep -q 'key: "relay.yaml"' "$work/all.yaml"
grep -q 'key: ca.pem' "$work/all.yaml"
grep -q 'name: app-agent-identity' "$work/all.yaml"
grep -q 'helm.sh/resource-policy: keep' "$work/all.yaml"
grep -q -- '--expected-proxy-addr' "$work/all.yaml"
grep -q -- '--readiness-addr' "$work/all.yaml"
if grep -Eq '^kind: (Service|Secret|ConfigMap|Job|Role|RoleBinding|ClusterRole|ClusterRoleBinding)$' "$work/all.yaml"; then exit 1; fi
if grep -Eq 'admin|sealing|PATHWARD_ADMIN|PATHWARD_SEAL' "$work/all.yaml"; then exit 1; fi
# Escape the comma for Helm: a CLI parse error is not proof the chart rejected a mixed role.
for role in kube db discovery 'app\,kube'; do
  if helm template app-agent "$chart" "${base[@]}" --set-string "roles=$role" >"$work/rejected" 2>&1; then
    echo "chart unexpectedly accepted roles=$role" >&2
    exit 1
  fi
  grep -E 'roles.*app' "$work/rejected" >/dev/null || { cat "$work/rejected" >&2; exit 1; }
done
if helm template app-agent "$chart" "${base[@]}" --set apps[0]=web >/dev/null 2>&1; then exit 1; fi
if helm template app-agent "$chart" "${base[@]}" --set joinParams.tokenName=bad >/dev/null 2>&1; then exit 1; fi
if helm template app-agent "$chart" "${base[@]}" --set persistence.existingClaim=shared >/dev/null 2>&1; then exit 1; fi
projected=(--set roles=app --set proxyAddr=pathwarden.example.com:443 --set joinParams.method=kubernetes --set-string joinParams.existingSecret= --set joinParams.serviceAccountName=app-agent --set joinParams.audience=pathwarden --set ca.existingConfigMap=pathwarden-cluster-ca-v1 --set relay.config.existingConfigMap=app-agent-relay-v1 --set relay.config.key=relay.yaml)
helm template app-agent "$chart" "${projected[@]}" >"$work/projected.yaml"
grep -q 'serviceAccountName: "app-agent"' "$work/projected.yaml"
grep -q 'expirationSeconds: 600' "$work/projected.yaml"
grep -q 'audience: "pathwarden"' "$work/projected.yaml"
grep -q 'PATHWARD_JOIN_K8S_TOKEN_FILE' "$work/projected.yaml"
if grep -q 'subPath: token' "$work/projected.yaml"; then exit 1; fi
if helm template app-agent "$chart" "${projected[@]}" --set-string joinParams.serviceAccountName=Bad_Name >/dev/null 2>&1; then exit 1; fi
if helm template app-agent "$chart" "${projected[@]}" --set-string joinParams.audience= >/dev/null 2>&1; then exit 1; fi
if helm template app-agent "$chart" "${projected[@]}" --set-string joinParams.existingSecret=oops >/dev/null 2>&1; then exit 1; fi
if helm template app-agent "$chart" "${base[@]}" --set-string roles= >/dev/null 2>&1; then exit 1; fi
if helm template app-agent "$chart" "${base[@]}" --set-string joinParams.existingSecret= >/dev/null 2>&1; then exit 1; fi
if helm template app-agent "$chart" "${base[@]}" --set-string ca.existingConfigMap= >/dev/null 2>&1; then exit 1; fi
if helm template app-agent "$chart" "${base[@]}" --set-string relay.config.existingConfigMap= >/dev/null 2>&1; then exit 1; fi
helm template app-agent "$chart" "${base[@]}" --set relay.config.key=relay-v2.yaml --set relay.config.existingConfigMap=app-agent-relay-v2 >"$work/rotated.yaml"
grep -q 'name: "app-agent-relay-v2"' "$work/rotated.yaml"
grep -q 'key: "relay-v2.yaml"' "$work/rotated.yaml"
printf 'kube agent chart acceptance: pass\n'
