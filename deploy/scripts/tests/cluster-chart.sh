#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/../../.." && pwd)"
chart="$root/deploy/helm/pathwarden-cluster"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
fresh=(--set credentials.existingSecret=cluster-credentials --set tls.existingSecret=cluster-tls --set publicAddr=demo.pathwarden.test:443)
base=("${fresh[@]}" --set workloadIssuer.enabled=false)
helm lint "$chart" "${base[@]}" >/dev/null
helm template demo "$chart" "${base[@]}" >"$work/all.yaml"
grep -q 'type: Recreate' "$work/all.yaml"
grep -Fq 'path: /readyz' "$work/all.yaml"
grep -q 'PATHWARD_ENCRYPTION_KEY' "$work/all.yaml"
grep -q 'PATHWARD_PUBLIC_CA_FILE' "$work/all.yaml"
if grep -q 'PATHWARD_CANDIDATE_SECRET_POLICY\|OKTA_METADATA_SIGNER\|OKTA_SP_KEY\|OKTA_SP_CERT' "$work/all.yaml"; then exit 1; fi
grep -q 'PATHWARD_WEB_TLS_CERT_FILE' "$work/all.yaml"
helm template demo "$chart" "${base[@]}" --set-string tls.certKey=browser.pem --set-string tls.keyKey=private.pem >"$work/custom-keys.yaml"
grep -Fq '{key: "browser.pem", path: tls.crt}' "$work/custom-keys.yaml"
grep -Fq '{key: "private.pem", path: tls.key}' "$work/custom-keys.yaml"
grep -q 'auth_service:' "$work/all.yaml"
grep -q 'proxy_service:' "$work/all.yaml"
if [ "$(grep -c -- '- name: pathward-server' "$work/all.yaml")" -ne 1 ]; then exit 1; fi
if grep -q '^kind: Secret$\|PATHWARD_BOOTSTRAP_ADMIN_DIR\|admin-creds\|serviceAccountName:\|envFrom:' "$work/all.yaml"; then exit 1; fi
if helm template demo "$chart" "${base[@]}" --set image.ref=latest >/dev/null 2>&1; then exit 1; fi
if helm template demo "$chart" "${base[@]}" --set backend.type=postgres >/dev/null 2>&1; then exit 1; fi
if helm template demo "$chart" "${base[@]}" --set backend.type=memory >/dev/null 2>&1; then exit 1; fi
if helm template demo "$chart" "${base[@]}" --set server.replicas=2 >/dev/null 2>&1; then exit 1; fi
if helm template demo "$chart" "${base[@]}" --set backend.type=postgres --set backend.existingSecret=pg --set highAvailability.replicaCount=2 >/dev/null 2>&1; then exit 1; fi
if helm template demo "$chart" "${base[@]}" --set highAvailability.enabled=true >/dev/null 2>&1; then exit 1; fi
if helm template demo "$chart" "${base[@]}" --set backend.type=postgres --set backend.existingSecret=pg --set qualification.twoPod.enabled=true --set qualification.twoPod.peerSecrets.a.existingSecret=peer-a --set qualification.twoPod.peerSecrets.b.existingSecret=peer-b --set-string persistence.existingClaim=shared >/dev/null 2>&1; then exit 1; fi
ha=(--set backend.type=postgres --set qualification.twoPod.enabled=true --set qualification.twoPod.admission.enabled=true --set qualification.twoPod.admission.a.existingConfigMap=admission-a-v1 --set qualification.twoPod.admission.b.existingConfigMap=admission-b-v1 --set qualification.twoPod.peerSecrets.a.existingSecret=peer-a --set qualification.twoPod.peerSecrets.b.existingSecret=peer-b)
if helm template demo "$chart" "${base[@]}" "${ha[@]}" --set backend.existingSecret=pg --set qualification.twoPod.peerSecrets.b.existingSecret=peer-a >/dev/null 2>&1; then exit 1; fi
if helm template demo "$chart" "${base[@]}" "${ha[@]}" --set backend.existingSecret=pg --set backend.type=sqlite >/dev/null 2>&1; then exit 1; fi
if helm template demo "$chart" "${base[@]}" "${ha[@]}" --set backend.existingSecret=pg --set-string qualification.twoPod.peerSecrets.b.existingSecret= >/dev/null 2>&1; then exit 1; fi
helm template demo-app-only "$chart" "${base[@]}" --set backend.type=postgres --set backend.existingSecret=pg --set qualification.twoPod.enabled=true --set qualification.twoPod.peerSecrets.a.existingSecret=peer-a --set qualification.twoPod.peerSecrets.b.existingSecret=peer-b >"$work/app-only.yaml"
if grep -Eq 'PATHWARD_(QUALIFICATION_|RECORDING_|PATHWAYS_)|/etc/pathwarden-admission' "$work/app-only.yaml" "$work/all.yaml"; then exit 1; fi
for invalid in 'a.existingConfigMap=' 'b.existingConfigMap=' 'a.existingConfigMap=/not-a-map' 'b.signatureKey=../signature'; do
  if helm template demo "$chart" "${base[@]}" "${ha[@]}" --set backend.existingSecret=pg --set-string "qualification.twoPod.admission.$invalid" >/dev/null 2>&1; then exit 1; fi
done
if helm template demo "$chart" "${base[@]}" --set qualification.twoPod.admission.enabled=true >/dev/null 2>&1; then exit 1; fi
if helm template demo "$chart" "${base[@]}" --set qualification.twoPod.admission.a.existingConfigMap=admission-a-v1 >/dev/null 2>&1; then exit 1; fi
helm template demo-ha "$chart" "${base[@]}" "${ha[@]}" --set backend.existingSecret=pg --set qualification.twoPod.admission.b.signatureKey=reviewed.jwt >"$work/ha.yaml"
python3 - "$work/ha.yaml" <<'PY'
import sys
import yaml

docs = [doc for doc in yaml.safe_load_all(open(sys.argv[1])) if doc]
deployments = [doc for doc in docs if doc.get("kind") == "Deployment"]
assert len(deployments) == 2
config, = [doc for doc in docs if doc["kind"] == "ConfigMap"]
# The strict v2 wire format has no recording section; recording is a normalized env override.
assert set(yaml.safe_load(config["data"]["server.yaml"])) == {"version", "auth_service", "proxy_service"}
for deployment in deployments:
    replica = deployment["spec"]["template"]["metadata"]["labels"]["pathwarden.io/replica"]
    pod = deployment["spec"]["template"]
    assert pod["spec"]["securityContext"]["runAsNonRoot"] is True
    assert pod["spec"]["securityContext"]["fsGroup"] == 65532
    container = pod["spec"]["containers"][0]
    env = {item["name"]: item.get("value") for item in container["env"]}
    for name, value in {
        "PATHWARD_PATHWAYS_ENABLED": "true",
        "PATHWARD_PATHWAYS_DEFAULT_BACKEND": "remote",
        "PATHWARD_PATHWAYS_REQUIRE_TUNNEL": "true",
        "PATHWARD_RECORDING_ENABLED": "true",
        "PATHWARD_RECORDING_FAILURE_POLICY": "strict",
    }.items():
        assert env[name] == value
    for env_key, filename in {"PROFILE": "profile.json", "RECORD": "record.json", "SIGNATURE": "signature.jwt", "KEY": "public.pem"}.items():
        assert env["PATHWARD_QUALIFICATION_" + env_key] == "/etc/pathwarden-admission/" + filename
    mounts = {m["subPath"]: m for m in container["volumeMounts"] if m["name"] == "admission"}
    keys = {"profile.json": "profile.json", "record.json": "qualification.json",
            "signature.jwt": "qualification.sig" if replica == "a" else "reviewed.jwt", "public.pem": "trusted-key.pem"}
    assert mounts.keys() == keys.keys()
    assert all(m["readOnly"] and m["mountPath"] == "/etc/pathwarden-admission/" + p for p, m in mounts.items())
    volumes = {v["name"]: v for v in pod["spec"]["volumes"]}
    admission = volumes["admission"]["configMap"]
    assert admission["name"] == f"admission-{replica}-v1" and admission["defaultMode"] == 0o444
    assert {i["path"]: i["key"] for i in admission["items"]} == keys
    assert volumes["peer"]["secret"]["secretName"] == "peer-" + replica
    assert volumes["data"]["persistentVolumeClaim"]["claimName"].endswith("-data-" + replica)
    assert not pod["spec"]["automountServiceAccountToken"] and not container["securityContext"]["allowPrivilegeEscalation"]
    assert container["securityContext"]["capabilities"]["drop"] == ["ALL"]
assert len([d for d in docs if d["kind"] == "PersistentVolumeClaim"]) == 2
PY
if grep -q 'serviceAccountName:\|privileged: true\|PATHWARD_BOOTSTRAP_ADMIN_DIR' "$work/ha.yaml"; then exit 1; fi
if helm template demo "$chart" "${base[@]}" --set kubernetesJoin.existingConfigMap=k8s-join-v1 >"$work/k8s.yaml"; then
  grep -q 'PATHWARD_JOIN_K8S_JWKS' "$work/k8s.yaml"
  grep -q 'name: "k8s-join-v1"' "$work/k8s.yaml"
  grep -q 'value: "node,app"' "$work/k8s.yaml"
else
  exit 1
fi
if helm template demo "$chart" "${base[@]}" --set kubernetesJoin.bad=true >/dev/null 2>&1; then exit 1; fi
workloads=(-f "$chart/examples/workload-issuer.yaml")
for bad in 'profile=ambiguous' 'profiles[1].name=payments' 'profiles[0].serviceAccountUID='; do
  if helm template demo "$chart" "${base[@]}" "${workloads[@]}" --set-string "workloadIssuer.kubernetes.$bad" >/dev/null 2>&1; then exit 1; fi
done
if helm template demo "$chart" "${fresh[@]}" >/dev/null 2>&1; then exit 1; fi
if helm template demo "$chart" "${base[@]}" --set workloadIssuer.enabled=true --set workloadIssuer.trustDomain=workloads.example.com --set workloadIssuer.kubernetes.profile=partial >/dev/null 2>&1; then exit 1; fi
if helm template demo "$chart" "${base[@]}" --set workloadIssuer.enabled=true --set workloadIssuer.trustDomain=workloads.example.com --set workloadIssuer.kubernetes.issuer=https://kubernetes.default.svc >/dev/null 2>&1; then exit 1; fi
if helm template demo "$chart" "${base[@]}" --set workloadIssuer.enabled=true --set workloadIssuer.trustDomain=workloads.example.com --set workloadIssuer.kubernetes.existingConfigMap=workload-jwks >/dev/null 2>&1; then exit 1; fi
helm template default-off "$chart" "${base[@]}" --set workloadIssuer.enabled=false >"$work/off.yaml"
grep -q 'workload_issuer_enabled: false' "$work/off.yaml"
if grep -q 'PATHWARD_WORKLOAD_K8S_ENABLED' "$work/off.yaml"; then exit 1; fi
helm template enabled-empty "$chart" "${fresh[@]}" --set workloadIssuer.trustDomain=workloads.example.com >"$work/enabled-empty.yaml"
grep -q 'workload_issuer_enabled: true' "$work/enabled-empty.yaml"
if grep -q 'PATHWARD_WORKLOAD_K8S_\|workload-kubernetes' "$work/enabled-empty.yaml"; then exit 1; fi
helm template enabled-bound "$chart" "${base[@]}" --set workloadIssuer.enabled=true --set workloadIssuer.trustDomain=workloads.example.com --set workloadIssuer.kubernetes.existingConfigMap=workload-jwks --set workloadIssuer.kubernetes.issuer=https://kubernetes.default.svc --set workloadIssuer.kubernetes.profile=payments --set workloadIssuer.kubernetes.revision=v1 --set workloadIssuer.kubernetes.namespace=payments --set workloadIssuer.kubernetes.serviceAccount=issuer --set workloadIssuer.kubernetes.serviceAccountUID=uid --set workloadIssuer.kubernetes.bot=payments --set workloadIssuer.kubernetes.role=payments >"$work/enabled-bound.yaml"
grep -q 'PATHWARD_WORKLOAD_K8S_JWKS' "$work/enabled-bound.yaml"
grep -q 'name: "workload-jwks"' "$work/enabled-bound.yaml"
helm template drain "$chart" "${base[@]}" "${workloads[@]}" --set workloadIssuer.enabled=false >"$work/drain.yaml"
grep -q PATHWARD_WORKLOAD_K8S_PROFILES "$work/drain.yaml"
if grep -q PATHWARD_WORKLOAD_K8S_JWKS "$work/drain.yaml"; then exit 1; fi
helm template demo "$chart" "${base[@]}" --set-string tls.existingSecret= --set saml.existingSecret=workforce-saml-v1 >"$work/saml.yaml"
for key in PATHWARD_CANDIDATE_SECRET_POLICY OKTA_METADATA_SIGNER OKTA_SP_KEY OKTA_SP_CERT; do
  grep -Fq "name: $key, valueFrom: {secretKeyRef: {name: \"workforce-saml-v1\", key: $key}}" "$work/saml.yaml"
done
if grep -Eq '^kind: Secret$|envFrom:|serviceAccountName:|PATHWARD_WEB_TLS_KEY_FILE' "$work/saml.yaml"; then exit 1; fi
if helm template demo "$chart" "${base[@]}" --set saml.unexpected=bad >/dev/null 2>&1; then exit 1; fi
for service_type in ClusterIP NodePort LoadBalancer; do helm template demo "$chart" "${base[@]}" --set service.type="$service_type" >/dev/null; done
printf 'cluster chart acceptance: pass\n'
