# Install a workload-cluster app relay

`pathwarden-kube-agent` runs one outbound relay, not a server. Use a separate release and namespace from [`pathwarden-cluster`](../pathwarden-cluster/README.md). The workload needs DNS and outbound access to the **native** advertised proxy `host:port` (TLS with Pathwarden ALPN) and to the upstreams. A browser-only HTTP ingress is not a substitute. Provide a storage class that supports a writable volume for UID/GID 65532.

For a new SAML-backed installation, follow the [fresh-install operator exercise](../../../docs/reference/evidence/fresh-install-saml.md) and check the [supported profiles and rollback criteria](../../../docs/reference/teleport-compatibility/migration-release-boundaries.md) before assigning a cohort.

## Register, then install

1. Compare the [Teleport source](examples/teleport-agent.yaml), [Pathwarden document](examples/relay-configmap.yaml), and [Helm references](examples/pathwarden-values.yaml). Edit local copies for your workload namespace, unique nodename, endpoint, two upstreams and released relay image. Mount the operator-authored `version: v2` document: `pathwarden.proxy_server` must equal `proxyAddr` exactly, `proxy_sni` must be its hostname, and `app_service.apps` must be nonempty. The relay rejects mismatches **before** sending a token. The chart never generates the app list.
2. Create the immutable ConfigMap and register the **same reviewed file** from a trusted admin workstation. The example assumes `control` and `workload` are configured kubectl contexts, namespace `workload` exists, and `PATHWARDCTL_PROXY_ADDR`, `PATHWARDCTL_CERT`, `PATHWARDCTL_KEY`, and `PATHWARDCTL_TRUST` already identify the administrator. Scope the token to this node. Disable shell tracing; don't paste the provisioning response into logs, Git or Helm values.

   ```bash
   set -euo pipefail
   umask 077
   private=$(mktemp -d); trap 'rm -rf "$private"' EXIT
   k=(kubectl --context workload -n workload)
   "${k[@]}" create -f relay-configmap.yaml
   "${k[@]}" get cm app-agent-relay-v1 -o json | jq -ejr '.data["relay.yaml"]' > "$private/relay.yaml"
   pathwardctl relay create --config "$private/relay.yaml" --role node,app |
     jq -ejr '.token | strings | select(length > 0)' > "$private/token"
   "${k[@]}" create secret generic app-agent-token --from-file=token="$private/token"
   ```

   Helm `roles: app` selects the **workload profile**. Native `--role node,app` registers the renewable node identity needed for inventory heartbeat and app service. It does **not** grant human access: configure application `read`, explicit `connect` policy and target restrictions independently. For per-app `required_roles`, add the restriction to the reviewed control-plane registration using the admin API, not the relay YAML. Teleport `tokenName`, raw tokens in values, other join methods, mixed/kube/db/discovery roles and inline app lists are not accepted.

3. Export **only the public native CA** over the trusted control-plane administration channel (replace `control` with the actual WP4 release/namespace). Verify its SHA-256 fingerprint against the control-plane operator's trusted value before transferring it. Do not export an admin profile, private trust enrollment, sealing key, server Secret, or browser certificate.

   ```bash
   kubectl --context control -n control exec deploy/control -- \
     /usr/local/bin/pathward-server --print-public-ca > "$private/ca.pem"
   openssl x509 -in "$private/ca.pem" -noout -fingerprint -sha256
   # After comparing the fingerprint:
   "${k[@]}" create cm pathwarden-cluster-ca-v1 --from-file=ca.pem="$private/ca.pem" \
     --dry-run=client -o json | jq '.immutable=true' | "${k[@]}" create -f -
   helm --kube-context workload -n workload install app-agent deploy/helm/pathwarden-kube-agent \
     -f pathwarden-values.yaml --wait
   ```

The release creates only a `Recreate` Deployment and its retained identity PVC. No Secret, Service, RBAC grant, admin credential, provisioning job or server is installed. `/readyz` reports authenticated relay health, not successful end-user access to an upstream.

## Upgrade, restart and recovery

- On a fresh control plane, native TLS authorities include `keyCertSign` and newly issued normal leaves carry an Authority Key Identifier. Upgrade does not rewrite already signed certificates or rotate a trusted root. If a strict X.509 client rejects an older chain, use the normal control-plane rotation and renewal procedure; do not disable certificate or hostname verification.
- To change config, create a **new immutable** ConfigMap, keep the previous one for rollback, then `helm --kube-context workload -n workload upgrade app-agent deploy/helm/pathwarden-kube-agent -f pathwarden-values.yaml --set relay.config.existingConfigMap=app-agent-relay-v2 --wait`. Update the saved values for the next upgrade. Changing a reference rolls the pod; editing a ConfigMap in place is not a supported rollout. A chart upgrade/rollback does not grant access or modify the server's registered target records. Reconcile catalog and operator config explicitly if changing targets or policy.
- A normal restart loads the identity from `app-agent-identity`, not from a replay of the single-use token. Renewal uses the existing identity and signed trust state. For a controlled immediate renewal: `kubectl --context workload -n workload set env deploy/app-agent PATHWARD_RENEW_ON_START=true`; wait for readiness and check `kubectl --context workload -n workload exec deploy/app-agent -- /usr/local/bin/relay identity-cert | openssl x509 -noout -subject -fingerprint -sha256`. The subject remains the node; the renewed certificate fingerprint changes. Remove the override with `set env deploy/app-agent PATHWARD_RENEW_ON_START-` (another restart). No private key is needed to check this.
- Wrong bootstrap CA fails a fresh join. Replacing that file on an already enrolled volume does **not** revoke its separately pinned recovery authority. Protect the PVC like a credential: restrict pod/exec/PVC access and encrypt storage/backups. The PVC is retained on Helm uninstall; namespace deletion is not a backup. If lost or compromised, revoke the old identity and provision a fresh authorized enrollment. Do not scale replicas, share claims, or clone identities. Deploy a separate release, registration, token and PVC for every additional relay.

## Qualification and boundaries

Run `bash deploy/scripts/tests/kube-agent-chart.sh` for offline schema/render checks. For real traffic and identity lifecycle use a disposable cluster, explicit `KUBECONFIG`, and `bash deploy/scripts/tests/kube-agent-install.sh SERVER_IMAGE RELAY_IMAGE PYTHON_IMAGE` with the built images available to its nodes. The control plane and workload are installed in separate namespaces; that is not a WAN or multi-cluster networking qualification.

A machine-identity bot needs its own credential output and renewal qualification. A dedicated proxy deployment and a separately scaled relay tier are different topologies, not modes of this chart. The SSO controller manages connectors only; neither generic Teleport resource CRDs nor SPIFFE workload identity are implied.

For `roles=kube`, `db`, `discovery`, mixed roles, dynamic app selectors or native file transfer, see the [field-by-field migration boundaries](../../../docs/reference/teleport-compatibility/configuration-mapping.md). Installing the app agent in Kubernetes is not Kubernetes API access.

### Kubernetes projected-token enrollment

For the offline Kubernetes method, keep `joinParams.existingSecret` empty and reference an existing ServiceAccount by name:

```yaml
joinParams:
  method: kubernetes
  existingSecret: ""
  serviceAccountName: app-agent
  audience: pathwarden
```

The chart disables automatic token mounting and explicitly projects a 600-second audience-bound token read-only at `/var/run/pathwarden/k8s/token`, without `subPath`. It creates no ServiceAccount or RBAC resources.

Register the reviewed app config before starting the pod. Registration also mints a native token: discard that response securely rather than installing it as a Secret for a projected-token release. Configure the [matching control-plane subject binding](../pathwarden-cluster/README.md#kubernetes-join-configuration) and verify the [signer rotation and wrong-account drills](../../../docs/workload-identity/kubernetes-serviceaccount-join.md).
