# TCP connector for Kubernetes

Use a **standalone connector** when selected pods in one namespace need a stable Service address. Use a **loopback sidecar** when only containers in one pod should reach the forward. In both cases the connector presents application credentials to the cluster; upstreams see the connector’s assigned identity, not a separate identity per calling pod. Client-to-listener traffic is plain TCP. Do not expose it through a LoadBalancer, NodePort, host port or Ingress.

## Before installing

1. Install the [control plane and app relay](../../../docs/get-started/1-deploy-a-cluster.md). Register each application under a unique name, point its relay URI at the receiver reachable **from that relay**, and set its required roles. Different applications can live on different relays in the same cluster. You configure application names on the connector, not relay or receiver addresses.
2. Ask your cluster’s enrollment authority for a short-lived, single-use **bot** token bound to the configured bot name and limited to the required impersonation roles. There is no `pathwardctl bot create` command. Do not use a relay join token, the server’s bootstrap Secret, global impersonation, or an administrator credential as a substitute. If no authority issues scoped bot tokens, stop here.
3. Obtain the **native public CA** through a trusted channel and verify its fingerprint independently. The browser TLS certificate is not a substitute. The advertised proxy address and native certificate name must work from the connector pod.
4. Select an explicit Kubernetes context and a workload namespace you control. Require a CNI that **enforces NetworkPolicy**. Restrict who can create or relabel pods or add NetworkPolicies in this namespace: policies are additive, and anyone able to assume an allowed label can use that port. A ClusterIP is not access control. For mutually untrusted tenants, use separate namespaces, bots, volumes and releases.

```bash
: "${KUBECONFIG:?select your cluster explicitly}" "${NS:?set the consumer namespace}"
kubectl -n "$NS" create secret generic connector-token --from-file=token=/secure/workload-connector.token
kubectl -n "$NS" create configmap pathwarden-ca --from-file=ca.pem=/secure/verified-native-ca.pem
```

Store Secret bytes outside Helm, Git, command-line arguments and logs. Use private, persistent storage writable by UID/GID 65532. Protect backups as credentials. Never mount that volume into consumers or share it between connector processes.

## Standalone: multiple applications, one Service

For releases that publish this chart, use the independent **chart version** listed in the [release instructions](../../../RELEASING.md#install-a-published-version). Earlier releases may have a connector image but no connector chart.

```bash
: "${CHART_VERSION:?set the published connector chart version}"
chart=oci://ghcr.io/path-warden/charts/pathwarden-connector
helm pull "$chart" --version "$CHART_VERSION" --untar
cp pathwarden-connector/examples/standalone.yaml connector-values.yaml
```

Edit `connector-values.yaml`. Remove its entire `image` block to inherit the packaged digest. Set `proxyAddr` (host:port), `proxySNI` (certificate DNS name), `botName`, `tokenSecret`, `caConfigMap` and `apps`. For example, these entries share one bot and proxy but have different authorizations:

```yaml
apps:
  - name: grafana
    roles: [grafana-reader]
    port: 9100
    consumerMatchLabels: {client: dashboards}
  - name: prometheus
    roles: [metrics-reader]
    port: 9101
    consumerMatchLabels: {client: metrics}
```

A pod labeled `client=dashboards` uses `tcp-access:9100`; a pod labeled `client=metrics` uses `tcp-access:9101`. Use one nonempty selector per port. Matching multiple labels within one selector requires **all** its labels. Set `persistence.existingClaim` to adopt a dedicated claim; otherwise the chart creates a retained claim. A Recreate rollout stops the previous instance before its replacement; existing TCP sessions do not survive the restart.

```bash
helm template tcp-access ./pathwarden-connector -n "$NS" -f connector-values.yaml > connector-manifest.yaml
# Inspect image digest, Secret refs, Service ports and the NetworkPolicy for each port.
helm install tcp-access ./pathwarden-connector -n "$NS" -f connector-values.yaml --wait
kubectl -n "$NS" get deploy,svc,pvc,networkpolicy
```

From a selected consumer, make a real protocol request and verify a receiver-specific response (e.g. `curl -fsS --max-time 5 http://tcp-access:9100/health` for an HTTP receiver). Repeat for every app. From the dashboards pod a fresh connection to port 9101 must fail; from an unselected pod both ports must be unreachable. Repeat an allowed request after the denial to distinguish enforcement from a down connector. A Ready pod, open port, or issued bot certificate alone does not prove the relay path.

For an unreleased source install, use `deploy/helm/pathwarden-connector` from the same checkout and set `image.ref` to your matching built connector image. A source chart is not evidence of a GHCR publication.

## Sidecar: loopback only, no Helm release

The consumer owns its Deployment. [examples/sidecar-patch.yaml](examples/sidecar-patch.yaml) adds a connector to an existing **single-replica** Deployment and binds `grafana` to `127.0.0.1:9100`. Nothing installs a Service or edits another workload automatically. Adapt the application name, role, token reference, claim and listen port before use. Do not reuse the standalone bot token or credentials. All containers in the pod can reach loopback; this pattern is not isolation between sidecars.

Create `sidecar-token` from a separate grant for `worker-sidecar` and provision its private claim:

```bash
kubectl -n "$NS" create secret generic sidecar-token --from-file=token=/secure/worker-sidecar.token
kubectl -n "$NS" create -f - <<'YAML'
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: worker-sidecar-identity}
spec: {accessModes: [ReadWriteOnce], resources: {requests: {storage: 1Gi}}}
YAML
```

Get the digest-bound image **from the pulled release chart**. The following uses `yq` v4 and `envsubst`. Review the mount names, pod `fsGroup` and Recreate strategy against your workload; set `automountServiceAccountToken: false` at pod level if your consumer does not need the Kubernetes API. A service account token needed by the consumer should be explicitly projected only into that container.

```bash
export CONNECTOR_IMAGE=$(helm show values ./pathwarden-connector | yq -r '.image.ref')
[[ $CONNECTOR_IMAGE =~ ^ghcr.io/path-warden/connector@sha256:[0-9a-f]{64}$ ]] || exit 1
export PROXY_ADDR=access.example.com:443 PROXY_SNI=access.example.com
envsubst '${CONNECTOR_IMAGE} ${PROXY_ADDR} ${PROXY_SNI}' \
  < pathwarden-connector/examples/sidecar-patch.yaml > worker-sidecar-patch.yaml
kubectl -n "$NS" patch deploy worker --type strategic --patch-file worker-sidecar-patch.yaml --dry-run=server -o yaml
kubectl -n "$NS" patch deploy worker --type strategic --patch-file worker-sidecar-patch.yaml
kubectl -n "$NS" rollout status deploy/worker
```

From the worker container, send the real application request to `127.0.0.1:9100` and verify the expected receiver response. A different pod must not be able to connect to the worker’s pod IP on that port. For additional applications, add one `--app` and one `--forward app-name=127.0.0.1:port` pair per app; bind each to a different port. **Do not use the standalone wildcard listener config in a sidecar.** Multi-replica consumers need independent grants, identities and durable storage per replica; increasing `replicas` on this example is not supported.
## Native Workload API sidecar (opt-in)

Use [workload-values.yaml](examples/workload-values.yaml) with a matching server and connector build. Unlike standalone TCP, this chart mode installs **only an immutable agent ConfigMap**. The application owner applies the [pod patch](examples/workload-sidecar-patch.yaml); Helm does not grant issuance, change another Deployment, or publish a socket Service. Pre-provision the ServiceAccount, native public CA ConfigMap, reviewed identity and scoped issuer role. Keep only `validateAudiences` and omit `peerQueryName` for a validation-only consumer.

The pinned Linux/amd64 WI11 candidate qualified the tested sidecar lanes, but this remains opt-in and does not establish production-wide, federation, tbot or multi-architecture parity. Pin matching reviewed server, CLI and connector artifacts; do not enable a cohort from a floating or mixed-version image.

```bash
# Copy and review the example first. Use the chart pulled for your release, or its matching checkout.
chart=./pathwarden-connector
values=./payments-workload-values.yaml
export CONNECTOR_IMAGE='ghcr.io/path-warden/connector@sha256:REPLACE_WITH_REVIEWED_DIGEST'
helm upgrade --install payments-config "$chart" -n "$NS" -f "$values" --set-string image.ref="$CONNECTOR_IMAGE"
export WORKLOAD_CONFIGMAP=$(yq -er .workloadSidecar.configMap "$values")
export CA_CONFIGMAP=$(yq -er .workloadSidecar.caConfigMap "$values")
export WORKLOAD_SERVICE_ACCOUNT=$(yq -er .workloadSidecar.serviceAccount "$values")
export PEER_UID=$(yq -er .workloadSidecar.peerUID "$values")
envsubst < "$chart/examples/workload-sidecar-patch.yaml" > payments-sidecar.yaml
# Review container name, shared group, consumer UID, and all existing mounts. Do not merge
# into a privileged pod or one with host namespaces, hostPath mounts, or untrusted init containers.
kubectl -n "$NS" patch deploy payments --type strategic --patch-file payments-sidecar.yaml --dry-run=server -o yaml
kubectl -n "$NS" patch deploy payments --type strategic --patch-file payments-sidecar.yaml
kubectl -n "$NS" rollout status deploy/payments
```

Each replica gets independent agent state, pod-bound enrollment and issuance projections, and a memory-backed Unix socket. Only the connector mounts the projections and identity state. Only the designated consumer mounts the socket read-only and receives `SPIFFE_ENDPOINT_SOCKET`. An additional process with the same UID **and** socket access is indistinguishable from that consumer. Restrict pod mutation, exec, ephemeral containers, privileged workloads, ServiceAccount impersonation and token requests.

For a config change create a new ConfigMap name under a separate release, roll the consumer to it, verify, then remove the old release. Pair 600-second projections with the cluster chart's 600-second freshness limit. Keep existing standalone TCP releases separate; never convert one in-place as a sidecar install. For a restore or rollback, drain issuance first and follow the cluster runbook's retained-checkpoint procedure; do not reuse an identity directory or infer safety from a restored status response.
