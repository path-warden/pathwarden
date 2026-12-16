<!-- doc: guide -->
# Quickstart

This is the supported from-scratch path for a standalone Pathwarden cluster:
one `pathward-server` release, local (non-SSO) administrator recovery, and an
optional workload relay. It is not an HA or production-certification procedure.
For SAML qualification, use the [fresh-install exercise](../reference/evidence/fresh-install-saml.md).

**0.1.0 is for fresh clusters only.** Do not point it at a database or PVC from a development build: the new CA sealing derivation cannot open keys sealed with the old derivation. Keep existing clusters and their recovery material separate. Use matching native clients that support ML-DSA-87; TLS 1.3 support alone is not sufficient for the private PKI.

Run these steps from the repository root, in Bash. You need Docker, Helm 3, kubectl, OpenSSL, curl, jq, and an explicitly selected Kubernetes context with permission to create namespaces, Secrets and workloads. Provide a writable default StorageClass (or set `persistence.storageClass`), a reachable TCP load balancer, DNS and a browser certificate for that DNS name. Substitute your actual host for `access.example.test` throughout. For capacity, TLS and storage options see the [cluster chart reference](../../deploy/helm/pathwarden-cluster/README.md).

Choose either a [published release](../../RELEASING.md#install-a-published-version) or a source build. Pull the charts you need for that release: `pathwarden-cluster` for the server, `pathwarden-kube-agent` for an app relay, and `pathwarden-connector` for a standalone machine caller when available. Use the pulled chart directories instead of `deploy/helm/...` in the commands below, including when copying examples. **Omit `image.ref` overrides** to keep the packaged digest. For a source build, use charts from the same checkout as your clients and images. Check their metadata:

```bash
helm show chart ./deploy/helm/pathwarden-cluster
helm show chart ./deploy/helm/pathwarden-kube-agent
helm show chart ./deploy/helm/pathwarden-connector
```

Chart versions advance independently. Use `version` to identify each chart, not `appVersion` or the container tag. Do not substitute `deploy/helm/pathwarden` or `pathwarden-integration-relay-config`; both are local integration fixtures.

## 1. Build matching clients and images (source installs only)

Build or obtain `pathward` and `pathwardctl` from the same revision as the images. With the [Rust build prerequisites](../installation/index.md#build-prerequisites), run:

```bash
cargo build --locked --release -p pathward -p pathwardctl
export PATH="$(cd "${CARGO_TARGET_DIR:-target}/release" && pwd):$PATH"
IMAGE_PREFIX=pathwarden IMAGE_TAG=0.1.0-local deploy/scripts/build-images.sh
```

The build script creates local images; it does not publish them. For kind, run `kind load docker-image pathwarden/pathward-server:0.1.0-local pathwarden/relay:0.1.0-local --name "$KIND_CLUSTER"` for your selected cluster and use `IfNotPresent`. For a shared cluster, set `IMAGE_PREFIX` to a registry namespace you control, build, push both images, and put the resulting pullable `repository@sha256:…` references in the respective values files. Provision registry access separately if required. The chart schemas accept digest references or tags starting with a digit, not `:dev` or `:latest`.

## 2. Create a namespace and secure inputs

Select the Kubernetes context explicitly and use a new namespace. Do not put
secret bytes in values files, shell history, or Git. The standalone chart
requires an authority Secret containing independent sealing, join, and local
admin-password values, and a browser TLS Secret whose certificate covers the
advertised name.

```bash
set -euo pipefail
umask 077
: "${KUBECONFIG:?set KUBECONFIG to the approved cluster config first}"
kubectl config current-context
kubectl create namespace pathwarden
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
for key in sealing-key join-token admin-password; do
  openssl rand -hex 32 | tr -d '\n' > "$work/$key"
done
# Before continuing: escrow the exact sealing-key bytes separately from database backups.
# Store the admin password and bootstrap token in the appropriate restricted secret stores.
kubectl -n pathwarden create secret generic pathwarden-authority \
  --from-file=sealing-key="$work/sealing-key" \
  --from-file=join-token="$work/join-token" \
  --from-file=admin-password="$work/admin-password"
kubectl -n pathwarden create secret tls pathwarden-browser-tls \
  --cert=/secure/pathwarden/fullchain.pem --key=/secure/pathwarden/tls.key
```

Use a DNS name and L4 TCP passthrough endpoint (no TLS termination, HTTP
routing, inspection, or PROXY protocol). The endpoint must forward to the
Service's port 443. `publicAddr` is `host:port`, not a URL.

## 3. Install the standalone chart

Create `cluster-values.yaml`. Choose your own stable SPIFFE trust domain; it is independent of `publicAddr`. For a cluster without workload signers, use `workloadIssuer: {enabled: false}` instead. The `image` block below is **only for a local preloaded build**. Remove it entirely for a published chart, or provide a verified digest if using your own registry.

```yaml
image:
  ref: pathwarden/pathward-server:0.1.0-local
  pullPolicy: IfNotPresent
clusterName: pathwarden
chartMode: standalone
publicAddr: access.example.test:443
workloadIssuer:
  trustDomain: workloads.example.test  # Replace with the domain you control.
service:
  type: LoadBalancer
  port: 443
backend:
  type: sqlite
credentials:
  existingSecret: pathwarden-authority
tls:
  existingSecret: pathwarden-browser-tls
persistence:
  size: 10Gi
```

Render before installing. Inspect the manifest for one server Deployment, its Service, v2 ConfigMap and dedicated PVC; it should reference the precreated Secrets, not contain their values. Install only after reviewing:

```bash
helm template pathwarden deploy/helm/pathwarden-cluster -n pathwarden \
  -f cluster-values.yaml >"$work/pathwarden.yaml"
helm install pathwarden deploy/helm/pathwarden-cluster -n pathwarden \
  -f cluster-values.yaml --wait --timeout 3m
helm list -n pathwarden --filter '^pathwarden$'  # CHART must match pathwarden-cluster and its checkout version
kubectl -n pathwarden get deploy,svc,pvc,pods
```

## 4. Verify endpoint trust, then recover the local administrator

Native clients use the cluster CA and `pathward-auth` ALPN; browser HTTPS uses
the independent browser certificate. Export the public CA through an
independently trusted administrator channel, compare its fingerprint, and
verify both protocols before logging in. Never use an admin profile as CA
trust.

```bash
kubectl -n pathwarden exec deploy/pathwarden -- \
  /usr/local/bin/pathward-server --print-public-ca >"$work/native-ca.pem"
openssl x509 -in "$work/native-ca.pem" -noout -fingerprint -sha256
openssl s_client -connect access.example.test:443 -servername access.example.test \
  -alpn pathward-auth -CAfile "$work/native-ca.pem" \
  -verify_hostname access.example.test -verify_return_error </dev/null
curl --fail --http1.1 https://access.example.test/web/auth/connectors
```

Require a verified certificate **and** `ALPN protocol: pathward-auth`, then a successful browser HTTPS response. In a recovery-only browser profile, open the one-use URL **printed by** the CLI and sign in as `admin` with the stored local password. Do not log or share the URL. `whoami` reads a local certificate; `role ls` tests a protected operation.

```bash
HOME="$work/recovery" pathward --proxy-addr access.example.test:443 \
  --cluster pathwarden login --browser --auth local --ca "$work/native-ca.pem"
HOME="$work/recovery" pathward --proxy-addr access.example.test:443 \
  --cluster pathwarden whoami
admin="$work/recovery/.pathward/keys/pathwarden"
export PATHWARDCTL_PROXY_ADDR=access.example.test:443
export PATHWARDCTL_CERT="$admin/tls-cert.pem"
export PATHWARDCTL_KEY="$admin/tls-key.pem"
export PATHWARDCTL_TRUST="$admin/trust.json"
pathwardctl role ls
```

## 5. Install a workload relay (optional)

For an app workload in the same cluster, prepare two files from the workload chart's `examples/` directory. Use an innocuous upstream you control. In `relay-configmap.yaml` edit `pathwarden.proxy_server` to the advertised `host:port`, `proxy_sni` to its DNS name, and the app URIs to addresses reachable **from the relay**. In `agent-values.yaml`, match `proxyAddr`. For a published chart, omit `image.ref` to keep its digest; for a source install, set it to the relay image built in step 1. Retain the references to the immutable ConfigMap, token Secret, native CA and private identity PVC. Do not grant the relay an admin role or mount the server's Secret.

```bash
cp deploy/helm/pathwarden-kube-agent/examples/relay-configmap.yaml "$work/relay-configmap.yaml"
cp deploy/helm/pathwarden-kube-agent/examples/pathwarden-values.yaml "$work/agent-values.yaml"
# Edit both copies as above before continuing.
kubectl create namespace workload
kubectl -n workload create -f "$work/relay-configmap.yaml"
kubectl -n workload get cm app-agent-relay-v1 -o json | jq -ejr '.data["relay.yaml"]' > "$work/relay.yaml"
pathwardctl relay create --config "$work/relay.yaml" --role node,app |
  jq -ejr '.token | strings | select(length > 0)' > "$work/relay-token"
kubectl -n workload create secret generic app-agent-token --from-file=token="$work/relay-token"
rm "$work/relay-token"
kubectl -n workload create cm pathwarden-cluster-ca-v1 --from-file=ca.pem="$work/native-ca.pem" \
  --dry-run=client -o json | jq '.immutable=true' | kubectl -n workload create -f -
helm template app-agent deploy/helm/pathwarden-kube-agent -n workload -f "$work/agent-values.yaml" > "$work/agent.yaml"
helm install app-agent deploy/helm/pathwarden-kube-agent -n workload -f "$work/agent-values.yaml" --wait
helm list -n workload --filter '^app-agent$'  # CHART must match pathwarden-kube-agent and its checkout version
pathwardctl relay ls
```

Verify the registered names and URIs. Registration authorizes the relay, **not** its clients. With a separate least-privilege user credential, verify a real response marker from the allowed app and a policy denial for a second registered, reachable app; [the two-app check](../reference/evidence/fresh-install-saml.md#4-register-and-install-the-workload-prove-the-app-decision) gives the role and probe. For a machine caller use the [scoped connector workflow](../user-guides/log-in.md#machines-consume-a-bot-identity-not-a-relay-token), not the relay's token. Keep the standalone database/PVC and its sealing-key backup; [test recovery](../installation/operations/backup-and-restore.md) before relying on the installation.

## Further reading

- [Standalone chart reference](../../deploy/helm/pathwarden-cluster/README.md)
- [Workload relay chart](../../deploy/helm/pathwarden-kube-agent/README.md)
- [Connect consumer pods to one or more apps: standalone connector or loopback sidecar](../../deploy/helm/pathwarden-connector/README.md)
- [Admin guide](../installation/configuration/server.md)
