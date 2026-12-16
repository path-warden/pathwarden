<!-- doc: guide -->
# Step 1: Deploy a cluster

Install a standalone Pathwarden cluster from scratch: one `pathward-server`, sealed key material, persistent storage, and a local administrator login you have tested.

This is the supported from-scratch path. It is not a high-availability or production-certification procedure. For SAML qualification, use the [fresh-install exercise](../reference/evidence/fresh-install-saml.md).

> [!IMPORTANT]
> Install onto a fresh database and volume. The certificate-authority sealing derivation cannot open keys sealed by a development build, so pointing a release at an older database or PVC will fail. Keep existing clusters and their recovery material separate.

## How it works

The `pathwarden-cluster` chart installs Auth and Proxy as a single server with its own persistent volume. Auth enrols identities and issues short-lived certificates; Proxy serves every protocol on one TLS port, chosen by the protocol negotiated during the handshake.

Two trust paths exist and they are independent. Native clients verify the cluster's own certificate authority and negotiate the `pathward-auth` ALPN protocol. Browsers verify the ordinary web certificate you supply for the advertised DNS name. Verifying one says nothing about the other, which is why both are checked below.

Three secrets are created before the install rather than by it: a sealing key, a join token and a local administrator password. The chart consumes them from Secrets you precreate, so the values never appear in a values file, your shell history or Git. The sealing key is the one that matters most — without those exact bytes, a database backup cannot be opened.

The local administrator is not a convenience. It is the recovery path that works when the identity provider, the network to it, or a connector's configuration is broken, so it is established and tested before any connector exists.

## Prerequisites

Run these steps from the repository root, in Bash.

- Docker, Helm 3, `kubectl`, `openssl`, `curl` and `jq`.
- An explicitly selected Kubernetes context with permission to create namespaces, Secrets and workloads.
- A writable default StorageClass, or a value for `persistence.storageClass`.
- A reachable L4 TCP load balancer doing passthrough only: no TLS termination, HTTP routing, inspection or PROXY protocol. It must forward to the Service's port 443.
- DNS for the advertised name, and a browser certificate covering it. Substitute your own host for `access.example.test` throughout.
- Native clients supporting ML-DSA-87. TLS 1.3 support alone is not sufficient for the private PKI.

Choose either a [published release](../../RELEASING.md#install-a-published-version) or a source build, and pull the charts for that release. Use the pulled chart directories in place of `deploy/helm/...` below, and **omit `image.ref` overrides** so the packaged digest is kept. Chart versions advance independently, so identify each chart by its `version`, not `appVersion` or a container tag:

```sh
helm show chart ./deploy/helm/pathwarden-cluster
```

Do not substitute `deploy/helm/pathwarden` or `pathwarden-integration-relay-config`. Both are local integration fixtures, not install charts. For capacity, TLS and storage options, see the [cluster chart reference](../../deploy/helm/pathwarden-cluster/README.md).

## Step 1 Build matching clients and images

Source installs only. Skip to step 2 for a published release.

Build or obtain `pathward` and `pathwardctl` from the same revision as the images. With the [Rust build prerequisites](../installation/index.md#build-prerequisites), run:

```sh
cargo build --locked --release -p pathward -p pathwardctl
export PATH="$(cd "${CARGO_TARGET_DIR:-target}/release" && pwd):$PATH"
IMAGE_PREFIX=pathwarden IMAGE_TAG=0.1.0-local deploy/scripts/build-images.sh
```

The script creates local images; it does not publish them. For kind, load both images into your cluster and use `IfNotPresent`. For a shared cluster, set `IMAGE_PREFIX` to a registry namespace you control, push both images, and put the resulting pullable `repository@sha256:…` references in the values files. The chart schemas accept digest references or tags starting with a digit, not `:dev` or `:latest`.

## Step 2 Create a namespace and secure inputs

Select the context explicitly and use a new namespace. The chart requires an authority Secret holding independent sealing, join and administrator-password values, and a TLS Secret whose certificate covers the advertised name:

```sh
set -euo pipefail
umask 077
kubectl create namespace pathwarden
```

Generate the three independent values into a temporary directory:

```sh
work=$(mktemp -d)
for key in sealing-key join-token admin-password; do openssl rand -hex 32 | tr -d '\n' > "$work/$key"; done
```

**Before continuing, escrow the exact sealing-key bytes separately from your database backups**, and store the administrator password and bootstrap token in your restricted secret stores. A backup you cannot unseal is not a backup.

```sh
kubectl -n pathwarden create secret generic pathwarden-authority --from-file=sealing-key="$work/sealing-key" --from-file=join-token="$work/join-token" --from-file=admin-password="$work/admin-password"
kubectl -n pathwarden create secret tls pathwarden-browser-tls --cert=/secure/pathwarden/fullchain.pem --key=/secure/pathwarden/tls.key
```

`publicAddr` is `host:port`, not a URL.

## Step 3 Install the standalone chart

Create `cluster-values.yaml`. Choose a stable SPIFFE trust domain you control; it is independent of `publicAddr`. For a cluster with no workload signers, use `workloadIssuer: {enabled: false}`. The `image` block is **only** for a local preloaded build — remove it for a published chart, or give a verified digest for your own registry:

```yaml
image:
  ref: pathwarden/pathward-server:0.1.0-local
  pullPolicy: IfNotPresent
clusterName: pathwarden
chartMode: standalone
publicAddr: access.example.test:443
workloadIssuer:
  trustDomain: workloads.example.test  # Replace with a domain you control.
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

Render the manifest and read it before installing. Expect one server Deployment, its Service, a v2 ConfigMap and a dedicated PVC, referencing the precreated Secrets rather than containing their values:

```sh
helm template pathwarden deploy/helm/pathwarden-cluster -n pathwarden -f cluster-values.yaml > "$work/pathwarden.yaml"
helm install pathwarden deploy/helm/pathwarden-cluster -n pathwarden -f cluster-values.yaml --wait --timeout 3m
kubectl -n pathwarden get deploy,svc,pvc,pods
```

Confirm `helm list -n pathwarden` shows a CHART matching `pathwarden-cluster` at the version you intended.

## Step 4 Verify both trust paths

Export the public certificate authority and compare its fingerprint against one obtained through an administrative channel you already trust. Never treat an admin profile as a source of CA trust, and never read the fingerprint from the connection you are about to establish:

```sh
kubectl -n pathwarden exec deploy/pathwarden -- /usr/local/bin/pathward-server --print-public-ca > "$work/native-ca.pem"
openssl x509 -in "$work/native-ca.pem" -noout -fingerprint -sha256
```

Then check the native path and the browser path separately:

```sh
openssl s_client -connect access.example.test:443 -servername access.example.test -alpn pathward-auth -CAfile "$work/native-ca.pem" -verify_hostname access.example.test -verify_return_error </dev/null
curl --fail --http1.1 https://access.example.test/web/auth/connectors
```

The native check must report both a verified certificate **and** `ALPN protocol: pathward-auth`. A verified certificate without the ALPN protocol means the load balancer is terminating or inspecting TLS, which breaks native clients.

## Step 5 Recover the local administrator

In a recovery-only browser profile, open the one-use URL **printed by the CLI** and sign in as `admin` with the stored local password. Do not log or share that URL:

```sh
HOME="$work/recovery" pathward --proxy-addr access.example.test:443 --cluster pathwarden login --browser --auth local --ca "$work/native-ca.pem"
HOME="$work/recovery" pathward --proxy-addr access.example.test:443 --cluster pathwarden whoami
```

Point `pathwardctl` at the resulting profile:

```sh
export PATHWARDCTL_PROXY_ADDR=access.example.test:443
export PATHWARDCTL_CERT="$work/recovery/.pathward/keys/pathwarden/tls-cert.pem"
export PATHWARDCTL_KEY="$work/recovery/.pathward/keys/pathwarden/tls-key.pem"
```

Then the trust document, which every `pathwardctl` command needs:

```sh
export PATHWARDCTL_TRUST="$work/recovery/.pathward/keys/pathwarden/trust.json"
```

## Verify

`whoami` reads a local certificate without contacting the server, so it proves only that files were written. A protected operation is what proves the server accepts the credential.

### Allowed

```sh
pathwardctl role ls
```

The command returns the role list. An empty list on a fresh cluster is a valid result and still proves the request was authorized.

### Denied

Ask for the same thing with no certificate:

```sh
env -u PATHWARDCTL_CERT -u PATHWARDCTL_KEY pathwardctl role ls
```

The command fails rather than returning an empty list. Without this check, a successful `role ls` could mean the endpoint is unauthenticated rather than that your credential was accepted.

## Roll back

Remove the release and its namespace:

```sh
helm uninstall pathwarden -n pathwarden
kubectl delete namespace pathwarden
```

Deleting the namespace deletes the PVC and the sealed certificate authority with it. The cluster cannot be reconstructed from the sealing key alone, so treat this as destroying the cluster rather than undoing an install. Keep the escrowed sealing key if you intend to restore the database instead; [Backup and restore](../installation/operations/backup-and-restore.md) covers that path.

## Troubleshooting

**The server will not start against existing storage.** The sealing derivation cannot open keys sealed by an older development build. Install onto a fresh database and volume.

**The native check verifies the certificate but reports no ALPN protocol.** The load balancer is terminating or inspecting TLS. It must do L4 passthrough to port 443, with no HTTP routing and no PROXY protocol.

**The browser works and native clients fail.** These use different trust paths. The browser certificate covers the DNS name; native clients need the cluster CA exported in step 4, and a client that supports ML-DSA-87.

**`helm install` succeeds but the pod never becomes ready.** Check that the StorageClass is writable and that the authority Secret has all three keys. A missing `sealing-key` fails at startup rather than at install.

**Login opens the browser but never completes.** The one-use URL must be the one the CLI printed. A URL assembled by hand, or a reused one, is refused.

**`role ls` fails after a successful login.** Confirm all four `PATHWARDCTL_*` values point at the same profile directory from step 5. Mixing files from different logins does not work.

## Next steps

- [Connect a resource](2-connect-a-resource.md) puts a private service behind this cluster.
- [Server configuration](../installation/configuration/server.md) covers the full configuration model.
- [Backup and restore](../installation/operations/backup-and-restore.md) — test recovery before relying on this installation.
- [Availability](../installation/operations/availability.md) documents what the standalone profile does and does not survive.
