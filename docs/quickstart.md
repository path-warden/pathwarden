# Quickstart

Two paths to a working cluster: a **single binary** on your laptop for a first look, and **Helm** for
a real (kind or cloud) Kubernetes install. Both get you to "reach one resource" in minutes.

> Dev defaults are well-known credentials for local evaluation only. Never expose an unconfigured
> cluster — see the [admin guide](./admin-guide.md) before running anything shared.

## Path A — single binary

### 1. Launch the server (dev mode)

Dev mode uses an in-memory store and an ephemeral CA, and writes a first admin certificate for the CLI
to a directory you choose:

```bash
PATHWARD_DEV=true \
PATHWARD_BOOTSTRAP_ADMIN_DIR=./admin \
pathward-server --dev
```

The server listens on a single TLS port (default `0.0.0.0:443`, override with
`PATHWARD_PROXY_LISTEN_ADDR`). It writes `./admin/admin-cert.pem` and `./admin/admin-key.pem` — the
admin credential every `pathwardctl` command uses.

For a **durable** local run instead of dev mode, set a persistent CA key and a backend and drop
`--dev`:

```bash
PATHWARD_ENCRYPTION_KEY=$(openssl rand -hex 32) \
PATHWARD_PG_URL=postgres://localhost/pathwarden \
PATHWARD_BOOTSTRAP_ADMIN_DIR=./admin \
pathward-server
```

### 2. Talk to the cluster as admin

Every command authenticates with the bootstrap certificate over mTLS — no bearer token:

```bash
pathwardctl --cert ./admin/admin-cert.pem --key ./admin/admin-key.pem role ls
```

### 3. Define access and provision a relay

Create a role, then provision a relay that exposes one internal resource. `relay create` mints a
single-use join token and prints the relay's config:

```bash
pathwardctl --cert ./admin/admin-cert.pem --key ./admin/admin-key.pem \
  role create developer --allow app:read

pathwardctl --cert ./admin/admin-cert.pem --key ./admin/admin-key.pem \
  relay create --node-name edge-1 --role node,app --app echo=tcp://127.0.0.1:9000
```

Run the relay next to your resource with the printed token and config; it dials out to the server and
serves traffic back through the reverse tunnel. You now have cert-gated access to `echo`.

## Path B — Helm

The chart at `deploy/helm/pathwarden` installs the server, relay, and optional connector into
Kubernetes. The relay definition remains operator-owned: create a ConfigMap containing the complete
non-secret YAML, then point the chart at its name and key.

### 1. Install

```bash
kubectl create namespace pathwarden
cat > relay-config.yaml <<'EOF'
apiVersion: v1
kind: ConfigMap
metadata:
  name: pathwarden-relay-v1
  namespace: pathwarden
immutable: true
data:
  relay.yaml: |
    proxy_addr: pathwarden-server:8443
    proxy_sni: pathwarden-server
    node_name: relay-1
    apps:
      - name: echo
        uri: tcp://127.0.0.1:9000
EOF
cat > pathwarden-values.yaml <<'EOF'
relay:
  config:
    existingConfigMap: pathwarden-relay-v1
    key: relay.yaml
EOF

kubectl apply -f relay-config.yaml
helm install pathwarden deploy/helm/pathwarden -n pathwarden -f pathwarden-values.yaml
```

The chart does not create or inspect this ConfigMap. Treat names as immutable versions
(`pathwarden-relay-v1`, `pathwarden-relay-v2`, …); change `existingConfigMap` to roll the Deployment.

### 2. Minimum values for a real cluster

Override the dev secrets and pin a stable CA key before anything shared. The chart maps these values
onto the server's environment:

```yaml
cluster:
  name: my-cluster            # -> PATHWARD_CLUSTER_NAME
secrets:
  joinToken: "<a strong token>"      # -> PATHWARD_JOIN_TOKEN
  encryptionKey: "<openssl rand -hex 32>"   # a stable CA key; required with server.dev=false
  webAdminPassword: "<a strong password>"
server:
  dev: false                  # durable CA + federation
```

`values.schema.json` validates these on install. See the chart's `NOTES.txt` (printed after install)
and the [admin guide](./admin-guide.md) for the full configuration surface.

## Next steps

- [Admin guide](./admin-guide.md) — roles, join methods, SSO, recording, session limits.
- [PathWarden vs Teleport](./pathwarden-vs-teleport.md) — what v1.0 does and does not do.
- [Migrating from Teleport](./migrating-from-teleport.md) — import an existing Teleport RBAC config.
- [Threat model](./threat-model.md) — trust boundaries and residual risk.
