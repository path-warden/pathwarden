# pathwarden — containers & local kind integration environment

This directory packages the three pathwarden deployables as container images and provides a
scripted, Helm-configured [kind](https://kind.sigs.k8s.io/) (Kubernetes-in-Docker) environment for
local integration testing of the full control-plane ↔ relay ↔ connector topology.

> Scope is **local integration testing**, not production. The control plane uses an in-memory backend
> (state is lost on restart), images are built locally and loaded into kind (no registry), and the
> default secrets are throwaway development values.

## Layout

```
deploy/
  docker/Dockerfile          multi-stage, static-musl → distroless/static, 3 targets
  kind/cluster.yaml          single-node kind cluster definition
  helm/pathwarden/           Helm chart (control plane + relay + connector)
  scripts/                   build-images.sh, up.sh, down.sh, clean.sh, smoke.sh, lint-chart.sh, lib.sh
```

## Prerequisites

- `docker` (daemon running)
- `kind`
- `kubectl`
- `helm` (v3.8+ / v4)
- `curl` (optional; used for the explicit `/healthz` smoke probe)

The scripts fail fast with a clear message if any required tool is missing.

## Quick start

```bash
# Build images, create the kind cluster, load images, install the chart, and smoke-test it:
deploy/scripts/up.sh

# Re-run after a rebuild without recreating the cluster:
deploy/scripts/up.sh

# Skip the image build (reuse existing images):
deploy/scripts/up.sh --no-build

# Uninstall the workloads but keep the cluster (fast restart):
deploy/scripts/down.sh

# Delete the whole cluster:
deploy/scripts/clean.sh
```

Build images on their own, or validate the chart without a cluster:

```bash
deploy/scripts/build-images.sh
deploy/scripts/lint-chart.sh
```

## What gets deployed

| Component | Workload | Notes |
|---|---|---|
| control plane (`pathward-server`) | Deployment + Service `pathwarden-server` | proxy `:8443`, debug/health `:3434` |
| relay | Deployment `pathwarden-relay` | joins outbound, opens a reverse tunnel, advertises an app |
| connector | Deployment `pathwarden-connector` | joins as a workload identity, writes renewable creds to an emptyDir |

All three share one join token (delivered via a Kubernetes Secret), so the relay and connector join
the control plane automatically.

## Configuration

Everything is configured through Helm values (`helm/pathwarden/values.yaml`). The most useful knobs:

| Value | Default | Purpose |
|---|---|---|
| `image.prefix` / `image.tag` | `pathwarden` / `dev` | image references (must match what was built/loaded) |
| `secrets.joinToken` | `dev-token` | shared join token (server validates; relay/connector use) |
| `secrets.encryptionKey` | `""` | empty → ephemeral key (warning); set to stabilize encryption |
| `secrets.webAdminPassword` | `admin-dev-password` | local web-admin login password |
| `cluster.joinRoles` | `node,app,proxy,bot,pathway-user` | roles granted to joiners |
| `server.proxyPort` | `8443` | non-privileged proxy port (nonroot cannot bind <1024) |
| `server.service.type` | `ClusterIP` | set `NodePort` to expose the proxy on the kind node (host `localhost:8443`) |
| `server.adminUiEnabled` | `true` | serve the admin web console on the proxy ingress |
| `server.pathways.*` | enabled / `mock` / no-tunnel | Pathways orchestrator settings |
| `relay.*` | `relay-1` / `echo` / ... | relay node name and advertised app |
| `connector.*` | `bot-1` / `["grafana:reader"]` / `1800` | connector bot name, apps, renew interval |

The deploy scripts honor these environment overrides (see `scripts/lib.sh`):
`CLUSTER_NAME`, `IMAGE_PREFIX`, `IMAGE_TAG`, `NAMESPACE`, `RELEASE`, `PROXY_PORT`.

> **Hostname alignment:** the proxy presents a CA-issued TLS cert for the in-cluster Service name
> (`pathwarden-server`). The relay's SNI and both clients' dial host are derived from the same name
> (computed once in `_helpers.tpl`), so do not change one without the others.

## Accessing the environment

```bash
# Watch pods come up
kubectl -n pathwarden get pods -w

# Health (debug port is on the pod, not the Service)
kubectl -n pathwarden port-forward deploy/pathwarden-server 3434:3434
curl -fsS http://127.0.0.1:3434/healthz && echo OK

# Admin web UI (ClusterIP default)
kubectl -n pathwarden port-forward svc/pathwarden-server 8443:8443
# then open https://localhost:8443/web/  (user: admin, password: secrets.webAdminPassword)
# Or set server.service.type=NodePort to reach https://localhost:8443/web/ directly.

# Logs
kubectl -n pathwarden logs deploy/pathwarden-server
kubectl -n pathwarden logs deploy/pathwarden-relay
kubectl -n pathwarden logs deploy/pathwarden-connector
```

The browser will warn about the TLS certificate name/issuer — expected for local testing; click
through (Advanced → proceed) to reach the sign-in page.

> **The web UI is served over HTTP/1.1.** The proxy ingress deliberately does not advertise the
> `h2` ALPN, so browsers negotiate HTTP/1.1 (the web bridge is HTTP/1.1-only). This is transparent
> to users — just noted so the lack of HTTP/2 isn't mistaken for a fault.

## Smoke test

`scripts/smoke.sh` (run automatically by `up.sh`) asserts, within a bounded timeout:

1. the control-plane rollout is ready and `GET /healthz` returns `200`;
2. the relay registered with the proxy (`relay tunnel registered` in the server log);
3. the connector obtained credentials (`credentials written` in the connector log).

On failure it prints pod status and recent logs and exits non-zero.

## Limitations (by design, for local testing)

- **Ephemeral state.** The control plane uses an in-memory backend; restarting the server
  invalidates issued certs and forces the relay/connector to rejoin (Kubernetes restarts them).
  Setting `secrets.encryptionKey` stabilizes encryption only — it does not make storage durable.
- **distroless images have no shell.** Use `kubectl logs` and probes (the smoke test does), and
  `kubectl debug` ephemeral containers for ad-hoc inspection.
- **Architecture.** Images build for the local Docker architecture (amd64/arm64) so they match the
  kind node; cross-arch builds are out of scope.
- **Web UI is HTTP/1.1.** The proxy serves the browser web app over HTTP/1.1 only (it does not offer
  the `h2` ALPN). Functionally complete for the admin console; HTTP/2 is simply not negotiated.
