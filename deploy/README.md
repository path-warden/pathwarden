# pathwarden — containers & local kind integration environment

This directory packages the pathwarden deployables as container images — the three production
components (`pathward-server`, `relay`, `connector`) plus two test aids (`pathward-mock` and
`pathwardctl`) — and provides a scripted, Helm-configured
[kind](https://kind.sigs.k8s.io/) (Kubernetes-in-Docker) environment for local integration testing
of the full control-plane ↔ relay ↔ connector topology, including the end-to-end mock traffic path.

> Scope is **local integration testing**, not production. The control plane uses an in-memory backend
> (state is lost on restart), images are built locally and loaded into kind (no registry), and the
> default secrets are throwaway development values.

## Layout

```
deploy/
  docker/Dockerfile          multi-stage, static-musl → distroless/static, 5 targets
                             (pathward-server, relay, connector, mock, ctl)
  kind/cluster.yaml          single-node kind cluster definition
  helm/pathwarden/           Helm chart (control plane + relay + connector + optional
                             mock responder/initiator + optional role-setup Job)
  scripts/                   build-images.sh, up.sh, down.sh, clean.sh, smoke.sh,
                             mock-e2e.sh, lint-chart.sh, lib.sh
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
| control plane (`pathward-server`) | Deployment + Service `pathwarden-server` | proxy `:8443`, debug/health `:3434` (auth `:3025` published only when `roleSetup.enabled`) |
| relay | Deployment `pathwarden-relay` | joins outbound, opens a reverse tunnel, advertises an app |
| connector | Deployment `pathwarden-connector` (gated on `connector.enabled`) | joins as a workload identity, writes renewable creds to an emptyDir; optionally hosts `--forward` listeners + a Service |
| mock responder *(optional)* | Deployment + Service `pathwarden-mock-responder` | plain-TCP echo behind the relay (`mock.responder.enabled`) |
| mock initiator *(optional)* | Deployment `pathwarden-mock-initiator` | drives sustained plain-TCP traffic at a connector forward (`mock.initiator.enabled`) |
| role-setup Job *(optional)* | PVC + Job `pathwarden-role-setup` | `pathwardctl role create` against the auth API using a bootstrap admin cert (`roleSetup.enabled`) |

The core components share one join token (delivered via a Kubernetes Secret), so the relay and
connector join the control plane automatically. The mock and role-setup components are disabled by
default and exist for the integration harness (`scripts/mock-e2e.sh`).

## Configuration

Every daemon reads its settings from a **YAML config file**: the chart renders a ConfigMap per
component (`server`, `relay`, `connector`, `mock-responder`, `mock-initiator`) from the Helm values,
mounts it read-only at `/etc/pathwarden`, and passes `--config /etc/pathwarden/<svc>.yaml`. A
`checksum/config` pod annotation rolls the workload when its config changes. **Secrets never go in a
ConfigMap** — the join token (and, for the server, the encryption key and web-admin password) stay in
the Kubernetes Secret and are injected via env (`PATHWARD_*`). For `pathward-server` the config file
carries the core networking/identity (`pw_config::Root`); secrets and operational toggles remain env,
which the config loader ignores when they are not `Root` fields, so they coexist with `--config`. See
[`examples/config/`](../examples/config/) for reference files for every service.

Everything is parameterized through Helm values (`helm/pathwarden/values.yaml`). The most useful
knobs:

| Value | Default | Purpose |
|---|---|---|
| `image.prefix` / `image.tag` | `pathwarden` / `dev` | image references (must match what was built/loaded) |
| `secrets.joinToken` | `dev-token` | shared join token (server validates; relay/connector use); empty → reuse existing Secret's value |
| `secrets.encryptionKey` | `""` | empty → a stable random CA key is **generated** into the Secret on first install and **preserved on upgrade**; set explicitly to pin a key |
| `secrets.webAdminPassword` | `admin-dev-password` | local web-admin login password; empty → reuse existing Secret's value |
| `cluster.joinRoles` | `node,app,proxy,bot,pathway-user` | roles granted to joiners |
| `cluster.impersonateRoles` | `""` | roles a bot on the dev token may impersonate (`PATHWARD_JOIN_IMPERSONATE_ROLES`); set e.g. `app` so a connector can mint app certs / forward |
| `server.proxyPort` | `8443` | non-privileged proxy port (nonroot cannot bind <1024) |
| `server.service.type` | `ClusterIP` | set `NodePort` to expose the proxy on the kind node (host `localhost:8443`) |
| `server.adminUiEnabled` | `true` | serve the admin web console on the proxy ingress |
| `server.rbacEnforceApp` | `false` | gate app-cert issuance on RBAC (`PATHWARD_RBAC_ENFORCE_APP`) |
| `server.pathways.*` | enabled / `mock` / no-tunnel | Pathways orchestrator settings |
| `relay.*` | `relay-1` / `echo` / ... | relay node name and advertised app (point `appUri` at a mock responder for the traffic e2e) |
| `connector.enabled` | `true` | deploy the connector at all (disable to stage a production-like rollout) |
| `connector.*` | `bot-1` / `["grafana:app"]` / `1800` | connector bot name, apps, renew interval |
| `connector.forwards` | `[]` | local-forward listeners (`[{app, port}]`); each binds `0.0.0.0:<port>` and is published via a Service so other pods reach it as `<release>-connector:<port>`. The referenced app must also be in `connector.apps` |
| `mock.responder.*` / `mock.initiator.*` | disabled | plain-TCP echo responder (behind the relay) and traffic initiator (in front of a connector forward) for the integration harness |
| `roleSetup.*` | disabled | **DEV/TEST ONLY** — write a bootstrap admin cert to a PVC, publish the auth port, and run a `pathwardctl role create` Job to verify the CLI configuration workflow |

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

## Mock traffic end-to-end (`scripts/mock-e2e.sh`)

`scripts/mock-e2e.sh` exercises the **full data path** — a service in front of a connector, through
the cluster, to a service behind a relay — using the `pathward-mock` binary and connector forward
mode, with production-like RBAC (`PATHWARD_RBAC_ENFORCE_APP=true`). It stands up two independent
stacks in namespace `pathwarden-mock`, one per cluster-role configuration workflow:

- **Set 1 (release `pw`)** — the access role is created via the **admin API** (browser login + CSRF +
  the console's role endpoint).
- **Set 2 (release `pw2`)** — the access role is created via the **command-line tool**: the in-chart
  `roleSetup` Job runs `pathwardctl role create` with a bootstrap admin cert from a shared PVC
  (`kubectl wait --for=condition=complete` gates on it, since `helm --wait` does not block on
  non-hook Jobs).

Each stack proves the same flow:

```
mock-initiator ──plain TCP──▶ connector (forward listener :9100)
     └▶ proxy-app TLS ▶ proxy ▶ relay tunnel ▶ relay upstream (app)
          └▶ mock-responder :9000 (echoes) ──▶ … ──▶ back to the initiator
```

Both are staged like a production rollout: control plane + relay-side service first, then the access
role is created **in the cluster**, then the connector (which impersonates that role to mint its app
cert — `cluster.impersonateRoles`) and the initiator. Without the role no app cert is issued, so the
role genuinely gates access. The script asserts traffic flowed by reading the mock health endpoints
(responder `conns_accepted >= 1`, initiator `round_trips_ok >= MIN_ROUND_TRIPS`, default 5) over
per-set port-forwards. Run it with `deploy/scripts/mock-e2e.sh [--no-build]`; tear down with
`deploy/scripts/clean.sh`.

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
