# pathwarden — containers and local Kubernetes integration

This directory packages the three production components (`pathward-server`, `relay`, `connector`)
plus the `pathward-mock` and `pathwardctl` test tools. The public integration harness creates an
isolated k3d cluster by default, installs the Helm chart in staged phases, sends one correlated HTTP
request through the connector → proxy → relay path, records the target observation, collects
redacted evidence, and tears the cluster down.

> Scope is local integration testing, not production. State is ephemeral, images are imported
> directly into the selected provider, and every run uses immutable run-scoped image tags, secrets,
> kubeconfig, cluster name, and artifacts.

## Layout

```
deploy/
  docker/Dockerfile          multi-stage static-musl → distroless build, five runtime targets
  k3d/cluster.yaml           pinned single-node k3s configuration (default)
  kind/cluster.yaml          pinned compatibility-provider configuration
  helm/pathwarden/           strict chart for server, relay, connector, sidecars, and role setup
  scripts/integration.sh     public setup/run/collect/teardown/measure interface
  scripts/federation-e2e.sh  separate two-control-plane federation scenario
  scripts/tests/             provider, Helm, lifecycle, redaction, and measurement tests
```

## Prerequisites

- Docker with a running daemon
- k3d `v5.9.0` for the default provider, or kind `v0.31.0` for compatibility measurements
- kubectl `v1.36.4`
- Helm `v3.19.0`
- `curl`, `jq`, `openssl`, `python3`, and `gzip`

The harness verifies pinned provider, kubectl, and Helm versions before cluster creation.

## Quick start

```bash
# Clean build → cluster → staged convergence → baseline → collection → teardown:
deploy/scripts/integration.sh all

# Keep the ready environment across commands:
deploy/scripts/integration.sh setup
deploy/scripts/integration.sh run baseline
deploy/scripts/integration.sh collect
deploy/scripts/integration.sh teardown

# Reuse already-built images for setup:
deploy/scripts/integration.sh setup --no-build

# Retain a failed/full-run cluster for inspection:
deploy/scripts/integration.sh all --keep

# Three complete runs and median metrics for either provider:
deploy/scripts/integration.sh measure --provider k3d --runs 3
deploy/scripts/integration.sh measure --provider kind --runs 3
```

Every operation is bounded by `PW_IT_TIMEOUT_SECONDS` (default `300`). Artifacts are written to
`target/pathwarden-integration/<run-id>/`; `result.json` is the stable machine-readable result.

## What gets deployed

| Component | Workload | Notes |
|---|---|---|
| control plane (`pathward-server`) | Deployment + Service `pathwarden-server` | proxy `:8443`, debug/health `:3434` (auth `:3025` only when role setup is enabled) |
| relay | Deployment `pathwarden-relay` | joins outbound, opens a reverse tunnel, advertises an app |
| target recorder *(optional)* | `target-recorder` sidecar in the relay Pod | loopback-only correlated HTTP target; control endpoint is probe/port-forward only |
| connector | Deployment `pathwarden-connector` (gated on `connector.enabled`) | writes renewable credentials and owns local forward listeners |
| traffic generator *(optional)* | `traffic-generator` sidecar in the connector Pod | waits for the loopback forward and makes one correlated HTTP attempt |
| role-setup Job *(optional)* | PVC + Job `pathwarden-role-setup` | creates the integration access role with `pathwardctl` |

The target and generator do not have separate Deployments, ConfigMaps, or Services. Data traffic
uses Pod loopback; only the connector and relay own network paths.

## Configuration

The server, relay, and connector read YAML config from chart-rendered ConfigMaps mounted read-only at
`/etc/pathwarden`. A `checksum/config` annotation rolls a workload when its configuration changes.
The connector also carries the integration correlation annotation, so a new baseline correlation
rolls only that Pod. Secrets stay in the Kubernetes Secret and are injected through `PATHWARD_*`
environment variables. The mock sidecars receive bounded, nonsecret traffic parameters as arguments.
See [`examples/config/`](../examples/config/) for daemon configuration examples.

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
| `server.service.type` | `ClusterIP` | use port-forwarding for local access |
| `server.adminUiEnabled` | `true` | serve the admin web console on the proxy ingress |
| `server.rbacEnforceApp` | `false` | gate app-certificate issuance on RBAC |
| `server.pathways.*` | enabled / `mock` / no-tunnel | Pathways orchestrator settings |
| `relay.*` | `relay-1` / `echo` / ... | relay identity and advertised upstream |
| `connector.enabled` | `true` | gate the connector Deployment for staged convergence |
| `connector.forwards` | `[]` | local forward listeners; the integration generator uses the first over Pod loopback |
| `mock.responder.*` | disabled | target-recorder sidecar port, probe port, and resources |
| `mock.initiator.*` | disabled | correlation, body, bounded timeouts, probe port, and resources |
| `roleSetup.*` | disabled | development-only in-cluster access-role creation |

The harness additionally accepts `PW_IT_PROVIDER`, `PW_IT_RUN_ID`, `PW_IT_ARTIFACT_ROOT`,
`PW_IT_TIMEOUT_SECONDS`, `PW_IT_LOG_LIMIT_BYTES`, and the image/namespace overrides in `scripts/lib.sh`.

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

## Integration lifecycle and evidence

`integration.sh setup` creates or validates a run-scoped cluster, writes a private kubeconfig, imports
the five runtime images, and converges two Helm phases. Phase one starts the control plane, relay,
target recorder, and role-setup Job. Phase two starts the connector and warm-up generator. Readiness
is condition-based; fixed sleeps are used only as polling intervals.

`integration.sh run baseline` rolls the connector with a fresh correlation, then asserts:

1. generator terminal status, HTTP status, target header, correlation, and body digest;
2. target method, path, selected headers, body length/digest, and observation count exactly one;
3. relay registration plus connector credential and forward readiness.

`integration.sh collect` records Helm status, redacted rendered values/manifests, workload inventory,
events, descriptions, current/previous container logs, traffic observations, and tool/image versions.
Every capture has a byte bound; `truncation.txt` names truncated artifacts. Known secret values,
base64 forms, bearer credentials, and secret-bearing fields are centrally redacted.

`integration.sh measure` runs the same lifecycle repeatedly. `measurements-<provider>.json` contains
raw samples and medians for cluster-create-to-ready time, scenario duration, incremental provider
container memory sampled every 500 ms, and compressed runtime image sizes.

The separate `federation-e2e.sh` uses the same private provider adapter and isolated kubeconfig for
the two-control-plane trust/tunnel scenario. It deletes clusters it creates unless `--keep` is set.

## Limitations (by design, for local testing)

- **Ephemeral state.** The control plane uses an in-memory backend; restarting the server
  invalidates issued certs and forces the relay/connector to rejoin (Kubernetes restarts them).
  Setting `secrets.encryptionKey` stabilizes encryption only — it does not make storage durable.
- **distroless images have no shell.** Use harness artifacts, `kubectl logs`, probes, and
  `kubectl debug` ephemeral containers for ad-hoc inspection.
- **Architecture.** Images build for the local Docker architecture (amd64/arm64) so they match the
  selected provider node; cross-architecture builds are out of scope.
- **Web UI is HTTP/1.1.** The proxy serves the browser web app over HTTP/1.1 only (it does not offer
  the `h2` ALPN). Functionally complete for the admin console; HTTP/2 is simply not negotiated.
