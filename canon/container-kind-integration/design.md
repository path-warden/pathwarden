---
schema_version: 1
id: OKF-D3KDAZTA28WK
type: design
---

# Design Document

## Context

This feature packages the three deployable pathwarden components as container images and provides a
scripted, Helm-configured **kind** (Kubernetes-in-Docker) environment for local integration testing
of the full control-plane ↔ relay ↔ connector topology.

Nothing about the Rust application logic changes. The components are already fully configurable
through env vars and CLI flags (verified in `bins/pathward-server/src/main.rs`,
`bins/relay/src/main.rs`, `bins/connector/src/main.rs`); this work is **packaging + orchestration +
tooling** only. The one server-side behavior relied on — and which must be configured correctly — is
that listeners default as follows and are env-overridable:

| Listener | Default | Notes |
|---|---|---|
| proxy | `0.0.0.0:443` | single ALPN-routed TLS ingress (`PATHWARD_PROXY_LISTEN_ADDR`) |
| auth  | `0.0.0.0:3025` | pod-internal; proxy bridges to it via `pathward-auth` ALPN |
| debug | `127.0.0.1:3434` | **loopback by default** — must be set to `0.0.0.0:3434` for an HTTP readiness probe (`PATHWARD_DEBUG_LISTEN_ADDR`) |

All deliverables live under a new top-level **`deploy/`** directory, keeping container/orchestration
artifacts separate from the Rust workspace and the existing `scripts/` (CI) and `test/` (e2e) dirs:

```
deploy/
  docker/
    Dockerfile            # one multi-stage file, three final targets (shared builder stage)
    .dockerignore
  kind/
    cluster.yaml          # kind cluster definition
  helm/
    pathwarden/
      Chart.yaml
      values.yaml
      values.schema.json  # validates values (helm lint)
      templates/
        _helpers.tpl
        secret.yaml
        server-deployment.yaml
        server-service.yaml
        relay-deployment.yaml
        connector-deployment.yaml
        NOTES.txt
  scripts/
    lib.sh                # shared: preflight tool checks, logging, config vars
    build-images.sh       # R1-R4
    up.sh                 # R8.1
    down.sh               # R8.2
    clean.sh              # R8.3
    smoke.sh              # R9.2
  README.md               # R10
```

## User Need

Pathwarden currently builds as a Cargo workspace producing native binaries that are run directly
(see `test/e2e.sh`, which boots `pathward-server` and `relay` as local processes). There is no
container packaging and no orchestrated local environment: exercising a realistic multi-node
topology (control plane + relay + connector) requires manually starting processes, wiring ports, and
passing join tokens by hand. Developers (and CI) need reproducible container images for the three
deployable components plus a scripted, Helm-configured kind environment that stands the whole
cluster up, wires identity/join flow automatically, validates it, and tears it down — with
single-command start, stop, and cleanup — so the full proxy/auth ↔ relay ↔ connector topology can be
exercised quickly and repeatably in a Kubernetes setting.

## Design

### Architecture — build and deploy flow

```mermaid
flowchart TD
    subgraph Build["deploy/scripts/build-images.sh (R1-R4)"]
      W[Cargo workspace] --> B[builder stage:<br/>cargo build --release<br/>--target *-musl<br/>-p server -p relay -p connector]
      B --> IS[server image<br/>distroless/static:nonroot]
      B --> IR[relay image]
      B --> IC[connector image]
    end
    subgraph Up["deploy/scripts/up.sh (R5-R8)"]
      IS & IR & IC --> KL[kind load docker-image]
      KC[kind/cluster.yaml] --> CC[create kind cluster<br/>'pathwarden-dev']
      KL --> CC
      HV[helm/pathwarden + values] --> HI[helm upgrade --install]
      CC --> HI
    end
    HI --> SM[smoke.sh: health + relay registered + connector creds]
```

### Architecture — in-cluster topology

```mermaid
flowchart LR
    subgraph ns["namespace: pathwarden"]
      SEC[(Secret:<br/>join-token,<br/>encryption-key,<br/>web-admin-password)]
      subgraph srvpod["Deployment: server"]
        SRV["pathward-server<br/>proxy :8443 (0.0.0.0)<br/>auth :3025 (pod-internal)<br/>debug :3434 (0.0.0.0)"]
      end
      SVC[["Service: <release>-server<br/>:8443 (proxy)  :3434 (debug)"]]
      RLY["Deployment: relay<br/>dials <release>-server:8443"]
      CON["Deployment: connector<br/>dials <release>-server:8443<br/>creds -> emptyDir"]
      SEC -. env .-> SRV
      SEC -. env .-> RLY
      SEC -. env .-> CON
      SRV --- SVC
      RLY -->|mTLS join + reverse tunnel| SVC
      CON -->|mTLS join + renew| SVC
    end
    DEV[developer]-. kubectl port-forward .-> SVC
```

### Identity / naming alignment (critical)

The proxy presents a CA-issued TLS server cert whose identity is
`host_of(PATHWARD_PROXY_PUBLIC_ADDR)` (see `env_effective_root` / the proxy cert issuance in
`main.rs`). The relay validates the server cert against the **SNI** it presents, and the authclient
bootstrap derives SNI from the host portion of `--proxy-addr`. Therefore one hostname must be used
consistently as the proxy public host, the relay/connector dial host, and the relay SNI. The
in-cluster Service short name is used, computed once by `_helpers.tpl`:

- `PATHWARD_PROXY_PUBLIC_ADDR = <release>-server:8443` (server)
- relay `--proxy-addr <release>-server:8443  --proxy-sni <release>-server`
- connector `--proxy-addr <release>-server:8443`

Because the same DNS short name resolves inside the namespace, no SAN/SNI mismatch occurs.

### Port choice — avoiding the privileged-port problem

distroless `:nonroot` runs as uid 65532, which cannot bind ports < 1024 without
`NET_BIND_SERVICE`. Rather than grant a capability, the proxy listens on **`8443`** inside the
container (`PATHWARD_PROXY_LISTEN_ADDR=0.0.0.0:8443`) and the Service exposes `8443` directly. All
clients dial `8443`, so there is no privileged bind and no added capability (value-overridable; a
NodePort + kind `extraPortMappings` path is offered for host-browser access).

### Components and interfaces

**Dockerfile (`deploy/docker/Dockerfile`)** — a single multi-stage, BuildKit Dockerfile with one
shared builder stage and three thin final stages, selected at build time with
`docker build --target <server|relay|connector>`:

```dockerfile
# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM rust:1.96-bookworm AS builder
ARG TARGETARCH
RUN apt-get update && apt-get install -y --no-install-recommends musl-tools \
 && rm -rf /var/lib/apt/lists/*
# Map Docker's TARGETARCH -> Rust musl triple so images match the kind node arch
# (amd64 -> x86_64-unknown-linux-musl, arm64 -> aarch64-unknown-linux-musl).
RUN case "$TARGETARCH" in \
      amd64) echo x86_64-unknown-linux-musl  > /triple ;; \
      arm64) echo aarch64-unknown-linux-musl > /triple ;; \
      *) echo "unsupported TARGETARCH=$TARGETARCH" >&2; exit 1 ;; \
    esac
RUN rustup target add "$(cat /triple)"
WORKDIR /src
COPY . .
# Build all three binaries in one invocation so workspace deps compile once (R4.2).
# BuildKit cache mounts keep the registry/git/target caches warm across rebuilds.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    TRIPLE="$(cat /triple)" \
    CC_$(cat /triple | tr 'a-z-' 'A-Z_')=musl-gcc \
    cargo build --release --target "$TRIPLE" \
      -p pathward-server -p pw-relay-bin -p pw-connector-bin \
 && mkdir -p /out \
 && cp target/"$TRIPLE"/release/{pathward-server,relay,connector} /out/

FROM gcr.io/distroless/static-debian12:nonroot AS server
COPY --from=builder /out/pathward-server /usr/local/bin/pathward-server
USER nonroot
ENTRYPOINT ["/usr/local/bin/pathward-server"]

FROM gcr.io/distroless/static-debian12:nonroot AS relay
COPY --from=builder /out/relay /usr/local/bin/relay
USER nonroot
ENTRYPOINT ["/usr/local/bin/relay"]

FROM gcr.io/distroless/static-debian12:nonroot AS connector
COPY --from=builder /out/connector /usr/local/bin/connector
USER nonroot
ENTRYPOINT ["/usr/local/bin/connector"]
```

One builder, three targets compiles workspace dependencies exactly once; each final image contains
only its single static binary on `distroless/static` (no shell, no libc). `ring`/`rustls` (the
mandated crypto stack) compile cleanly for the musl target with `musl-tools` providing `musl-gcc`, so
no glibc is linked. `--mount=type=cache` gives fast incremental rebuilds without baking caches into
layers. A `.dockerignore` excludes `target/`, `specs/`, `.git/`, and `deploy/` from the build context.

**Helm chart (`deploy/helm/pathwarden`)**:

- `Chart.yaml` — `apiVersion: v2`, `name: pathwarden`, `type: application`, dev `version`/
  `appVersion`.
- `_helpers.tpl` — name/fullname/labels helpers and the canonical proxy host
  (`pathwarden.proxyHost` = `<release>-server`) reused by server env, relay, and connector so the
  identity/naming alignment is computed in exactly one place.
- `secret.yaml` — a single `Secret` holding `join-token`, `encryption-key`, and
  `web-admin-password`, populated from values with working dev defaults. Consumed via
  `secretKeyRef` env in all three workloads.
- `server-deployment.yaml` — `pathward-server` Deployment (1 replica). Env from values + secret:
  `PATHWARD_CLUSTER_NAME`, `PATHWARD_PROXY_LISTEN_ADDR=0.0.0.0:{{ .Values.server.proxyPort }}`,
  `PATHWARD_AUTH_LISTEN_ADDR=0.0.0.0:3025`, `PATHWARD_DEBUG_LISTEN_ADDR=0.0.0.0:3434`,
  `PATHWARD_PROXY_PUBLIC_ADDR={{ proxyHost }}:{{ proxyPort }}`,
  `PATHWARD_JOIN_TOKEN`/`PATHWARD_ENCRYPTION_KEY`/`PATHWARD_WEB_ADMIN_PASSWORD` (secretKeyRef),
  `PATHWARD_JOIN_ROLES`, `PATHWARD_WEB_ADMIN_USER`, `PATHWARD_PROXY_ADMIN_UI_ENABLED`,
  `PATHWARD_RBAC_ENFORCE_APP`, and the `PATHWARD_PATHWAYS_*` family. `imagePullPolicy: Never`.
  `readinessProbe`/`livenessProbe`: `httpGet /healthz` on port `3434`. `securityContext`:
  `runAsNonRoot: true`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`,
  drop all capabilities.
- `server-service.yaml` — `ClusterIP` (default) Service `<release>-server` exposing `proxyPort`
  (8443) and `3434`. Type overridable to `NodePort` for host access.
- `relay-deployment.yaml` — `relay` Deployment (`relay.replicas`, default 1). Args/env:
  `--proxy-addr {{ proxyHost }}:{{ proxyPort }}`, `--proxy-sni {{ proxyHost }}`,
  `--node-name`, `--app-name`, `--app-uri`, `PATHWARD_JOIN_TOKEN` (secretKeyRef). nonroot, RO rootfs.
- `connector-deployment.yaml` — `connector` Deployment (`connector.replicas`, default 1). Args/env:
  `--proxy-addr {{ proxyHost }}:{{ proxyPort }}`, `--bot-name`, `--dest-dir /var/run/pathwarden`,
  repeated `--app`, `--renew-secs`, `PATHWARD_JOIN_TOKEN` (secretKeyRef). An **`emptyDir`** mounted
  at `/var/run/pathwarden` provides a writable creds dir compatible with `readOnlyRootFilesystem`
  and nonroot.
- `NOTES.txt` — prints port-forward commands and the admin URL/credentials after install.
- `values.schema.json` — JSON Schema so `helm lint` validates types/required fields.

**kind cluster (`deploy/kind/cluster.yaml`)**:

```yaml
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
name: pathwarden-dev
nodes:
  - role: control-plane
    # Optional host access to the proxy when Service type is NodePort:
    extraPortMappings:
      - containerPort: 30443   # nodePort for the proxy
        hostPort: 8443
        protocol: TCP
```

Single control-plane node is sufficient for integration testing. Images are made available with
`kind load docker-image --name pathwarden-dev <img>`, so pods use `imagePullPolicy: Never` with no
registry.

**Lifecycle scripts (`deploy/scripts/`)**: all scripts `source lib.sh` and use `set -euo pipefail`.
`lib.sh` provides `require_tools docker kind kubectl helm` (fail fast naming any missing tool);
config vars overridable via env (`CLUSTER_NAME=pathwarden-dev`, `IMAGE_TAG=dev`,
`IMAGE_PREFIX=pathwarden`, `NAMESPACE=pathwarden`, `RELEASE=pathwarden`); and `log`/`die` helpers
where every external command failure propagates a non-zero exit.

| Script | Behavior |
|---|---|
| `build-images.sh` | `docker build --target {server,relay,connector}` → 3 tagged images, shared builder stage; tag overridable |
| `up.sh` | preflight → build (unless `--no-build`) → create cluster if absent → `kind load` images → `helm upgrade --install` → wait for rollout → run `smoke.sh`; prints reach instructions |
| `down.sh` | `helm uninstall` the release (keep cluster for fast restart); idempotent |
| `clean.sh` | `kind delete cluster --name $CLUSTER_NAME`; idempotent (no error if absent) |
| `smoke.sh` | bounded-timeout validation: (1) `kubectl rollout status` server; (2) port-forward debug and assert `/healthz`==200, or assert pod Ready; (3) `kubectl logs` relay/server shows `relay tunnel registered`; (4) `kubectl logs` connector shows `credentials written`. On failure: dump `kubectl get pods` + recent logs, exit non-zero |

`up.sh` re-run is idempotent: cluster creation is guarded by `kind get clusters`, image load is
repeatable, and `helm upgrade --install` converges. Relay/connector that start before the server is
ready simply crash-loop and rejoin once it is healthy — their binaries exit on bootstrap failure and
Kubernetes restarts them.

### Data models

`values.yaml` (defaults shown):

```yaml
image:
  prefix: pathwarden        # <prefix>/pathward-server, /relay, /connector
  tag: dev
  pullPolicy: Never         # images are kind-loaded, not pulled

cluster:
  name: pathwarden          # PATHWARD_CLUSTER_NAME
  joinRoles: "node,app,proxy,bot,pathway-user"

secrets:                    # delivered via a single Secret (dev defaults; override for real use)
  joinToken: "dev-token"
  encryptionKey: ""         # empty => server uses an ephemeral key (warns); set for stable state
  webAdminPassword: "admin-dev-password"

server:
  replicas: 1
  proxyPort: 8443           # non-privileged; Service + clients use this
  service:
    type: ClusterIP         # or NodePort (uses nodePort 30443 + kind extraPortMappings)
    nodePort: 30443
  adminUiEnabled: true      # PATHWARD_PROXY_ADMIN_UI_ENABLED
  webAdminUser: "admin"
  rbacEnforceApp: false
  pathways:
    enabled: true
    defaultBackend: "mock"
    requireTunnel: false
  resources: { requests: { cpu: 100m, memory: 128Mi } }

relay:
  replicas: 1
  nodeName: "relay-1"
  appName: "echo"
  appUri: "tcp://127.0.0.1:9000"
  resources: { requests: { cpu: 50m, memory: 64Mi } }

connector:
  replicas: 1
  botName: "bot-1"
  destDir: "/var/run/pathwarden"
  apps: ["grafana:reader"]  # rendered as repeated --app flags
  renewSecs: 1800
  resources: { requests: { cpu: 50m, memory: 64Mi } }
```

Rendered Secret:

```yaml
apiVersion: v1
kind: Secret
metadata: { name: <release>-secrets }
type: Opaque
stringData:
  join-token: <secrets.joinToken>
  encryption-key: <secrets.encryptionKey>
  web-admin-password: <secrets.webAdminPassword>
```

Workloads reference keys via `valueFrom.secretKeyRef` so no secret value appears literally in a pod
spec. Defaults make `helm install` work with zero manual secret creation.

Env/flag mapping (authoritative, from the binaries):

| Component | Source field | Maps to |
|---|---|---|
| server | `cluster.name` | `PATHWARD_CLUSTER_NAME` |
| server | `server.proxyPort` | `PATHWARD_PROXY_LISTEN_ADDR=0.0.0.0:<port>` + public addr |
| server | (fixed) | `PATHWARD_AUTH_LISTEN_ADDR=0.0.0.0:3025`, `PATHWARD_DEBUG_LISTEN_ADDR=0.0.0.0:3434` |
| server | `secrets.*` | `PATHWARD_JOIN_TOKEN`, `PATHWARD_ENCRYPTION_KEY`, `PATHWARD_WEB_ADMIN_PASSWORD` |
| server | `cluster.joinRoles` | `PATHWARD_JOIN_ROLES` |
| server | `server.pathways.*` | `PATHWARD_PATHWAYS_ENABLED/DEFAULT_BACKEND/REQUIRE_TUNNEL` |
| relay | `relay.*` | `--proxy-addr/--proxy-sni/--node-name/--app-name/--app-uri`, `PATHWARD_JOIN_TOKEN` |
| connector | `connector.*` | `--proxy-addr/--bot-name/--dest-dir/--app.../--renew-secs`, `PATHWARD_JOIN_TOKEN` |

### Error handling

- **Missing tooling** — `require_tools` checks `command -v` for each and exits 1 with the tool name
  before doing any work.
- **Script step failure** — `set -euo pipefail` + explicit exit-code checks on `kind`/`helm`/
  `kubectl`; no step is silently skipped.
- **Idempotency** — cluster create guarded by `kind get clusters | grep`; `clean.sh`/`down.sh`
  tolerate "already absent".
- **Startup ordering** — relay/connector dialing a not-yet-ready proxy exit non-zero on bootstrap
  failure; Kubernetes restarts them (CrashLoopBackoff → recovery) until the server is healthy. The
  server's readiness probe gates the Service endpoint so dependents converge.
- **Smoke failures** — `smoke.sh` waits with a bounded timeout per check; on timeout it prints
  `kubectl get pods -n $NAMESPACE` and the last N lines of the relevant pod logs, then exits
  non-zero.
- **Build failures** — a compile/link error in any binary fails `build-images.sh` non-zero before
  any cluster work.

### Testing strategy

1. Chart static validation — `helm lint deploy/helm/pathwarden` and `helm template` (default values
   and a NodePort override) must render without error; `values.schema.json` rejects malformed
   values.
2. Manifest sanity — `helm template` output piped to `kubectl apply --dry-run=client` (or
   `--dry-run=server` when a cluster exists).
3. Image build verification — `build-images.sh` produces three images; checked via
   `docker image inspect` (entrypoint set, user `nonroot`).
4. End-to-end smoke — `smoke.sh` is the integration test: after `up.sh`, it asserts control-plane
   health, relay registration, and connector credential issuance against the live kind cluster.
5. Lifecycle idempotency — a test re-runs `up.sh` (converges) and `clean.sh` twice (second is a
   no-op success).
6. Existing gates unaffected — no Rust source changes are expected; `scripts/ci.sh`
   (clippy + no-panic + tests) continues to pass.

CI note: chart/manifest/build-config checks run anywhere; the live smoke and lifecycle stages
require a Docker daemon and the ability to create a kind cluster (Docker-in-Docker or a Docker
socket), so they are gated to environments that provide it.

## Constraints

- Scope is **local integration testing**, not production deployment — explicitly out of scope:
  a production-grade Helm chart (HA, autoscaling, TLS ingress controllers, cloud load balancers);
  publishing images to a remote registry (images are built locally and loaded into kind);
  persistent/HA storage backends (the integration env uses an ephemeral backend); and changes to
  application/runtime Rust logic beyond what is strictly needed to run in a container (e.g.
  listening on `0.0.0.0`, reading config that already exists).
- Final images must run as a non-root user, contain no shell/package manager, and be statically
  linked (no glibc/musl shared-library dependencies absent from `distroless-static`).
- Secrets (join token, encryption key, web-admin password) must be delivered via Kubernetes
  Secrets, never as plaintext literals embedded in pod specs, while still allowing `helm install`
  to work with zero manual secret creation via dev defaults.
- The connector's credential destination directory must be writable without root and without a
  writable image filesystem (achieved via an `emptyDir` volume), compatible with
  `readOnlyRootFilesystem: true`.
- Lifecycle scripts must fail fast on missing tooling, exit non-zero (never silently continue) on
  step failure, and be idempotent on repeated runs.
- **[Medium] musl/ring build friction** — the musl cross build needs `musl-tools` and the right
  `CC_<triple>`/target. Mitigation: pin the exact builder image and env in the Dockerfile; verify in
  CI build stage. If musl proves troublesome for a given arch, the fallback is `distroless/cc` with
  a glibc dynamic binary (a one-line base change), noted but not adopted by default.
- **[Medium] Architecture matching (Apple Silicon)** — kind nodes are linux/arm64 on M-series Macs;
  images must match. Mitigation: the Dockerfile maps `TARGETARCH` to the musl triple and builds for
  the local Docker default platform, so images match the node arch automatically.
- **[Low] No shell in distroless** — can't `kubectl exec` for debugging. Mitigation: smoke checks
  use `kubectl logs`/probes (no exec); document `kubectl debug` ephemeral containers for ad-hoc
  inspection.
- **[Low] Ephemeral state on server restart** — CA/state are in-memory; a server restart forces
  rejoin. Acceptable for integration testing; documented. Setting `secrets.encryptionKey` does not
  make the in-memory backend durable — it only stabilizes encryption — so this is a documented
  limitation, not a config fix.
- **[Medium] CI Docker/kind availability** — full smoke requires DinD or a mounted Docker socket and
  kind. Mitigation: split tests so lint/template/build-config checks run everywhere; the live smoke
  is opt-in for capable runners.
- **[Low] Privileged port expectations** — anyone expecting `:443` must use `8443` (or NodePort).
  Mitigation: documented in README and `NOTES.txt`; `proxyPort` is a single override.

## Rationale

1. **One Dockerfile, shared builder, three `--target` final stages** — compiles workspace deps once
   and keeps each image to a single static binary; far cheaper than three independent Dockerfiles.
2. **musl static → `distroless/static:nonroot`** — honors the chosen base, yields tiny images with
   minimal CVE surface and no shell; viable because `ring`/`rustls` build cleanly under musl.
3. **Proxy on `8443`, not `443`** — avoids a privileged bind under the nonroot distroless user with
   no added Linux capability; one value (`server.proxyPort`) flows to the listener, public addr,
   Service, and all clients.
4. **Single canonical proxy host in `_helpers.tpl`** — the SNI/cert-hostname/dial-host must match;
   computing it once eliminates the most likely misconfiguration.
5. **`kind load` + `imagePullPolicy: Never`** — no registry to run or push to; fastest local loop.
6. **Ephemeral `MemoryBackend` accepted** — matches the integration-testing scope; documented that
   server restarts invalidate issued certs and force relay/connector rejoin.
7. **Secrets via one k8s Secret with dev defaults** — satisfies "no plaintext in pod spec" while
   keeping `helm install` zero-setup for local testing.

## Accessibility

TODO

## Style Guidance

TODO

## Open Questions

TODO

## Related Requirements

- OKF-SBRP8748HSTP
