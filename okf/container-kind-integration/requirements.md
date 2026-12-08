---
type: "Concept"
title: "Requirements Document"
description: "Pathwarden currently builds as a Cargo workspace producing native binaries that are run directly (see test/e2e.sh, which boots pathwardserver and relay as local processes). There i"
resource: "container-kind-integration/requirements.md"
tags:
  - "container"
  - "kind"
  - "integration"
  - "requirements"
  - "document"
  - "introduction"
timestamp: "2026-06-30T22:30:32Z"
---
# Requirements Document

> [!summary]
> This feature delivers reproducible container images for the three deployable components and a scripted, Helm-configured Kubernetes-in-Docker (kind) integration environment that stands the whole...

## Introduction

Pathwarden currently builds as a Cargo workspace producing native binaries that are run
directly (see `test/e2e.sh`, which boots `pathward-server` and `relay` as local processes).
There is no container packaging and no orchestrated local environment: exercising a realistic
multi-node topology (control plane + relay + connector) requires manually starting processes,
wiring ports, and passing join tokens by hand.

This feature delivers **reproducible container images** for the three deployable components and a
**scripted, Helm-configured Kubernetes-in-Docker (kind) integration environment** that stands the
whole cluster up, wires identity/join flow automatically, validates it, and tears it down — with
single-command start, stop, and cleanup.

Scope is **local integration testing**, not production deployment. The goal is a fast, repeatable
loop a developer (or CI) can run to validate the full proxy/auth ↔ relay ↔ connector topology in a
Kubernetes setting.

### Deployable components (confirmed from the codebase)

- **`pathward-server`** — single binary running Proxy (single ALPN-routed TLS port, default `:443`),
  Auth, and Debug (`:3434`) under a supervisor. Configured entirely via `PATHWARD_*` env vars.
- **`relay`** (`pw-relay-bin`) — joins outbound through the proxy with a join token, opens a reverse
  tunnel, advertises an app, heartbeats inventory. Configured via CLI flags / `PATHWARD_JOIN_TOKEN`.
- **`connector`** (`pw-connector-bin`) — joins as a workload identity, writes short-lived credentials
  to a directory, renews on an interval. Configured via CLI flags / `PATHWARD_JOIN_TOKEN`.

### Out of scope

- Production-grade Helm chart (HA, autoscaling, TLS ingress controllers, cloud load balancers).
- Publishing images to a remote registry (images are built locally and loaded into kind).
- Persistent/HA storage backends; the integration env uses an ephemeral backend.
- Changes to application/runtime Rust logic beyond what is strictly needed to run in a container
  (e.g. listening on `0.0.0.0`, reading config that already exists).

## Requirements

### Requirement 1 — Container image for the control plane

**User Story:** As a developer, I want a container image for `pathward-server`, so that the proxy,
auth, and debug services can run as a single pod in Kubernetes.

#### Acceptance Criteria

1. WHEN the control-plane image is built THEN the build SHALL compile `pathward-server` from the
   workspace and produce an image whose entrypoint runs the `pathward-server` binary.
2. WHEN the image is built THEN the build SHALL use a multi-stage Dockerfile that compiles a
   statically linked binary and copies only that binary into a minimal distroless-static final stage
   (no shell, no package manager).
3. WHEN the final image is assembled THEN it SHALL run as a non-root user.
4. IF the binary requires no C toolchain at runtime (the stack uses `ring`/`rustls`) THEN the final
   image SHALL contain no glibc/musl shared-library dependencies that are absent from
   distroless-static (i.e. the binary SHALL be statically linked).
5. WHEN the container starts THEN the server SHALL bind its proxy/auth/debug listeners to addresses
   reachable from other pods (i.e. `0.0.0.0`, not `127.0.0.1`), configurable via env.

### Requirement 2 — Container image for the relay

**User Story:** As a developer, I want a container image for the `relay`, so that a relay agent can
run as a pod and join the control plane.

#### Acceptance Criteria

1. WHEN the relay image is built THEN the build SHALL compile the `relay` binary (`pw-relay-bin`) and
   set it as the image entrypoint.
2. WHEN the relay image is built THEN it SHALL use the same multi-stage static + distroless-static,
   non-root pattern as the control-plane image.
3. WHEN the relay container starts THEN it SHALL accept its proxy address, SNI, join token, node
   name, and app target via environment variables and/or arguments supplied by the deployment.

### Requirement 3 — Container image for the connector

**User Story:** As a developer, I want a container image for the `connector`, so that a workload
identity agent can run as a pod and obtain renewable credentials.

#### Acceptance Criteria

1. WHEN the connector image is built THEN the build SHALL compile the `connector` binary
   (`pw-connector-bin`) and set it as the image entrypoint.
2. WHEN the connector image is built THEN it SHALL use the same multi-stage static + distroless-static,
   non-root pattern as the other images.
3. WHEN the connector container starts THEN it SHALL accept its proxy address, join token, bot name,
   destination directory, and app specs via environment variables and/or arguments supplied by the
   deployment.
4. WHEN the connector writes credentials THEN the destination directory SHALL be a writable path that
   does not require root and does not depend on a writable image filesystem (e.g. an emptyDir
   volume).

### Requirement 4 — Shared, efficient image build

**User Story:** As a developer, I want the three images to build efficiently and consistently, so
that rebuilds are fast and the images stay small and trustworthy.

#### Acceptance Criteria

1. WHEN the images are built THEN the build SHALL produce three distinct, tagged images for
   `pathward-server`, `relay`, and `connector`.
2. WHEN more than one image is built in sequence THEN the build SHALL share the Rust dependency/build
   cache across the components (e.g. a shared builder stage or layer caching) rather than recompiling
   all workspace dependencies once per image.
3. WHEN an image is built THEN the resulting final image SHALL contain only the single target binary
   and the minimal runtime base (no source, no build tooling, no other workspace binaries).
4. WHEN images are built THEN a single script or documented command SHALL build all three with a
   shared, overridable version/tag.

### Requirement 5 — kind cluster definition

**User Story:** As a developer, I want a declarative kind cluster definition, so that the local
Kubernetes environment is reproducible.

#### Acceptance Criteria

1. WHEN the environment is started THEN it SHALL create a kind cluster from a checked-in cluster
   configuration file with a fixed, project-specific cluster name.
2. WHEN the kind cluster is created THEN the locally built component images SHALL be loaded into the
   cluster nodes (e.g. via `kind load docker-image`) so pods can use them with
   `imagePullPolicy: Never` (no remote registry required).
3. IF the cluster with the project name already exists WHEN the environment is started THEN the
   startup SHALL reuse or recreate it deterministically rather than failing ambiguously.

### Requirement 6 — Helm chart deploying the topology

**User Story:** As a developer, I want a Helm chart that deploys the control plane, relay, and
connector, so that the whole topology is configured declaratively in one place.

#### Acceptance Criteria

1. WHEN the chart is installed THEN it SHALL deploy the `pathward-server` control plane as a workload
   with a Service exposing the single proxy TLS port in-cluster, and a Service (or port) for the
   debug/health endpoint.
2. WHEN the chart is installed THEN it SHALL deploy at least one `relay` and at least one `connector`
   workload configured to reach the control plane via its in-cluster Service DNS name.
3. WHEN the chart is installed THEN all `PATHWARD_*` configuration of the control plane (cluster name,
   listen addresses, join token, join roles, pathways settings, admin-UI flag, web-admin
   credentials, RBAC enforcement, encryption key) SHALL be settable through Helm values.
4. WHEN the chart is installed THEN relay and connector configuration (node/bot name, app name/URI,
   app specs, renew interval, replica count) SHALL be settable through Helm values.
5. IF a value is not overridden THEN the chart SHALL apply a working default suitable for local
   integration testing.
6. WHEN the chart is rendered THEN it SHALL pass `helm lint` and `helm template` without errors.

### Requirement 7 — Automated identity / join-token flow

**User Story:** As a developer, I want the join token and other secrets wired automatically between
components, so that relay and connector can join the control plane without manual token copying.

#### Acceptance Criteria

1. WHEN the chart is installed THEN the join token, encryption key, and web-admin password SHALL be
   delivered to pods via Kubernetes Secrets, not as plaintext literals embedded in pod specs.
2. WHEN the control plane, relay, and connector start THEN they SHALL all consume the same join token
   from the shared Secret so the relay and connector successfully join.
3. WHEN the join roles are configured THEN they SHALL include the roles required by the relay and
   connector to join and operate (e.g. `node`, `app`, `bot`).
4. IF a secret value is not explicitly provided in values THEN the chart SHALL still install with a
   default development value (acceptable because scope is local testing) and SHALL NOT require the
   user to pre-create secrets manually.

### Requirement 8 — Lifecycle scripts (up / down / clean)

**User Story:** As a developer, I want single-command scripts to start, stop, and clean up the
environment, so that the test loop is fast and I don't leave orphaned resources.

#### Acceptance Criteria

1. WHEN the developer runs the start script THEN it SHALL (a) build the images, (b) create the kind
   cluster, (c) load the images, and (d) install/upgrade the Helm release — and report success or the
   failing step.
2. WHEN the developer runs the stop script THEN it SHALL stop/uninstall the workloads (Helm release)
   while optionally leaving the kind cluster intact for a fast restart.
3. WHEN the developer runs the cleanup script THEN it SHALL delete the kind cluster and remove any
   resources the environment created, leaving no orphaned cluster or release.
4. WHEN any lifecycle script is run a second time THEN it SHALL be idempotent (re-running start
   converges to a running environment; re-running cleanup on an already-clean system succeeds without
   error).
5. IF a required tool (`docker`, `kind`, `kubectl`, `helm`) is missing WHEN a script runs THEN the
   script SHALL fail fast with a clear message naming the missing tool.
6. WHEN a script encounters an error in a step THEN it SHALL exit non-zero and not silently continue.

### Requirement 9 — Deployment readiness and smoke validation

**User Story:** As a developer, I want the environment to verify itself, so that I know the topology
is actually working and not just scheduled.

#### Acceptance Criteria

1. WHEN the control-plane pod is running THEN it SHALL expose a readiness/liveness signal derived from
   its health endpoint so Kubernetes reports it healthy only when serving.
2. WHEN the environment has started THEN a validation step (script and/or test) SHALL confirm that:
   the control-plane health endpoint returns healthy, the relay has registered with the proxy, and
   the connector has obtained credentials.
3. IF any validation check fails within a bounded timeout THEN the validation step SHALL exit
   non-zero and surface the relevant pod logs or status for diagnosis.
4. WHEN relay/connector pods start before the control plane is ready THEN they SHALL recover
   (restart/retry) and eventually join once the control plane is healthy, rather than remaining
   permanently failed.

### Requirement 10 — Documentation and discoverability

**User Story:** As a developer, I want the container/integration tooling documented, so that another
team member can use it without reading the source.

#### Acceptance Criteria

1. WHEN the feature is delivered THEN a README in the integration tooling directory SHALL document
   prerequisites, the build/up/down/clean commands, the key Helm values, and how to view logs and
   reach the admin UI/health endpoints.
2. WHEN the integration env exposes endpoints for local access THEN the documentation SHALL state how
   to reach them (e.g. `kubectl port-forward`) and any default credentials used for local testing.