---
type: "README"
title: "Code Review Feedback"
description: "The container/kind integration tooling is wellstructured, selfcontained under deploy/, and — unusually for infra work — was validated live endtoend (build → kind up → smoke"
resource: "container-kind-integration/code_review_feedback_2026_06_29_09_03_22.md"
tags:
  - "container"
  - "kind"
  - "integration"
  - "code"
  - "review"
  - "feedback"
timestamp: "2026-06-30T22:30:32Z"
---
# Code Review Feedback

> [!summary]
> - Hardened pod security throughout: runAsNonRoot + numeric UID, readOnlyRootFilesystem, allowPrivilegeEscalation: false, dropped capabilities, seccomp RuntimeDefault, and an emptyDir + fsGroup for...

## Summary

The container/kind integration tooling is well-structured, self-contained under `deploy/`, and — unusually
for infra work — was validated live end-to-end (build → kind up → smoke pass → idempotent re-run →
clean teardown), which caught and fixed a real nonroot-UID defect before review. No BLOCKING issues.
All findings are SUGGESTION/NIT hardening items, mostly around override consistency and a few
intentional local-testing tradeoffs that are worth making explicit. Static checks pass:
`helm lint`/`helm template` clean, `shellcheck -x` clean, no Rust source changed.

**All findings (3 SUGGESTION, 4 NIT) have been resolved** and re-verified live (rebuild → kind up →
smoke pass → clean teardown). Resolution summary:
- Dockerfile: builder digest-pinned (multi-arch index) and a `BUILDARCH != TARGETARCH` guard now
  fails cross-arch builds fast with a clear message.
- Overrides: `kind/cluster.yaml` no longer hardcodes the cluster name (the `--name` flag is the sole
  source); `lib.sh`/cluster.yaml document that the NodePort host mapping assumes the default
  `PROXY_PORT`.
- Dev secrets: a prominent "LOCAL TESTING ONLY" banner in `values.yaml`, plus a runtime warning in
  `NOTES.txt` whenever the default join token is in use.
- Readiness: the server readiness probe now uses `tcpSocket` on the proxy port (a real "serving"
  signal); `/healthz` is retained for liveness.
- Debug surface: the debug port was removed from the Service; probes use the pod IP and health
  port-forward now targets the pod (`smoke.sh`/`NOTES.txt`/`README` updated).
- Connector default app: changed to the real built-in role (`grafana:app`) with an "illustrative"
  note in `values.yaml`.

## Findings

### deploy/docker/Dockerfile

- [x] [SUGGESTION] Cross-architecture build is a silent footgun.
  - Why: the build uses the native `musl-gcc` (from `musl-tools`, which only targets the builder's
    own arch). It works because `build-images.sh` builds for the local platform. But if anyone runs
    `docker build --platform linux/amd64` on an arm64 host (or vice-versa), `TARGETARCH` selects a
    foreign musl triple while `musl-gcc` still targets the native arch, producing a confusing C
    link failure rather than a clear "cross builds unsupported" message.
  - Fix: either fail fast when `BUILDPLATFORM != TARGETPLATFORM` with an explicit message, or install
    a cross musl toolchain. At minimum, add a comment in the Dockerfile stating native-arch only
    (the README already notes this; the Dockerfile should too).
  - References: Requirement 4

- [x] [NIT] Builder base image is tag-pinned, not digest-pinned.
  - Why: `rust:1.96-bookworm` can change underneath you, hurting reproducibility (Requirement 4 values
    "trustworthy"/consistent images).
  - Fix: optionally pin `rust:1.96-bookworm@sha256:...` for fully reproducible builds.

### deploy/scripts/lib.sh + deploy/kind/cluster.yaml + deploy/scripts/up.sh

- [x] [SUGGESTION] Overridable vars can desync from hardcoded chart/kind values.
  - Why: `CLUSTER_NAME` is overridable in `lib.sh`, but `kind/cluster.yaml` hardcodes
    `name: pathwarden-dev` (up.sh passes `--name "$CLUSTER_NAME"`, which then diverges from the
    config's name). Similarly `PROXY_PORT` is overridable and forced via `--set server.proxyPort`,
    but the kind `extraPortMappings` hostPort `8443` and nodePort `30443` are fixed, so a non-default
    `PROXY_PORT` breaks NodePort host access.
  - Fix: document that `CLUSTER_NAME`/`PROXY_PORT` overrides are best-effort (NodePort host mapping
    assumes defaults), or drop the unused override knobs to avoid implying they fully reconfigure the
    environment.
  - References: Requirement 5, 8

### deploy/helm/pathwarden/values.yaml + templates/secret.yaml

- [x] [SUGGESTION] Default credentials are shipped in the chart.
  - Why: `secrets.joinToken: "dev-token"` and `secrets.webAdminPassword: "admin-dev-password"` are
    committed defaults so `helm install` is zero-setup (intended, Requirement 7.4). The risk is a
    naive `helm install` of this chart against a non-local cluster inheriting a known join token and
    admin password.
  - Fix: this is acceptable for the stated local-testing scope and is documented in README/values
    comments. If extra safety is wanted, gate non-default use behind an explicit
    `--set acknowledgeDevSecrets=true` or leave `joinToken` empty by default and have `up.sh` inject
    a generated one. Optional.
  - References: Requirement 7.1, 7.4

### deploy/helm/pathwarden/templates/server-deployment.yaml

- [x] [NIT] `/healthz` is a shallow readiness signal.
  - Why: the debug `/healthz` returns 200 once the debug service is up and no registered health check
    fails; it does not strictly prove the proxy/auth ALPN paths are serving. The readiness/liveness
    probes therefore gate on a weaker signal than "fully ready".
  - Fix: acceptable — `smoke.sh` compensates by asserting real function (relay registration requires
    proxy+auth working). No change needed unless the app later exposes a deeper check. (No Rust
    changes in scope.)
  - References: Requirement 9.1

### deploy/helm/pathwarden/templates/server-service.yaml

- [x] [NIT] Debug port (3434) is exposed via the Service.
  - Why: the debug endpoint (metrics, log-level) is conventionally localhost-only. The readiness
    probe uses the pod IP directly and does not need the Service port; the Service port exists only
    for `kubectl port-forward` health convenience, slightly widening the in-cluster surface.
  - Fix: optional — it is ClusterIP-only and this is a local test env. Could drop the debug Service
    port and port-forward to the pod instead if minimizing surface is preferred.

### deploy/helm/pathwarden/values.yaml (connector.apps)

- [x] [NIT] Default connector app references a possibly-absent role.
  - Why: `connector.apps: ["grafana:reader"]` impersonates role `reader`, which may not exist in a
    fresh cluster. The connector logs a per-app warning and skips it; the bot credential (what
    `smoke.sh` checks via "credentials written") is issued regardless, so this is harmless.
  - Fix: optional — use a role known to exist, or note in values that the default app is illustrative.

## Positive observations

- One shared `builder` stage compiles the workspace once for all three images; final images are tiny
  (server 29.3 MB, relay 16.8 MB, connector 13.5 MB), nonroot, single-binary, shell-less — exactly
  the distroless-static intent (Requirements 1–4).
- The SNI/dial-host/public-addr alignment — the single most likely misconfiguration — is computed
  once in `_helpers.tpl` (`pathwarden.proxyHost`) and reused everywhere, with a clear comment.
- Secrets are delivered via one Secret referenced through `secretKeyRef`; no secret value appears
  literally in any pod spec (Requirement 7.1). `values.schema.json` enforces non-empty critical
  secrets.
- Hardened pod security throughout: `runAsNonRoot` + numeric UID, `readOnlyRootFilesystem`,
  `allowPrivilegeEscalation: false`, dropped capabilities, seccomp RuntimeDefault, and an `emptyDir`
  + `fsGroup` for the connector's writable creds dir.
- The proxy-on-8443 decision cleanly sidesteps the privileged-port problem under nonroot without
  granting `NET_BIND_SERVICE`.
- Scripts are robust: shared `lib.sh`, `require_tools` fail-fast, `set -euo pipefail`, idempotent
  create/clean guards, and `smoke.sh` dumps pod status + logs on failure with bounded retries.
- The work was verified against a live kind cluster (health 200, relay registered, connector
  credentialed, idempotent re-run, clean teardown), and the nonroot named-user defect was found and
  fixed during that verification — strong evidence the tooling actually works, not just renders.