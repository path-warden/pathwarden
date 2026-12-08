---
type: "Documentation Page"
title: "Implementation Plan"
description: "Tasks are ordered so each builds on the previous: images first (the only artifacts pods consume), then the kind cluster, then the Helm chart bottomup (helpers → secret → worklo"
resource: "container-kind-integration/tasks.md"
tags:
  - "container"
  - "kind"
  - "integration"
  - "tasks"
  - "implementation"
  - "plan"
timestamp: "2026-06-30T22:30:32Z"
---
# Implementation Plan

> [!summary]
> Tasks are ordered so each builds on the previous: images first (the only artifacts pods consume), then the kind cluster, then the Helm chart bottom-up (helpers → secret → workloads), then the...

Tasks are ordered so each builds on the previous: images first (the only artifacts pods consume),
then the kind cluster, then the Helm chart bottom-up (helpers → secret → workloads), then the
lifecycle scripts that tie it together, then validation and docs. All paths are under `deploy/`.

- [x] 1. Container build foundation (Dockerfile, context hygiene, build script)
  - Create the multi-stage build that compiles all three binaries once and emits three minimal images.
  - References: Requirement 1, 2, 3, 4
  - [x] 1.1 Write `deploy/docker/Dockerfile` with one `builder` stage (rust:1.96-bookworm, `musl-tools`, `TARGETARCH`→musl-triple mapping, `rustup target add`, BuildKit cache mounts, single `cargo build --release --target <triple> -p pathward-server -p pw-relay-bin -p pw-connector-bin`) and three `distroless/static-debian12:nonroot` final stages (`server`, `relay`, `connector`), each copying its one binary, `USER nonroot`, correct `ENTRYPOINT`. (R1.1-1.4, R2.1-2.2, R3.1-3.2, R4.3)
  - [x] 1.2 Write `deploy/docker/.dockerignore` excluding `target/`, `.git/`, `specs/`, `deploy/`, and other non-build context. (R4.2)
  - [x] 1.3 Write `deploy/scripts/lib.sh` (sourced by all scripts): `set -euo pipefail` opt-in helper, `require_tools`, `log`/`die`, and overridable config vars (`CLUSTER_NAME`, `IMAGE_PREFIX`, `IMAGE_TAG`, `NAMESPACE`, `RELEASE`, `PROXY_PORT`). (R8.5, R8.6)
  - [x] 1.4 Write `deploy/scripts/build-images.sh` that builds the three images via `docker build --target {server,relay,connector}` with shared tag/prefix from `lib.sh`, enabling BuildKit. (R4.1, R4.4)

- [x] 2. kind cluster definition
  - References: Requirement 5
  - [x] 2.1 Write `deploy/kind/cluster.yaml`: `name: pathwarden-dev`, single control-plane node, `extraPortMappings` mapping host `8443` → nodePort `30443` for optional host access. (R5.1, R5.2)

- [x] 3. Helm chart scaffold and configuration surface
  - References: Requirement 6, 7
  - [x] 3.1 Write `deploy/helm/pathwarden/Chart.yaml` (`apiVersion: v2`, `name: pathwarden`, `type: application`, dev version/appVersion). (R6.1)
  - [x] 3.2 Write `deploy/helm/pathwarden/values.yaml` with the full schema from the design (`image`, `cluster`, `secrets`, `server`, `relay`, `connector`) and working local-test defaults. (R6.3, R6.4, R6.5, R7.4)
  - [x] 3.3 Write `deploy/helm/pathwarden/values.schema.json` validating types/required fields so `helm lint` enforces the values contract. (R6.6)
  - [x] 3.4 Write `deploy/helm/pathwarden/templates/_helpers.tpl` with name/fullname/labels helpers and `pathwarden.proxyHost` (= `<release>-server`) reused everywhere SNI/dial-host/public-addr must align. (R6.1, design §2.3)

- [x] 4. Secret template (identity/secret delivery)
  - References: Requirement 7
  - [x] 4.1 Write `deploy/helm/pathwarden/templates/secret.yaml` rendering one `Secret` with `join-token`, `encryption-key`, `web-admin-password` from `.Values.secrets` (dev defaults). (R7.1, R7.4)

- [x] 5. Control-plane workload (server Deployment + Service)
  - References: Requirement 1, 6, 9
  - [x] 5.1 Write `deploy/helm/pathwarden/templates/server-deployment.yaml`: image `<prefix>/pathward-server:<tag>`, `imagePullPolicy: Never`, all `PATHWARD_*` env from values (listeners on `0.0.0.0`, `PATHWARD_DEBUG_LISTEN_ADDR=0.0.0.0:3434`, public addr = `proxyHost:proxyPort`, join roles, admin-UI flag, web-admin user, RBAC flag, pathways family), secret-backed env via `secretKeyRef`. (R1.1, R1.5, R6.3, R7.1, R7.2, R7.3)
  - [x] 5.2 Add `readinessProbe` + `livenessProbe` (`httpGet /healthz` on `3434`) and hardened `securityContext` (`runAsNonRoot`, `readOnlyRootFilesystem`, `allowPrivilegeEscalation: false`, drop all caps) to the server Deployment. (R1.3, R9.1)
  - [x] 5.3 Write `deploy/helm/pathwarden/templates/server-service.yaml`: Service `<release>-server` exposing `proxyPort` (8443) and `3434`, type `ClusterIP` by default with optional `NodePort` (nodePort `30443`). (R6.1)

- [x] 6. Relay workload
  - References: Requirement 2, 6, 7, 9
  - [x] 6.1 Write `deploy/helm/pathwarden/templates/relay-deployment.yaml`: image `<prefix>/relay:<tag>`, `imagePullPolicy: Never`, args `--proxy-addr {{ proxyHost }}:{{ proxyPort }} --proxy-sni {{ proxyHost }} --node-name --app-name --app-uri`, `PATHWARD_JOIN_TOKEN` via `secretKeyRef`, `relay.replicas`, nonroot + RO-rootfs securityContext. (R2.1, R2.3, R6.2, R6.4, R7.2)

- [x] 7. Connector workload
  - References: Requirement 3, 6, 7, 9
  - [x] 7.1 Write `deploy/helm/pathwarden/templates/connector-deployment.yaml`: image `<prefix>/connector:<tag>`, `imagePullPolicy: Never`, args `--proxy-addr {{ proxyHost }}:{{ proxyPort }} --bot-name --dest-dir /var/run/pathwarden --renew-secs` + repeated `--app` from `connector.apps`, `PATHWARD_JOIN_TOKEN` via `secretKeyRef`, `connector.replicas`, nonroot + RO-rootfs. (R3.1, R3.3, R6.2, R6.4, R7.2)
  - [x] 7.2 Add an `emptyDir` volume mounted at `connector.destDir` (`/var/run/pathwarden`) so credentials are writable under nonroot + `readOnlyRootFilesystem`. (R3.4)

- [x] 8. Post-install notes and chart static validation
  - References: Requirement 6, 10
  - [x] 8.1 Write `deploy/helm/pathwarden/templates/NOTES.txt` printing port-forward commands, the admin UI URL, and the default local credentials after install. (R10.2)
  - [x] 8.2 Add a validation script/target (e.g. `deploy/scripts/lint-chart.sh`) running `helm lint` and `helm template` (default values + a NodePort override) and asserting both succeed. (R6.6)

- [x] 9. Lifecycle scripts (up / down / clean)
  - References: Requirement 5, 8
  - [x] 9.1 Write `deploy/scripts/up.sh`: preflight tools → build images (skip with `--no-build`) → create kind cluster if absent (guarded by `kind get clusters`) → `kind load docker-image` the three images → `helm upgrade --install` into `$NAMESPACE` → `kubectl rollout status` → invoke `smoke.sh`; print reach instructions. (R5.2, R5.3, R8.1, R8.4)
  - [x] 9.2 Write `deploy/scripts/down.sh`: `helm uninstall` the release (leave the cluster), idempotent when already uninstalled. (R8.2, R8.4)
  - [x] 9.3 Write `deploy/scripts/clean.sh`: `kind delete cluster --name $CLUSTER_NAME`, idempotent when the cluster is absent. (R8.3, R8.4)

- [x] 10. Smoke validation script
  - References: Requirement 9
  - [x] 10.1 Write `deploy/scripts/smoke.sh`: bounded-timeout checks — (a) `kubectl rollout status` server; (b) assert control-plane health (port-forward `/healthz`==200 or pod Ready); (c) `kubectl logs` shows `relay tunnel registered`; (d) connector logs show `credentials written`; on any failure dump `kubectl get pods` + recent logs and exit non-zero. (R9.2, R9.3)
  - [x] 10.2 Verify recovery from startup ordering: ensure relay/connector specs rely on default restart behavior (no blocking init that would prevent rejoin) and document/assert the crash-loop→rejoin path in `smoke.sh` retries. (R9.4)

- [x] 11. Documentation and final end-to-end verification
  - References: Requirement 8, 9, 10
  - [x] 11.1 Write `deploy/README.md`: prerequisites, `build-images.sh`/`up.sh`/`down.sh`/`clean.sh` usage, key Helm values, how to view logs and reach the admin UI/health endpoints (port-forward), and the documented limitations (ephemeral state, no shell). (R10.1, R10.2)
  - [x] 11.2 Run the full loop locally if tooling is available (`up.sh` → `smoke.sh` passes → re-run `up.sh` to prove idempotency → `clean.sh` twice), and run `lint-chart.sh`; fix any defects surfaced. (R8.4, R9.2)