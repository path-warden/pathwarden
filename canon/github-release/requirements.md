---
schema_version: 1
id: OKF-KA31DGFQCGBS
type: requirement
---

# GitHub release distribution

## Problem

Operators need matching native clients, workload images and installable Helm packages from the public source revision. GitHub Actions is the selected provider for the follow-on to `OKF-M0WGN0HK9J43` and `OKF-S6BQCE09D07J`.

## Requirements

- [REQ-001] A pushed release version tag SHALL determine the version published by the pipeline. `0.1.0` is an example, not a trigger restriction. For each such release compile and distribute the seven binaries for both Linux/amd64 and Linux/arm64. Preserve the CI gate, locked build, CycloneDX SBOM, ES256 signatures, verification and release manifest.
- [REQ-002] Production signing SHALL use a protected GitHub environment on hosted runners; neither the private key nor a rehearsal release may be published.
- [REQ-003] After binary publication, the pipeline SHALL use those binary assets, not another source build, to publish Linux/amd64 and Linux/arm64 Wolfi-based server, relay and connector images in GHCR. Select the latest Chainguard Wolfi base at release time.
- [REQ-004] Publish `pathwarden-cluster`, `pathwarden-kube-agent` and `pathwarden-connector` as OCI charts under `ghcr.io/path-warden/charts/`, each defaulting to its corresponding published multi-architecture image index digest. Version charts independently of the application; exclude integration fixtures.
- [REQ-005] Implementation and local verification do not authorize creating the tag, publishing packages, or changing production settings. Document the setup, publication order and verification boundary.
- [REQ-006] One standalone connector SHALL provide access to one or more named TCP applications registered on one or more relays in the same cluster, using a private durable identity and a ClusterIP endpoint with a distinct port per application. Require an existing scoped bot Secret, a provisioned native CA and an explicit consumer ingress policy for each port. Do not accept a token value, create a bot grant or modify another workload.
- [REQ-007] Document the same connector image as a loopback-only sidecar owned by the consumer. Provide installation and verification instructions for both patterns.

## Success Metrics

A new version can be selected without editing workflow triggers. Each supported platform has seven verified archive members, each runtime image version covers both platforms, and all three packaged charts render the corresponding image indexes. Install the connector chart pulled from OCI. Prove one connector can reach two distinct receivers registered on different relays; a pod authorized for only one port cannot reach the other, and an unselected pod cannot reach either.

## Risks

Mutable tags, an untrusted signing job, or repackaging different binaries could disconnect an installation from its reviewed source. Partial publication must not replace conflicting release content.

## Assumptions

Repository owners administer tag rules, signing approval and GitHub Packages permissions. Live publication is not a local acceptance test.

## Related Requirements

- OKF-M0WGN0HK9J43
- OKF-S6BQCE09D07J

