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
- [REQ-004] Publish both operator charts as OCI packages in GHCR with the corresponding published image defaults. Preserve chart versions independently of the application version; exclude integration fixtures.
- [REQ-005] Implementation and local verification do not authorize creating the tag, publishing packages, or changing production settings. Document the setup, publication order and verification boundary.

## Success Metrics

A new version can be selected without editing workflow triggers. Each supported platform has seven verified archive members, each runtime image version covers both platforms, and renders of the two published charts select the corresponding image indexes.

## Risks

Mutable tags, an untrusted signing job, or repackaging different binaries could disconnect an installation from its reviewed source. Partial publication must not replace conflicting release content.

## Assumptions

Repository owners administer tag rules, signing approval and GitHub Packages permissions. Live publication is not a local acceptance test.

## Related Requirements

- OKF-M0WGN0HK9J43
- OKF-S6BQCE09D07J

