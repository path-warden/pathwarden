---
schema_version: 1
id: OKF-RQYE714FB7HY
type: design
---

# Tag-driven native releases and OCI distribution

## Context

Implement `OKF-KA31DGFQCGBS` with the existing release contract (`OKF-M0WGN0HK9J43`). GitHub is the selected runner, release host and OCI registry. Source is the tagged public snapshot, not a private development branch.

## User Need

Operators should be able to install a tagged version without compiling or finding the matching image separately, and verify binaries against a trusted release key.

## Design

- D1: Validate a pushed SemVer release tag (optional `v`, optional prerelease; no build metadata for OCI tags). Use the exact tag for GitHub, normalized version for image tags. Require matching Cargo workspace version and chart appVersions before signing. No moving image tag. Chart package versions remain independent.
- D2: Run the CI gate and build native Linux/amd64 and Linux/arm64 binaries. Sign the seven expected binaries and verify detached ES256 signatures using the existing release machinery. Limit production key access to the protected signing environment after compilation. Archive binaries, SBOMs, public key and platform manifest together. Publish both archives and checksums on one GitHub Release. Use prerelease status when appropriate.
- D3: A dependent workflow receives the exact tag and archive digests from the binary publisher and downloads those release assets. Verify hashes before consuming them. Resolve `cgr.dev/chainguard/wolfi-base:latest` once to a digest. Build nonroot server, relay and connector runtimes without recompiling. Publish both Linux architectures under each versioned GHCR image index.
- D4: Package only `pathwarden-cluster` and `pathwarden-kube-agent` for OCI GHCR under `charts/`. Stamp packaged defaults with the published server and relay index digests; lint and render before upload. No connector chart or integration fixtures. Keep write permissions scoped to publishing jobs, require protected version tags and operator-approved signing. Document prerequisites, non-overwrite policy and recovery from partial publication.

## Constraints

Do not create or push tags, binary releases, images, or charts while implementing. Local assembly checks do not qualify a GitHub-hosted release or authorize a production rollout.

## Rationale

Native runners exercise the architecture-specific binaries. Hash handoff separates release signing from package writes; image digest defaults bind each chart to its tested multi-platform image.

## Alternatives

An independently triggered release event does not reliably chain from a release created with the workflow token. Rebuilding binaries inside Docker would lose the connection to the signed downloads.

## Accessibility

Release instructions and verification commands are text and do not depend on the Actions UI.

## Style Guidance

Retain conventional GitHub release asset names, OCI image tags and Helm chart versions. No release automation changes user-facing CLI syntax.

## Open Questions

None for implementation. Production provisioning, signing-key custody and authorization to publish remain with the repository owner.

## Related Requirements

- OKF-KA31DGFQCGBS
- OKF-M0WGN0HK9J43

