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
- D4 (REQ-003/004/005): Publish only `pathwarden-cluster`, `pathwarden-kube-agent` and `pathwarden-connector` to OCI GHCR under `charts/`. Carry the connector index digest from the same image publisher as server and relay; fail on a missing digest. Stamp the corresponding image digest into each package's defaults and example, render the archive, preserve deterministic retries and refuse conflicting versions. The new chart starts at `0.1.0`; its `appVersion` tracks the workspace. Ship on a future approved tag, not by replacing `0.1.2`.
- D5 (REQ-006): One standalone release runs one connector in one cluster. Configure the proxy address/SNI, bot name, existing token Secret and native CA ConfigMap (each with key selection), and private storage once. Supply a nonempty `apps` list; each entry has a unique registered app name, impersonation roles, unique unprivileged TCP listener port, and nonempty same-namespace consumer pod match labels. Generate the app/forward pairs, one multi-port ClusterIP Service with uniquely named ports, and one NetworkPolicy ingress rule per app pairing its selector with only its port. The cluster resolves each registered name to its serving relay; do not configure relay IPs in the connector. Reject duplicate names or ports and missing required inputs. No arbitrary arguments, inline token/CA or external traffic exposure.
- D6 (REQ-006): Run the released nonroot connector as a single-replica Recreate Deployment without an API token or RBAC. Mount only the public CA and the private credential directory, inject the token by Secret key reference, use a retained dedicated PVC or an existing claim, and bind the forward to `0.0.0.0`. A working NetworkPolicy implementation and controlled consumer labels are installation prerequisites; other additive policies may widen access. Setup does not create cluster-side roles or issue credentials.
- D7 (REQ-007): Document a consumer-owned sidecar patch using the same released image, scoped inputs and a loopback forward. It has no connector Service, shares no credential mount with the consumer, and requires one private identity directory per connector instance. An independent Helm install never injects or patches a consumer.
- D8 (REQ-004/006/007): Package, push and pull through an isolated OCI registry. Install the archive in a disposable policy-enforcing cluster with two distinct TCP receivers registered on different relays. Through the same connector, verify a distinct response on each authorized port, deny cross-port access for a consumer selected for only one app, and deny both ports for an unselected pod while positive paths remain healthy. Check that one-app values render and that empty app lists, duplicate names/ports and empty selectors are rejected. Verify the consumer-owned loopback sidecar and the digest-bound release render separately. No production publication.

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

