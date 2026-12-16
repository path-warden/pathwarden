<!-- doc: reference -->
# Supply chain

How Pathwarden's artifacts are built, signed and pinned, and what you can verify before installing anything.

## What is published

Signed native binaries for Linux on amd64 and arm64, container images, and OCI Helm charts in the `ghcr.io/path-warden` namespace.

A Git tag alone does **not** mean an artifact was published for it. Check the [package list for your release](../../../RELEASING.md#install-a-published-version) rather than inferring from the tag.

## Pinning, end to end

Several layers pin by digest rather than by name, and each closes a different substitution:

**Build inputs are digest-pinned.** The source-build image references its Rust base by digest with the toolchain fixed, so an upstream retag cannot change what a build produces.

**The release image is runtime-only.** It extracts a verified native archive into the build context — no source checkout and no compiler are involved. Its base is supplied as a digest build argument with no default, so a build cannot silently fall back to a floating base.

**The archive digest travels with the image.** It is recorded as an OCI label alongside the source and revision, which lets you cross-check an archive you downloaded against the image you deployed.

**Chart schemas reject floating tags.** They accept a digest reference, or a tag beginning with a digit. `:latest` and `:dev` are refused, because a floating tag makes the deployed revision unknowable.

**CI actions are pinned by commit.** Every `uses:` in the documentation workflow is pinned to a commit with a version comment, and the mdBook binary is verified by SHA-256 against a pinned version.

## Signing

Releases carry detached ES256 signatures, produced by the same signing format the cluster's upgrade machinery uses. `pathwardctl release` signs and verifies an artifact offline, which is how the release build publishes tamper-evident binaries.

Agent auto-upgrade reuses that format: an artifact must be registered before a version can be advertised, so an advertised target always points at something installable and signed.

## What to verify before installing

1. **The archive signature**, against the release's published digest.
2. **The image digest** matches the archive digest label, if you deploy both.
3. **The chart version** — its own `version`, not `appVersion` and not a container tag. Chart versions advance independently.
4. **No `image.ref` override** on a published chart, so the packaged digest is used.

For a source build, `--locked` is what makes the dependency set the one that was tested. Cross-architecture image builds are refused rather than silently emulated.

## Known limits

**Agent auto-upgrade is Preview.** The signing and version machinery ships; the apply loop on the host is still being completed. See [Capability status](../../introduction/capability-status.md).

**No external audit.** The supply-chain measures above are build and release controls, not a third-party assessment of them.

**Dependency vetting is automated, not exhaustive.** `cargo audit` configuration lives in the repository, and a clean advisory run is evidence about known advisories only.

**Verification is your step.** Publishing signed artifacts does not verify them for you. An unverified download is an unverified download regardless of how it was produced.

## Related

- [Install binaries](../../installation/install-binaries.md) — obtaining and verifying a release.
- [Upgrades](../../installation/operations/upgrades.md) — registering an artifact before advertising a version.
- [Security practices](security-practices.md) — the properties enforced in the build.
- [Versioning and skew](../../reference/versioning-and-skew.md) — which versions may run together.
