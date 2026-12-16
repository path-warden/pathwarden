<!-- doc: reference -->
# Release notes

Release notes are published with each [GitHub release](https://github.com/path-warden/pathwarden/releases). This page explains how to read one before upgrading, and what the release process guarantees.

## Read these before upgrading

**Whether the step is MAJOR.** A MAJOR step is a migration, not an upgrade. The automatic path refuses it: `pathwardctl upgrade check` reports a major boundary and declines rather than attempting it. Follow the release notes for that version.

**What moved in the backend.** A Helm rollback is **not** a restore and does not undo a backend migration. If a release migrates the backend, the way back is a restore of the backend together with the escrowed sealing key.

**Whether clients must move.** The private PKI uses ML-DSA-87. A client that does not support the server's signature algorithm fails at the handshake rather than negotiating something weaker, so a client upgrade can be mandatory rather than optional.

**Which chart versions correspond.** Chart versions advance independently of the product version and of each other. Select each chart's own `version`, not `appVersion` and not a container tag.

**Whether artifacts were actually published.** A Git tag alone does not mean a chart or image exists for it. Check the [package list for your release](../../RELEASING.md#install-a-published-version).

## What a release includes

Signed native binaries for Linux on amd64 and arm64, container images, and OCI Helm charts in the `ghcr.io/path-warden` namespace.

Releases carry detached ES256 signatures. The archive digest is recorded as a label on the corresponding container image, so an archive you downloaded can be cross-checked against the image you deployed.

Agent artifacts must be **registered** before a version can be advertised, so an advertised target always points at something installable and signed.

## What release notes do not change

A release note describing a capability as improved does not change its [status label](../introduction/capability-status.md). Preview stays Preview until the limitation it names is gone, and the capability status page is where that is recorded.

Similarly, no release has included an external security audit. The [threat model](../identity-governance-and-security/security/threat-model.md) remains a self-assessment.

## Version policy

[Versioning and skew](versioning-and-skew.md) is the authoritative policy: what MAJOR, MINOR and PATCH mean per surface, the supported skew window between components, how downgrades are refused, and what is enforced rather than merely documented.

Read it once rather than inferring the policy from a release note.

## Related

- [Upgrades](../installation/operations/upgrades.md) — the upgrade procedure, including the recording-writer drain.
- [Versioning and skew](versioning-and-skew.md) — the policy.
- [Supply chain](../identity-governance-and-security/security/supply-chain.md) — what to verify before installing.
- [Backup and restore](../installation/operations/backup-and-restore.md) — the way back from a backend change.
