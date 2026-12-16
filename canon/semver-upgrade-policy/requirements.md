---
schema_version: 1
id: OKF-N28S78XR39KB
type: requirement
---

# Requirements Document

## Problem

Phase 3 gameplan item 19 of the internal v1.0.0 gameplan: **semver + upgrade-policy doc, exercised across a
real version bump**. PathWarden's auto-upgrade subsystem (`crates/upgrade`, `crates/adminops/
upgrades.rs`, the `pathwardctl upgrade` commands) currently treats versions as **opaque strings**:
`should_upgrade` fires on any difference, `set_target_version` accepts any value, and
`interpret_target` will report a *downgrade* as an available upgrade. There is also no published
statement of what a version number *means* for the software — which changes force a major bump, how
far an agent may lag the cluster, or whether downgrades are ever allowed.

For a security product whose wedge is transparency and auditability, an unstated version contract is
a liability: operators cannot reason about upgrade safety, and a fat-fingered `set-version` could
push agents backward across an incompatible boundary. This spec closes the gap in two halves: a
**published versioning & upgrade-policy document**, and a **semver-aware upgrade policy in code** that
enforces it, proven by tests that exercise a real version bump.

**Scope decision:** PathWarden versions are plain `MAJOR.MINOR.PATCH`, so this introduces **no new
third-party dependency** — a small hand-rolled parser (consistent with the codebase's existing
no-regex, minimal-dependency posture) is used rather than adding the `semver` crate. Pre-release and
build-metadata suffixes are out of scope for v1.0 (documented, not silently dropped).

## Requirements

### Requirement 1 — Published versioning & upgrade-policy document

#### User Story: As an operator, I want a published versioning and upgrade-policy document, so that I can reason about which upgrades are safe and how far my agents may lag the cluster.

#### Acceptance Criteria

[REQ-251] `docs/reference/versioning-and-skew.md` SHALL state that PathWarden follows Semantic Versioning.
[REQ-252] `docs/reference/versioning-and-skew.md` SHALL define what a MAJOR, MINOR, and PATCH change means for each versioned surface (the SSH/tunnel wire protocol, the certificate identity OID arc, the configuration schema, the persisted cluster state, and the CLI/admin API).
[REQ-253] `docs/reference/versioning-and-skew.md` SHALL state the supported version skew (how far an agent's version may trail the cluster's advertised target).
[REQ-254] `docs/reference/versioning-and-skew.md` SHALL state that downgrades are not supported by the auto-upgrade path.
[REQ-255] `docs/reference/versioning-and-skew.md` SHALL describe how the signed auto-upgrade subsystem enforces the policy, cross-referencing the release/signing process.
[REQ-256] `docs/README.md` SHALL link to `docs/reference/versioning-and-skew.md` such that the link is covered by the existing docs drift-check test.

### Requirement 2 — Semver-aware upgrade decision

#### User Story: As an agent (relay/connector), I want the upgrade decision to understand semantic versions, so that I only ever move forward to a compatible target and never downgrade or jump an incompatible boundary silently.

#### Acceptance Criteria

[REQ-257] WHEN a well-formed current version is compared against a well-formed target of the same MAJOR whose (MINOR, PATCH) is greater THEN the decision SHALL report an available upgrade.
[REQ-258] IF the current and target versions are equal THEN the decision SHALL report up-to-date with no upgrade.
[REQ-259] IF the target version is strictly lower than the current version THEN the decision SHALL NOT report an available upgrade.
[REQ-260] IF the target version's MAJOR differs from the current version's MAJOR THEN the decision SHALL return a distinct gated major-boundary result rather than a silent in-band upgrade.
[REQ-261] IF either version string is not valid `MAJOR.MINOR.PATCH` semver THEN the decision SHALL refuse to report an upgrade, surfacing the malformed input rather than defaulting to "upgrade".

### Requirement 3 — Admin door rejects malformed target versions

#### User Story: As a cluster administrator, I want the admin door that advertises a target version to reject malformed versions, so that a typo cannot poison every agent's upgrade check.

#### Acceptance Criteria

[REQ-262] WHEN an administrator advertises a well-formed `MAJOR.MINOR.PATCH` target version via the admin API / `pathwardctl upgrade set-version` THEN the cluster SHALL persist it.
[REQ-263] IF the advertised target version is not valid semver THEN the cluster SHALL reject the request with a bad-parameter error without persisting it.
[REQ-264] WHEN a persisted target version is later fetched by an agent THEN the agent decision SHALL apply the Requirement 2 policy against it.

### Requirement 4 — Version bump exercised in tests

#### User Story: As a maintainer, I want the upgrade subsystem exercised across a real version bump in tests, so that the policy is proven to discriminate and cannot silently regress.

#### Acceptance Criteria

[REQ-265] The test suite SHALL exercise a real version bump through the decision path covering a forward MINOR/PATCH upgrade, an equal version, a refused downgrade, a gated MAJOR crossing, and a refused malformed version.
[REQ-266] The test suite SHALL assert that the product's declared version constant is valid `MAJOR.MINOR.PATCH` semver.
[REQ-267] The admin-door tests SHALL assert that a malformed target version is rejected and a well-formed one is accepted and round-trips.

### Requirement 5 — Quality bar preserved

#### User Story: As a maintainer, I want this work to hold the project's quality bar, so that it ships without weakening the existing gates.

#### Acceptance Criteria

[REQ-268] The change SHALL keep `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, and `scripts/check-no-panic.sh` all passing.
[REQ-269] New code SHALL contain no `unwrap`/`expect`/`panic!` outside `#[cfg(test)]` and no new third-party dependency for semver handling.

## Success Metrics

TODO

## Risks

TODO

## Assumptions

TODO

