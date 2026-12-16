---
schema_version: 1
id: OKF-S6BQCE09D07J
type: requirement
---

# Requirements Document

## Problem

Phase 3 #14 of the internal v1.0.0 gameplan: **supply-chain hardening**. PathWarden's wedge is trust, and the buyer is a compliance-driven team that will ask for a dependency-vulnerability policy, a bill of materials, and verifiable, tamper-evident release artifacts before deploying an access proxy. Today the repo has a local CI gate (`scripts/ci.sh`: frontend build, clippy, no-panic, tests) but **no** dependency-advisory scanning, no license/source policy, no SBOM, no reproducible-build procedure, and no signing of its own release binaries.

A first `cargo audit` run surfaces real, current findings that this work must confront honestly rather than paper over:

- **`russh` 0.49.2** — RUSTSEC-2026-0154, unbounded 32-bit allocation (HIGH 7.5). Fix is upgrade to ≥0.60.3.
- **`russh-cryptovec` 0.48.0** — RUSTSEC-2026-0153, unchecked allocation (HIGH 7.5). Fixed by the same upgrade.
- **`rsa` 0.9.10** — RUSTSEC-2023-0071, Marvin timing sidechannel (MEDIUM 5.9). **No upstream fix exists.** Pulled in transitively by `russh`/`russh-keys`/`ssh-key`.
- **`rustls-pemfile` 2.2.0** — RUSTSEC-2025-0134, unmaintained (warning).

The `russh` fix is a major upgrade (0.49 → ≥0.60.3; latest is 0.62.x) of a crate used across ~64 call sites in the transport core (`pw-tunnel`), the SSH service, the proxy, the Pathways host, and `pathway-agent`, with Handler-trait and session API churn. This spec **performs that upgrade** as first-class remediation (the two HIGH advisories must be genuinely fixed, not merely tracked), alongside establishing the policy gate and the release-integrity tooling. Findings with no upstream fix are recorded as **justified, documented exceptions** so CI is green because the residual risk is *owned and documented*, never because it is hidden.

Non-goals (documented, not silently dropped): a hosted CI platform migration (the gate remains `scripts/ci.sh`, runnable locally and from any CI runner); a full third-party build-attestation/SLSA provenance framework (v1.x); key-management/HSM for the release key (v1.x — the release key is file-based for v1.0, mirroring the CA's sealed-key model).

## Requirements

### Requirement 1 — Dependency and license policy gate (`cargo-deny`)

#### User Story: As a maintainer, I want a single declarative policy over advisories, licenses, sources, and duplicate crates, so that a risky dependency change fails CI instead of shipping.

#### Acceptance Criteria

[REQ-213] The repository SHALL contain a `deny.toml` configuring the `advisories`, `licenses`, `bans`, and `sources` checks for `cargo-deny`.
[REQ-214] The `licenses` policy SHALL allow only OSI-approved / permissive licenses appropriate for PathWarden's dependencies and SHALL fail on an unlisted or unknown license.
[REQ-215] The `sources` policy SHALL restrict crate origins to crates.io (and any explicitly listed git source), failing on an unknown registry.
[REQ-216] WHEN `cargo deny check` runs against the committed `deny.toml` THEN it SHALL exit zero, with every advisory that is not remediated present as an explicit, commented exception (REQ-219..221).

### Requirement 2 — Advisory scanning (`cargo-audit`)

#### User Story: As a maintainer, I want the RustSec advisory database scanned on every CI run, so that a newly disclosed vulnerability in a pinned dependency is caught promptly.

#### Acceptance Criteria

[REQ-217] `scripts/ci.sh` SHALL run advisory scanning (`cargo audit` and/or `cargo deny check advisories`) as a gate step.
[REQ-218] WHEN advisory scanning finds a vulnerability that is not an approved exception THEN the CI gate SHALL fail (non-zero exit).

### Requirement 3 — Remediate current findings (upgrade `russh`; triage the rest)

#### User Story: As a security-conscious maintainer, I want the fixable vulnerabilities actually fixed and the unfixable ones recorded as justified exceptions, so that the gate is green without hiding real risk.

#### Acceptance Criteria

[REQ-219] `russh` (and its `russh-cryptovec` dependency) SHALL be upgraded to a version that resolves RUSTSEC-2026-0154 and RUSTSEC-2026-0153 (≥0.60.3), all affected call sites SHALL be adapted to the new API, and the existing SSH/tunnel/Pathways tests SHALL pass unchanged in behavior.
[REQ-220] WHEN the upgrade completes THEN `cargo audit` SHALL no longer report RUSTSEC-2026-0154 or RUSTSEC-2026-0153, and neither SHALL require an exception in `deny.toml`.
[REQ-221] The `rsa` MEDIUM advisory (no upstream fix) SHALL be recorded as an accepted-risk exception annotated with its rationale: transitive via the SSH libraries, and not on PathWarden's own key path (PathWarden issues Ed25519 SSH and ECDSA/ES256 material).
[REQ-222] The `rustls-pemfile` unmaintained warning SHALL be recorded as an exception annotated with a migration note, or resolved by migrating off it; and `deny.toml` SHALL NOT contain a blanket "ignore all" that would mask future advisories — every exception carries a human-readable reason.

### Requirement 4 — Software Bill of Materials (SBOM)

#### User Story: As a compliance buyer, I want a machine-readable bill of materials for a PathWarden build, so that I can inventory and monitor its dependencies.

#### Acceptance Criteria

[REQ-223] A script (`scripts/sbom.sh`) SHALL generate a CycloneDX SBOM for the workspace using `cargo-cyclonedx`.
[REQ-224] WHEN the SBOM script runs THEN it SHALL produce a valid CycloneDX document enumerating the workspace's resolved dependencies.

### Requirement 5 — Reproducible release builds

#### User Story: As an auditor, I want a documented, deterministic release-build procedure, so that a published binary can be independently reproduced from source.

#### Acceptance Criteria

[REQ-225] A script (`scripts/release-build.sh`) SHALL build the release binaries with determinism controls: locked dependencies (`--locked`), a pinned toolchain, and reproducibility environment (e.g. `SOURCE_DATE_EPOCH`, deterministic paths).
[REQ-226] The release-build procedure SHALL be documented so a third party can reproduce a binary and compare its hash.
[REQ-227] WHEN the release-build script runs twice on the same source and toolchain THEN it SHALL produce byte-identical binaries (or the documentation SHALL state the known non-determinism sources if any remain).

### Requirement 6 — Signed release artifacts

#### User Story: As an operator downloading a PathWarden binary, I want to verify it was signed by the project, so that I can detect tampering before running it.

#### Acceptance Criteria

[REQ-228] A release artifact SHALL be signable with a detached ES256 signature over its SHA-256, reusing the existing `pw-upgrade` signing core rather than introducing a new signature scheme.
[REQ-229] A verification path SHALL confirm a release artifact against its detached signature and the published release public key, and SHALL **fail closed** — an unsigned, tampered, or wrong-key artifact is rejected.
[REQ-230] The signing key material SHALL be supplied to the signer as an input (file/PEM), never hard-coded, mirroring how the CA encryption key is provided.

### Requirement 7 — Gate and verification

#### User Story: As a maintainer, I want the hardening work to leave the build green under all gates, so that supply-chain checks become a permanent, non-regressing part of CI.

#### Acceptance Criteria

[REQ-231] WHEN the work is complete THEN `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, and `scripts/check-no-panic.sh` SHALL all pass.
[REQ-232] WHEN `scripts/ci.sh` runs THEN the new `cargo deny check` and advisory steps SHALL pass with only the documented exceptions.
[REQ-233] Any new Rust code (release signing/verification) SHALL contain no `unwrap`/`expect`/`panic!` outside `#[cfg(test)]` and SHALL keep the no-panic gate clean.

## Success Metrics

TODO

## Risks

TODO

## Assumptions

TODO

