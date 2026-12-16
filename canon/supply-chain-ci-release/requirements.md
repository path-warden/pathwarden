---
schema_version: 1
id: OKF-M0WGN0HK9J43
type: requirement
---

# Requirements Document

## Problem

Phase 3 gameplan item 17 of the internal v1.0.0 gameplan: **supply chain — MOSTLY DONE; wire + rehearse.**
The individual release-trust pieces all exist and work in isolation:

- `scripts/ci.sh` — the gate (frontend build, clippy `-D warnings`, no-panic, tests, `cargo deny`, `cargo audit`).
- `scripts/release-build.sh` — reproducible build + per-binary SHA-256 manifest (`target/release-sha256.txt`).
- `scripts/sbom.sh` — CycloneDX SBOM (JSON + XML) under `target/sbom/`.
- `pathwardctl release sign` / `release verify` — detached ES256 signature over each artifact, fail-closed.

But they are only a **manual four-step checklist** in `RELEASING.md`. Nothing chains them into one
ordered, fail-closed path; nothing verifies the signatures it just produced before declaring success;
there is no single publishable manifest tying each binary to its hash **and** signature **and** SBOM;
and **no full signed release has ever been rehearsed end-to-end**. An unexercised release path is
exactly where a trust product fails publicly on its first real release.

**Scope decision.** The repository currently has **no CI-provider configuration** (`.github/`,
`.gitlab-ci.yml` — none); `scripts/ci.sh` is invoked by whatever runner. So "wire into CI" is realized
here as a **single self-verifying orchestration command** (`scripts/release.sh`) that a CI release job
can call as one step, plus an **executed rehearsal** and updated docs — not a workflow file for a
CI provider that cannot be confirmed. Authoring a provider-specific workflow is a thin follow-on once
the platform is chosen, and is out of scope for this spec. No new third-party dependency is introduced.

## Requirements

### Requirement 1 — Single release-orchestration command

#### User Story: As a release engineer, I want one command that runs the entire signed-release path, so that a release is produced the same way every time and no manual step is skipped.

#### Acceptance Criteria

[REQ-270] `scripts/release.sh` SHALL run the reproducible build, SBOM generation, and artifact signing as one ordered pipeline.
[REQ-271] IF any step of the pipeline fails THEN `scripts/release.sh` SHALL exit non-zero without writing the final release manifest.
[REQ-272] WHEN `scripts/release.sh` is invoked in rehearsal mode THEN it SHALL generate an ephemeral release keypair and exercise the full sign-and-verify path against it, requiring no production release key.

### Requirement 2 — Unified, publishable release manifest

#### User Story: As a downstream operator, I want a single manifest tying each binary to its hash and signature, so that I can verify exactly what I downloaded.

#### Acceptance Criteria

[REQ-273] The release SHALL emit a manifest enumerating, for each published binary, its filename and SHA-256 digest.
[REQ-274] The manifest SHALL record, for each published binary, its detached ES256 signature.
[REQ-275] The manifest SHALL record the source commit and the release public key needed to verify the signatures.
[REQ-276] The manifest SHALL reference the generated CycloneDX SBOM artifacts for the release.

### Requirement 3 — The release path verifies itself

#### User Story: As a maintainer, I want the release script to verify every signature it produced before declaring success, so that a broken signing path fails the release rather than shipping unverifiable binaries.

#### Acceptance Criteria

[REQ-277] Before writing the final manifest, `scripts/release.sh` SHALL verify each artifact's detached signature against the release public key using `pathwardctl release verify`.
[REQ-278] IF any produced signature fails verification THEN `scripts/release.sh` SHALL exit non-zero without writing the final manifest.
[REQ-279] Before signing, `scripts/release.sh` SHALL confirm that each expected release binary is present and non-empty so a missing build output cannot yield an incomplete signed release.

### Requirement 4 — End-to-end rehearsal, recorded

#### User Story: As a maintainer, I want the full signed-release path rehearsed once end-to-end and the result recorded, so the path is proven before the first real release.

#### Acceptance Criteria

[REQ-280] The signed-release path SHALL be rehearsed end-to-end via `scripts/release.sh` in its self-verifying rehearsal mode, producing a manifest whose signatures all verify.
[REQ-281] `RELEASING.md` SHALL record the rehearsal outcome and the exact command used to reproduce it.

### Requirement 5 — Documentation reflects the single path

#### User Story: As a release engineer following the docs, I want `RELEASING.md` to describe the one orchestration command, so that the documented process matches what actually runs.

#### Acceptance Criteria

[REQ-282] `RELEASING.md` SHALL document `scripts/release.sh` as the single command that runs the build, SBOM, sign, and verify steps.
[REQ-283] The `RELEASING.md` release checklist SHALL reflect the orchestrated command rather than only the individual manual steps.

### Requirement 6 — Quality bar preserved

#### User Story: As a maintainer, I want this work to hold the project's quality bar, so it ships without weakening existing gates.

#### Acceptance Criteria

[REQ-284] The change SHALL keep `scripts/ci.sh` (clippy `-D warnings`, no-panic gate, tests, `cargo deny`, `cargo audit`) passing.
[REQ-285] The change SHALL introduce no new third-party dependency.

## Success Metrics

TODO

## Risks

TODO

## Assumptions

TODO

