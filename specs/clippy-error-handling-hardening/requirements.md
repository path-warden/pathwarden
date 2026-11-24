# Requirements — Clippy and Error-Handling Hardening

Approved by: requester  
Date: 2026-07-15  
Status: approved

## Introduction

Pathwarden's Canon requires a panic-free Rust codebase whose fallible operations propagate typed
errors and whose complete target set passes Clippy with warnings denied. The current tree violates
that contract: the required Clippy command fails, first-party Rust contains 1,687 non-comment
`.unwrap()`/`.expect()` occurrences, local lint allowances override crate-level denies, and the
no-panic gate exempts tests. Several production integration suites also report success without
executing their advertised behavior. This remediation must restore the invariant without weakening
assertions, deleting tests, silently skipping required infrastructure, or changing product behavior.

## Baseline

- `cargo clippy --workspace --all-targets -- -D warnings` exits 101.
- Production Clippy fails in `pw-database-client` (`manual_is_multiple_of`) and `pw-database`
  (`large_enum_variant`).
- First-party `.rs` files outside generated `target/` trees contain 1,647 `.unwrap()` and 40
  `.expect()` non-comment call-shaped occurrences across 95 files.
- The tree contains 102 lint allowances for `clippy::unwrap_used` and/or
  `clippy::expect_used`.
- `scripts/check-no-panic.sh` reports clean because it exempts tests and stops at the first
  `#[cfg(test)]` marker.
- PostgreSQL and four real Pathways conformance tests can return success without executing; the
  DynamoDB adapter has no tests; the valid SSH certificate-auth round trip is ignored; and the
  end-user `pathward` binary has no tests.

## Out of scope

- Changing user-visible product behavior except where an existing path currently panics, silently
  discards a required failure, or fails a documented acceptance criterion.
- Broad dependency upgrades unrelated to resolving a verified lint, error-propagation, or test
  execution blocker.
- Replacing the project's typed `pw_errs::Error` taxonomy.
- Treating generated files under `target/` or third-party dependency source as first-party code.

## Requirements

### Requirement 1 — Zero panic shortcuts

**User Story:** As a maintainer, I want every first-party Rust target to avoid panic shortcuts, so
that failures remain typed, contextual, and reviewable.

#### Acceptance Criteria

1.1 The codebase SHALL contain zero `.unwrap()` and zero `.expect()` calls in first-party `.rs`
files under `crates/`, `services/`, and `bins/`, including unit tests, integration tests, examples,
build scripts, binaries, and workspace-excluded packages.

1.2 The codebase SHALL contain no `allow` or `cfg_attr` override that enables
`clippy::unwrap_used` or `clippy::expect_used`.

1.3 WHEN a fallible production operation can return to its caller THEN the containing function
SHALL return a typed `Result` and propagate the error with operation context.

1.4 WHEN a trait, callback, destructor, or detached task cannot return a `Result` THEN the code
SHALL explicitly match the failure and record or aggregate it according to the component's error
policy; it SHALL NOT silently discard the failure with `let _ =`, `.ok()`, or an equivalent sink.

1.5 WHEN a test performs fallible setup or execution THEN the test SHALL return `Result` and use `?`,
or explicitly match the expected error variant when the failure is the subject of the test.

1.6 IF an `Option` is required for correct execution THEN the code SHALL convert absence to a typed,
contextual error or explicitly assert the `None` branch as test behavior; it SHALL NOT panic to
extract the value.

References: OKF-WRJ7BBR19ECH / REQ-116 and REQ-118.

### Requirement 2 — Warning-free Clippy coverage

**User Story:** As a maintainer, I want every shipped and tested target linted with one reproducible
policy, so that no package or target can bypass the quality gate.

#### Acceptance Criteria

2.1 WHEN the workspace is verified THEN
`cargo clippy --workspace --all-targets -- -D warnings` SHALL exit successfully with no warnings.

2.2 WHEN a package is excluded from the root workspace THEN CI SHALL run an equivalent explicit
`cargo clippy --manifest-path <manifest> --all-targets -- -D warnings` command for that package.

2.3 The implementation SHALL resolve Clippy findings in code and SHALL NOT add lint suppressions to
make the gate green unless Canon records a narrowly scoped, evidence-backed exception.

2.4 WHEN the pinned Rust toolchain changes THEN CI SHALL run the complete Clippy matrix before the
toolchain update can merge.

References: OKF-WRJ7BBR19ECH / REQ-117.

### Requirement 3 — Complete enforcement with no test exemptions

**User Story:** As a reviewer, I want automated gates to enforce the written invariant exactly, so
that “clean” cannot mean “tests were exempted” or “a package was skipped.”

#### Acceptance Criteria

3.1 The no-panic source gate SHALL scan every first-party `.rs` file and SHALL NOT stop at
`#[cfg(test)]` or exclude `tests/`, examples, binaries, or workspace-excluded packages.

3.2 IF the source gate finds `.unwrap()`, `.expect()`, or a prohibited lint override THEN it SHALL
print every matching file and line and exit non-zero.

3.3 CI SHALL run the source gate before tests and SHALL run the complete Clippy matrix before
reporting success.

3.4 IF any required verification target is not executed THEN CI SHALL report it as skipped or
blocked and SHALL NOT report that target as passed.

3.5 The enforcement scripts SHALL have self-tests proving detection in production code, inline test
modules, integration tests, code appearing after a test module, whitespace variants, and lint
allowances.

References: OKF-WRJ7BBR19ECH / REQ-116 and REQ-117.

### Requirement 4 — Preserve and strengthen test correctness

**User Story:** As a reviewer, I want panic removal to preserve meaningful test failures, so that a
mechanical cleanup does not weaken the suite.

#### Acceptance Criteria

4.1 WHEN an unwrap/expect assertion is replaced THEN the revised test SHALL continue to fail if the
operation returns the wrong success value, wrong error variant, missing field, or unexpected task
termination.

4.2 The remediation SHALL NOT delete, ignore, early-return, broadly filter, or replace a behavioral
assertion merely to satisfy Clippy or the source gate.

4.3 WHEN a test expects failure THEN it SHALL assert the typed error variant and any security-relevant
status/reason rather than only asserting `is_err()`.

4.4 WHEN asynchronous work is spawned by a test THEN the test SHALL explicitly await it and propagate
or assert its `JoinError` and inner result.

4.5 The workspace SHALL retain a passing `cargo test --workspace --no-fail-fast` run after every
remediation batch.

References: OKF-WRJ7BBR19ECH / REQ-116 through REQ-118.

### Requirement 5 — Close false-green integration gaps

**User Story:** As a release owner, I want required integration contracts to execute visibly, so that
a green suite proves the advertised backend and protocol behavior.

#### Acceptance Criteria

5.1 WHEN PostgreSQL conformance, cross-instance CAS/watch, database resource-store, and recording
matrix behavior are reported as passed THEN those tests SHALL have executed against a provisioned
PostgreSQL service; absence of the service SHALL block or explicitly skip the integration job.

5.2 WHEN DynamoDB support is verified THEN the adapter SHALL compile, run the shared backend
conformance suite against DynamoDB-Local, and test the required Streams/fallback watcher behavior.

5.3 WHEN Firecracker, Cloud Hypervisor, QEMU, or Kata conformance is reported as passed THEN its
lifecycle test SHALL execute on a compatible runner; an absent runtime SHALL never produce a passing
test result.

5.4 WHEN SSH access is verified THEN a mandatory wire-level test SHALL authenticate with a valid
OpenSSH certificate, open a channel, execute a command, and assert rejection for invalid trust and
principal cases.

5.5 WHEN the `pathward` CLI is verified THEN tests SHALL cover command parsing, filesystem modes and
paths, browser-token polling/expiry, response failures, kubeconfig output, and an actual SSH
connection through `pathward-proxy-ssh`.

5.6 The default unit-test job SHALL mark infrastructure-dependent tests as explicitly ignored or
feature-gated, and named integration jobs SHALL own and execute every such test.

References: OKF-WRJ7BBR19ECH / REQ-061, REQ-062, REQ-090, REQ-093, REQ-097,
REQ-113, and REQ-115.

### Requirement 6 — Measurable coverage and regression control

**User Story:** As a maintainer, I want coverage evidence tied to risk, so that future cleanups cannot
silently reduce exercised behavior.

#### Acceptance Criteria

6.1 WHEN CI runs unit and local integration tests THEN it SHALL publish per-package line and branch
coverage for every workspace package.

6.2 The first conforming run SHALL record the coverage baseline, and subsequent changes SHALL NOT
reduce workspace or per-package coverage without an approved, documented exception.

6.3 Security-critical acceptance criteria for authentication, authorization, credential issuance,
locks, audit, backend atomicity, and protocol identity derivation SHALL each map to at least one named
positive test and one named negative or failure-path test.

6.4 IF a package contains executable production logic THEN it SHALL have direct tests or a documented
integration test that exercises that logic; compilation alone SHALL NOT count as coverage.

6.5 Coverage evidence SHALL distinguish executed, ignored, skipped, and infrastructure-blocked tests.

References: OKF-WRJ7BBR19ECH / REQ-061, REQ-062, REQ-097, and REQ-116 through
REQ-118.

### Requirement 7 — Reviewable, non-regressive migration

**User Story:** As a maintainer, I want the large cleanup delivered in bounded batches, so that
reviewers can detect behavioral drift and unfinished enforcement gaps.

#### Acceptance Criteria

7.1 WHEN a remediation batch changes a package THEN that batch SHALL include the package's relevant
tests and SHALL pass package-scoped Clippy and tests before progressing.

7.2 The migration SHALL resolve production Clippy failures and enforcement-script correctness before
bulk test rewrites, so that every later batch is checked by the final policy.

7.3 Each batch SHALL report before/after counts for prohibited calls, prohibited lint allowances,
Clippy diagnostics, tests passed/ignored/skipped, and coverage.

7.4 IF a cleanup exposes an existing product defect THEN the defect SHALL be recorded and fixed in a
separate behavior-focused task with a regression test; it SHALL NOT be hidden inside a mechanical
rewrite.

7.5 WHEN all tasks are complete THEN the absolute source scan SHALL return zero matches, the full
Clippy matrix SHALL pass, all required test jobs SHALL pass, and the review report's blocking findings
SHALL be re-reviewed and marked resolved.

References: OKF-WRJ7BBR19ECH / REQ-116 through REQ-118.
