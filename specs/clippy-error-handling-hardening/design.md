# Design — Clippy and Error-Handling Hardening

Approved by: requester  
Date: 2026-07-15  
Status: approved

## Overview

This change establishes one codebase-wide error-handling invariant: first-party Rust contains no
`.unwrap()`/`.expect()`, no local allowances for their Clippy lints, no silently discarded material
failures, and every target passes Clippy with warnings denied. The migration is deliberately split
into reviewable package batches because the baseline contains 1,687 prohibited calls across 95
files. A temporary count-ratcheting inventory prevents regression during the conversion; it is
deleted when the permanent zero-tolerance gate becomes active.

The work also repairs verification gaps that currently make green results ambiguous. Local unit and
socket tests remain in the default job. PostgreSQL, DynamoDB-Local, real Pathways runtimes, and SSH
certificate authentication move into named integration jobs whose output distinguishes executed,
ignored, skipped, and blocked tests. Coverage is published per package and ratcheted from the first
fully conforming run.

This design addresses Requirements 1–7.

## Architecture

The implementation is organized as a verification pipeline and a dependency-ordered migration:

```text
source inventory
      |
      v
temporary per-file count ratchet ---- rejects new calls/allowances
      |
      v
production lint/error-policy fixes
      |
      v
package conversion waves ---------- package Clippy + tests + assertion review
      |
      v
integration contract jobs --------- PG / Dynamo / Pathways / SSH / CLI
      |
      v
coverage baseline + risk matrix
      |
      v
delete temporary baseline
      |
      v
permanent zero-match source gate -> full Clippy matrix -> tests -> coverage
```

The dependency order is intentional:

1. Enforcement tools and current production Clippy failures.
2. Foundational leaf crates and shared test-result support.
3. Storage, identity, cryptography, configuration, and session primitives.
4. Policy, federation, authentication clients, recording, and Pathways libraries.
5. Network services and binaries.
6. Infrastructure-backed conformance and end-to-end gaps.
7. Final zero gate, coverage baseline, and re-review.

No batch may increase prohibited-call or lint-allowance counts. A package leaves the migration
baseline only after its source count is zero and its scoped Clippy/tests pass.

## Components and Interfaces

### 1. Source-policy scanner

`scripts/check-no-panic.sh` becomes a complete first-party source scanner.

- Inputs: every `.rs` file beneath `crates/`, `services/`, and `bins/`, excluding generated
  `target/` directories only.
- Prohibited patterns: call-shaped `.unwrap(` / `.expect(` including whitespace variants, and
  `allow`/`cfg_attr` overrides for `clippy::unwrap_used` or `clippy::expect_used`.
- Modes:
  - `--ratchet <baseline>` during migration: current per-file counts may decrease but never increase;
    new violating files fail.
  - default final mode: any match fails and all matches are printed.
- Self-test: `scripts/test-check-no-panic.sh` creates temporary fixtures covering production code,
  inline tests, integration tests, code after a test module, whitespace variants, allowances, and a
  clean file.

The ratchet file is a temporary migration artifact, not a permanent exception. It records counts,
not approved call sites, and is removed before Requirement 3 is complete.

### 2. Shared test error support

A small dev-only crate, `crates/test-support`, provides:

```rust
pub type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;
pub fn required<T>(value: Option<T>, context: &'static str) -> TestResult<T>;
```

It has no product dependencies and is added only as a dev-dependency. `TestResult` lets existing
third-party errors propagate with `?`; `required` converts unexpected `None` into a contextual error.
It deliberately provides no `must`, panic, assertion bypass, or helper that hides an error variant.
Tests expecting a failure continue to match the concrete project error directly.

Where a crate already has one natural typed error and does not need heterogeneous setup,
`pw_errs::Result<()>` is preferred over `TestResult`.

### 3. Production error policy

Production conversions follow a fixed decision table:

| Context | Required handling |
|---|---|
| Public/internal operation can fail | Return `pw_errs::Result<T>` and add operation context. |
| Security, authorization, credential, audit durability, or state mutation | Propagate/fail closed; never downgrade silently. |
| Several cleanup operations must all run | Attempt all, retain the first/aggregate failure, then return `Err`. |
| Detached task | Task returns `Result`; owner awaits/monitors the `JoinHandle` and records failure. |
| Callback/trait cannot return `Result` | Explicit `match`, structured error log/metric, deterministic safe state. |
| `Drop` cleanup | Explicit best-effort match with structured diagnostic; primary explicit `close()` remains fallible. |
| Broadcast send with intentionally zero receivers | Explicit match; document and distinguish `no receivers` from unexpected closure where possible. |
| Test setup/action | Return `Result` and use `?`. |
| Test expected failure | Match exact `Error` variant/status/reason. |

The 233 `let _ =` and six `.ok();` candidates are reviewed individually. Non-fallible placeholder
bindings are removed or renamed; actual `Result` sinks are converted using the table above.

### 4. Clippy matrix

The mandatory local and CI commands are:

```bash
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy --manifest-path crates/backend-dynamo/Cargo.toml --all-targets -- -D warnings
```

The first remediation batch fixes the known production findings:

- `pw-database-client`: use `is_multiple_of` rather than the manual modulo check.
- `pw-database`: introduce indirection for `ResourceRecord::Active` and update serialization/call
  sites without changing the wire/storage representation.

Package batches run `cargo clippy -p <package> --all-targets -- -D warnings` before the complete
workspace command. No new suppression is an accepted fix.

### 5. Package conversion waves

Calls are converted in dependency order so each batch remains buildable and reviewable.

- Wave A — leaf/shared: `pw-errs`, `pw-backend-sql`, `pw-metrics`, `pw-scim`, `pw-mux`, `pw-tls`,
  `pw-session`, `pw-upgrade`, `pw-supervisor`, `pw-debug`.
- Wave B — storage/security primitives: `pw-backend`, SQLite, PostgreSQL, DynamoDB, `pw-identity`,
  `pw-ca`, `pw-config`, `pw-audit`, `pw-locks`, `pw-inventory`, `pw-webuser`, `pw-database`, and
  `pw-database-client`.
- Wave C — policy/lifecycle libraries: `pw-rbac`, `pw-join`, `pw-federation`, `pw-sso`,
  `pw-webauthn`, `pw-websession`, `pw-authclient`, `pw-connector`, `pw-recording`, `pw-pathways`,
  remote/egress/runtime adapters, and `pw-tunnel`.
- Wave D — services: auth, proxy, SSH, app, Kubernetes, Pathways service, and webadmin.
- Wave E — binaries: pathward-server, pathwardctl, pathward, relay, connector, pathways-host,
  pathway-agent, and pathward-mock.

Large packages (`pw-auth`, `pw-proxy`, `pw-webadmin`, `pw-recording`) are split by source module, but
a package is removed from the ratchet only when the whole package reaches zero.

### 6. Test assertion preservation

Mechanical conversions use these patterns:

- `operation().unwrap()` → test returns `TestResult`; `let value = operation()?;`.
- `option.unwrap()` → `required(option, "expected ...")?` or an explicit `match`.
- `join.await.unwrap().unwrap()` → `let inner = join.await?; let value = inner?;`.
- `result.expect("context")` → `result.map_err(|e| contextual_error(..., e))?`.
- `unwrap_err()` is not prohibited by the literal rule, but it is replaced with explicit matching
  where exact error semantics matter so negative tests cannot pass on the wrong failure.
- Indexing that can panic is reviewed when adjacent to a conversion; dynamic collection access uses
  `.get()` plus `required` unless bounds are established in the same assertion.

Each batch receives a semantic review: assertions must still validate returned values, error types,
side effects, and task completion. Test deletion, broad filtering, and new ignores are forbidden.

### 7. Integration job ownership

Infrastructure-dependent tests are never implemented as early-returning successful tests.

- Unit job: infrastructure tests are marked `#[ignore = "owned by <job>"]` or gated by an explicit
  Cargo feature; the report shows them as not executed.
- PostgreSQL job: provisions PostgreSQL and runs backend conformance, cross-instance CAS/watch,
  database resource-store, and recording matrix tests using one canonical connection variable.
- DynamoDB job: provisions DynamoDB-Local, runs the shared backend conformance suite, and verifies
  Streams/fallback watcher behavior. It also runs the excluded manifest's Clippy/test commands.
- Pathways runtime jobs: compatible Linux runners execute Firecracker, Cloud Hypervisor, QEMU, and
  Kata lifecycle suites. Missing KVM/containerd/runtime is a blocked job, never a pass.
- SSH job: resolves the `russh` certificate-auth incompatibility and runs a mandatory valid and
  invalid certificate wire matrix.
- CLI job: tests `pathward` through an injectable command library and runs browser-login and
  `pathward-proxy-ssh` acceptance paths.

Scripts use distinct exit codes/status output for pass, fail, skip, and blocked. Required release
jobs treat blocked as non-success.

### 8. Coverage and traceability

CI installs a pinned `cargo-llvm-cov` version and publishes workspace plus per-package line/branch
reports. The first complete run after all required local jobs execute becomes
`coverage-baseline.json`; subsequent runs fail if workspace or package coverage decreases without an
approved update carrying rationale.

A tracked `test-coverage-matrix.md` maps security-critical Canon criteria to positive and negative
test names. It covers authentication, authorization, credential issuance, locks, audit durability,
backend atomicity/watchers, and certificate-derived protocol identity. This matrix records the job
that executes each test and whether live infrastructure is required.

Coverage numbers prove execution, not correctness. Correctness claims also require the named
positive/negative matrix and review of assertion semantics.

### 9. CI orchestration

`scripts/ci.sh` runs, in order:

1. Frontend verification already present.
2. Permanent zero-match source-policy gate (ratchet only on migration branches).
3. Workspace Clippy.
4. Excluded DynamoDB Clippy.
5. Workspace tests with `--no-fail-fast`.
6. Coverage generation and ratchet check.
7. Existing supply-chain checks.

Named infrastructure jobs are separate because their runners differ, but release approval requires
all jobs listed in the coverage matrix. CI output includes a final evidence table rather than one
undifferentiated “all checks passed” line.

## Data Models

This project changes no runtime product data. It introduces verification artifacts only.

### Temporary `NoPanicBaseline`

| Field | Meaning |
|---|---|
| `path` | Repository-relative Rust source path. |
| `unwrap_count` | Current prohibited unwrap count. |
| `expect_count` | Current prohibited expect count. |
| `allowance_count` | Current prohibited lint-override count. |

The scanner rejects count increases and new violating paths. The file is deleted at final cutover.

### `CoverageBaseline`

| Field | Meaning |
|---|---|
| `toolchain` | Exact Rust and `cargo-llvm-cov` versions. |
| `workspace` | Aggregate line and branch percentages. |
| `packages` | Per-package line and branch percentages. |
| `executed_jobs` | Jobs whose tests contributed data. |

### `CoverageMatrixEntry`

| Field | Meaning |
|---|---|
| `canon_requirement` | Canon artifact and criterion ID. |
| `positive_test` | Named success-path test. |
| `negative_test` | Named denial/failure-path test. |
| `owner_job` | CI job that executes the tests. |
| `prerequisites` | Required runtime/service, if any. |

## Error Handling

The migration must not replace panics with silent defaults. Production error conversion uses
`pw_errs::Error` categories so boundary status mapping remains unchanged. Context identifies the
operation and resource but never includes secrets, credentials, raw tokens, or private keys.

Security-sensitive dependencies fail closed: authorization, lock checks, certificate validation,
credential issuance, audit durability requirements, and backend atomic operations propagate failure
to 403/503 as already defined by the owning boundary. Cleanup paths attempt all required cleanup and
return an aggregate/first error after attempts complete. Detached task failures reach the owner via
their join handle or an error channel.

Tests use `TestResult` only to propagate unexpected setup/execution failures. Expected failures are
matched explicitly against project error variants; converting every negative test to `?` would be a
loss of correctness and is prohibited.

## Testing Strategy

### Scanner tests

The shell gate's self-test proves detection across every required source layout and proves that a
clean fixture passes. It also verifies ratchet decreases pass, increases fail, new violation files
fail, and the final zero mode rejects the migration baseline.

### Package batch tests

Every batch runs formatting, package-scoped Clippy, package tests, the source ratchet, and a focused
review of changed assertions. Network tests run with localhost permission. Large package batches use
`--no-fail-fast` so the evidence includes every failing target.

### Workspace tests

At wave boundaries, run:

```bash
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --no-fail-fast
```

During the count-ratcheted migration, package-scoped Clippy is the blocking completion gate for a
converted package. Workspace Clippy is still executed and recorded at every boundary, but may remain
non-zero only for diagnostics in packages assigned to later unchecked waves. Workspace tests remain
blocking after every batch. Once every package wave is converted, workspace Clippy becomes blocking
and must pass before integration and final-cutover tasks can complete.

The DynamoDB manifest is always checked separately. The final run also executes the permanent source
gate and coverage ratchet.

### Integration tests

PostgreSQL and DynamoDB-Local jobs can prove their adapters against those local services, but cannot
prove managed-cloud IAM, latency, or regional failure behavior. Pathways jobs prove lifecycle on
their specific runner images, not every kernel/hypervisor combination. The SSH job proves the pinned
`russh` version's wire compatibility. The CLI job proves local loopback journeys, not arbitrary
operator network topology.

### Coverage claims

Line/branch reports show code execution only. The risk matrix plus exact positive/negative assertions
supports behavioral claims. No job may claim a live integration contract passed if it returned early
or lacked its prerequisite.

## Key decisions

- **Temporary count ratchet, permanent zero gate:** enables small reviews while preventing new debt;
  rejected alternative: a single 1,600-call rewrite that would be difficult to review or bisect.
- **Dev-only `test-support` crate:** provides one non-panicking heterogeneous `Result` type without
  adding `anyhow` to production dependencies; rejected alternative: local aliases/helpers copied into
  dozens of modules.
- **No lint suppressions:** findings are resolved in code; rejected alternative: test-only allowances,
  because they directly contradict the approved requirement.
- **Explicit integration jobs:** missing infrastructure is visible as skipped/blocked; rejected
  alternative: env checks that return success.
- **Coverage ratchet rather than an invented percentage:** preserves and improves a measured baseline
  without selecting an arbitrary threshold before coverage tooling exists; rejected alternative: a
  global percentage that can hide untested critical packages.
- **Behavioral defects split from mechanical cleanup:** keeps review intent legible and rollback safe;
  rejected alternative: hiding functional changes among thousands of error-handling edits.

## Risks

- **Assertion weakening:** mass conversion can turn exact checks into mere successful execution.
  Mitigation: fixed conversion patterns, focused assertion review, positive/negative coverage matrix.
- **Error-type friction:** heterogeneous test setup may not convert cleanly into `pw_errs::Error`.
  Mitigation: dev-only `TestResult`; product code continues using the project taxonomy.
- **Background-task behavior changes:** propagating a formerly ignored error can stop a service.
  Mitigation: apply the explicit context decision table and separate behavioral fixes from mechanical
  changes.
- **Dirty-worktree overlap:** the current branch has extensive tracked and untracked changes.
  Mitigation: package-scoped diffs, no destructive Git operations, one reviewed batch at a time.
- **Integration runner availability:** KVM/containerd/DynamoDB-Local may not exist on every runner.
  Mitigation: named compatible jobs and blocked-as-non-success release semantics.
- **Long migration window:** a zero gate cannot pass until every wave completes.
  Mitigation: ratchet counts can only decrease; final baseline deletion is a required task, not an
  optional cleanup.

## Traceability

| Requirement | Design coverage |
|---|---|
| Requirement 1 | Source scanner, test support, production error policy, conversion waves. |
| Requirement 2 | Clippy matrix and CI orchestration. |
| Requirement 3 | Complete scanner, scanner self-tests, explicit job statuses. |
| Requirement 4 | Assertion-preservation patterns and package/workspace test strategy. |
| Requirement 5 | Named PostgreSQL, DynamoDB, Pathways, SSH, and CLI jobs. |
| Requirement 6 | Coverage baseline and security-critical traceability matrix. |
| Requirement 7 | Count ratchet, dependency-ordered waves, evidence per batch, final re-review. |
