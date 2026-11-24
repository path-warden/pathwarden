# Evidence — Clippy and Error-Handling Hardening

Date: 2026-07-15

## Task 1 — Source-policy ratchet

- Before/after inventory: 1,647 unwraps, 40 expects, 102 allowance attributes across 103 files.
- Scanner self-tests: pass, including production/inline/integration/after-test-module layouts,
  whitespace variants, allowances, clean input, ratchet decrease/increase, and new-file rejection.
- Repository ratchet: pass.
- Workspace Clippy: executed; exit 101 on the pre-existing `pw-database` large-enum diagnostic.
- Coverage: not yet available; owned by Task 18.

## Task 2 — Shared test support

- Before/after inventory: unchanged; repository ratchet passes.
- `cargo clippy -p pw-test-support --all-targets -- -D warnings`: pass.
- `cargo test -p pw-test-support`: 3 passed, 0 failed, 0 ignored.
- Workspace Clippy: executed; still blocked by the known Task 3 diagnostics.
- Coverage: not yet available; owned by Task 18.

## Task 3 — Known production Clippy findings

- Before/after inventory: unwraps 1,647 → 1,626; expects 40 → 40; allowances 102 → 102.
- `cargo clippy -p pw-database-client --all-targets -- -D warnings`: pass.
- `cargo test -p pw-database-client`: 5 passed, 0 failed, 0 ignored (run with loopback access).
- `cargo clippy -p pw-database --all-targets -- -D warnings`: pass.
- `cargo test -p pw-database`: 15 passed, 0 failed, 1 explicitly ignored PostgreSQL test.
- Workspace Clippy: executed; the two production diagnostics are gone. The next failure is six
  diagnostics in `services/proxy/src/database.rs` (one unused import and five prohibited test
  unwraps), assigned to the service conversion wave.
- Repository ratchet: pass.
- Coverage: not yet available; owned by Task 18.

## Task 4 — CI enforcement and Clippy matrix

- Before/after inventory: unchanged from Task 3; repository ratchet passes.
- Scanner self-tests and CI-status self-tests: pass. The latter proves pass, missing-command blocked,
  and never-executed blocked states with distinct exit codes.
- Workspace Clippy: executed and reports the six already assigned `pw-proxy` test diagnostics.
- Excluded DynamoDB Clippy with all targets and warnings denied: pass.
- `scripts/ci.sh` now orders the migration source gate before both Clippy commands and workspace
  tests, uses `--no-fail-fast`, retains the existing frontend and supply-chain gates, and requires a
  recorded pass for every step before the final success message.
- Coverage: not yet available; owned by Task 18.

## Task 5 — Wave A leaf and shared packages

- Before/after inventory: unwraps 1,626 → 1,572; expects 40 → 40; allowances 102 → 95; violating
  files 103 → 95. Every Wave A path is at zero, and the repository ratchet passes.
- Result-sink review: Wave A has zero fallible `let _ =`/`.ok()` sinks. No-op trait arguments were
  made explicitly unused; the semver component parser now propagates a typed parse error.
- Combined warnings-denied Clippy for all ten Wave A packages: pass.
- Combined Wave A tests: 49 passed, 0 failed, 0 ignored.
- Workspace tests with `--no-fail-fast`: pass. Two infrastructure contracts remain explicitly
  ignored (PostgreSQL resource store and SSH wire certificate authentication), owned by Tasks 14
  and 17. Runtime/other backend tests that currently early-return are tracked by Tasks 14–16.
- Workspace Clippy boundary: executed; non-zero only on `services/proxy/src/database.rs`, assigned
  to the later service wave.
- Coverage: not yet available; owned by Task 18.

## Task 6 — Backend implementations and conformance helpers

- Before/after inventory: unwraps 1,572 → 1,553; expects 40 → 39; allowances 95 → 91; violating
  files 95 → 91. All Rust sources in the four backend packages are at zero, and the repository
  ratchet passes.
- Result-sink review: local broadcast-with-no-receivers is handled explicitly. SQLite background
  cleanup logs query, decode, and deletion errors. PostgreSQL propagates write-notification errors,
  logs listener/sweep failures, attempts advisory-lock release after every leader sweep, and does
  not reinterpret row-decoding failure as absence. DynamoDB propagates range-deletion failures and
  rejects malformed revision/expiry attributes.
- Combined warnings-denied Clippy for `pw-backend`, `pw-backend-sqlite`, and `pw-backend-pg`: pass.
- Excluded DynamoDB warnings-denied Clippy using its manifest: pass.
- Backend tests: memory 1 passed; SQLite 1 passed; PostgreSQL 3 explicitly ignored and owned by the
  PostgreSQL integration job; DynamoDB compiles and reports 0 selected tests, with its mandatory
  conformance/watcher suite owned by Task 15 rather than reported as passed coverage.
- Workspace tests with `--no-fail-fast`: pass. PostgreSQL backend tests (3), PostgreSQL resource
  store (1), and SSH wire authentication (1) are explicitly ignored.
- Workspace Clippy boundary: executed; non-zero only on the six already assigned diagnostics in
  `services/proxy/src/database.rs` (one unused import and five test unwraps).
- Coverage: not yet available; owned by Task 18.

## Task 7 — Identity, cryptography, configuration, and security state

- Before/after inventory: unwraps 1,553 → 1,353; expects 39 → 39; allowances 91 → 81; violating
  files 91 → 83. Every Task 7 Rust path is at zero, and the repository ratchet passes.
- Production error review: recognized malformed identity extensions now return typed bad-parameter
  errors rather than silently dropping roles, traits, routes, pins, or bot generation. Non-Unicode
  encryption-key environment input fails closed. OID construction propagates invalid components.
  Durable audit searches propagate malformed records instead of omitting them. Lock-store outages
  remain explicitly unavailable/fail-closed.
- Combined warnings-denied Clippy for `pw-identity`, `pw-ca`, `pw-config`, `pw-audit`, `pw-locks`,
  and `pw-inventory`: pass.
- Combined package tests: 86 passed, 0 failed, 0 ignored. Typed certificate, key persistence,
  configuration rejection, audit durability/pagination, lock outage, and watch assertions remain.
- Workspace tests with `--no-fail-fast`: pass; 5 tests remain explicitly ignored under Tasks 14
  and 17.
- Workspace Clippy boundary: executed; non-zero only on the six assigned Task 11 diagnostics in
  `services/proxy/src/database.rs`.
- Coverage: not yet available; owned by Task 18.

## Task 8 — Database, web-user, and administrative state

- Before/after inventory: unwraps 1,353 → 1,196; expects 39 → 38; allowances 81 → 75; violating
  files 83 → 73. Every Task 8 Rust path is at zero, and the repository ratchet passes.
- Production error review: administrative audit emission is now part of successful role, lock,
  federation, relay, and leaf-admin mutations; web-user constant-work misses propagate hashing
  failure; malformed inline artifact data returns a typed error. Existing database storage and
  authorization errors remain contextual and typed.
- Combined warnings-denied Clippy for `pw-webuser`, `pw-database`, `pw-database-client`, and
  `pw-adminops`: pass.
- Combined package tests with loopback permission: 49 passed, 0 failed, 1 explicitly ignored
  PostgreSQL resource-store test. Database envelope/frame bounds, resource CAS/validation, password
  secrecy, administrative denial, relay token, and audit assertions remain exact.
- Workspace tests with `--no-fail-fast`: pass; 5 tests remain explicitly ignored under Tasks 14
  and 17.
- Workspace Clippy boundary: executed; non-zero only on the six assigned Task 11 diagnostics in
  `services/proxy/src/database.rs`.
- Coverage: not yet available; owned by Task 18.

## Task 9 — Policy, federation, and authentication-client libraries

- Before/after workspace inventory: unwraps 1,196 → 1,015; expects 38 → 39; allowances 75 → 64;
  violating files 73 → 63. Every Task 9 Rust path is at zero, its baseline rows were removed, and
  the repository ratchet passes. The workspace-wide expect count reflects a path outside this wave
  and remains bounded by the ratchet for its assigned later task.
- Production error review: join-token bcrypt failures now propagate as typed internal errors;
  expired join/federation token cleanup propagates backend failures; malformed WebAuthn credential
  records fail explicitly; challenge consumption and web-session revocation propagate storage and
  decode failures; auth-client status parsing remains contextual and typed.
- Async test review: auth-client and OIDC mock servers return `TestResult`, handle read amounts,
  propagate accept/read/write/TLS errors, and are joined by their owning tests. Federation now
  exercises both empty trusted-cluster and empty remote-cluster names instead of leaving one case
  unused.
- Combined warnings-denied Clippy for all seven Task 9 packages: pass.
- Combined package tests with loopback permission: 137 passed, 0 failed, 0 ignored. Exact RBAC,
  issuer/audience, join-token expiry/reuse, federation topology, WebAuthn origin/challenge/signature,
  session invalidation, TLS bootstrap, and CA-rotation assertions remain.
- Workspace tests with `--no-fail-fast`: pass; 5 tests remain explicitly ignored under Tasks 14
  and 17.
- Workspace Clippy boundary: executed; non-zero only on the six assigned Task 11 diagnostics in
  `services/proxy/src/database.rs`.
- Coverage: not yet available; owned by Task 18.

## Task 11 — Authentication, proxy, and SSH services

- Source-policy inventory: `pw-auth`, `pw-proxy`, and `pw-ssh` contain zero `.unwrap()`,
  `.expect()`, prohibited lint overrides, fallible `let _ =` sinks, or `.ok()` result erasure. The
  repository ratchet passes. The current remaining workspace inventory is 371 unwraps, 9 expects,
  and 28 allowances across 27 files, all outside these three services.
- Production error review: auth audit and credential-theft lock failures are explicitly logged,
  fulfilled login-token deletion propagates to prevent replay, corrupt SCIM/group records fail
  explicitly, and proxy audit/tunnel-task failures are handled. SSH certificate, principal, trust,
  channel, renewal-lock, and command errors remain fail closed or contextual.
- Warnings-denied Clippy: `pw-auth`, `pw-proxy`, and `pw-ssh` scoped checks pass; full
  `cargo clippy --workspace --all-targets -- -D warnings` passes.
- Service tests: auth 63 passed; proxy 28 passed; SSH 23 passed and 1 explicitly ignored russh
  certificate wire test owned by Task 17. No test exemption or early-success path was added.
- Workspace tests with `--no-fail-fast`: pass. PostgreSQL (5 total), runtime conformance (4), and
  SSH wire authentication (1) remain explicitly ignored and owned by Tasks 14, 16, and 17.
- Coverage: not yet available; owned by Task 18.

## Task 12 — Application, Kubernetes, Pathways, and web-admin services (partial)

- `pw-app`, `pw-kube`, and `pw-webadmin` contain zero prohibited calls, lint overrides, or silent
  result sinks. `pw-pathways-svc` is explicitly deferred at the requester's direction, so Task 12.1
  and the overall task remain open.
- Production error review: app relay/session task failures propagate or cancel fail closed;
  Kubernetes audit, content-length, status, and CA errors are explicit; web-admin session revocation,
  SSO state consumption, cookie parsing, logout, and audit failures are handled without exemptions.
- Warnings-denied workspace Clippy: pass after every edit and at the batch boundary.
- Service tests: app 22 passed; Kubernetes 24 passed; web-admin 63 passed, 0 failed, 0 ignored.
  Authentication/authorization statuses, embedded UI behavior, response bodies, CSRF, recording,
  federation, relay, and in-memory pathway-handler assertions remain active.
- Coverage: not yet available; owned by Task 18.

## Task 13 — Binaries and command boundaries (partial)

- Non-Pathways binary scope is clean: `pathward`, `pathwardctl`, `pathward-server` outside its
  Pathways startup block, `pw-relay-bin`, `pw-connector-bin`, and `pw-mock-bin` contain zero
  `.unwrap()`/`.expect()` calls or lint overrides. `pathway-agent`, `pathways-host`, and the server's
  Pathways readiness parser are explicitly deferred, so Task 13 remains open.
- Production error review: logging initialization, shutdown-signal monitoring, relay task joins,
  mock health I/O, kube tunnel copying, optional environment decoding, deregistration, and
  authorization lookup failures are now explicit. Authorization/storage failures continue to fail
  closed.
- Direct binary tests: pathward 4, pathwardctl 32, pathward-server 14, relay 10, connector 8, and
  mock 8 passed. New pathward tests cover parsing, required response fields, kubeconfig content, and
  credential file mode; mock task failures are joined and observed.
- Repository ratchet: pass. Remaining raw workspace inventory is 88 unwrap spellings, 5 expect
  spellings, and 6 allowances across six actual violating Rust files, all in the deferred Pathways
  scope (plus one backend-test documentation mention).
- Full `cargo test --workspace --no-fail-fast`: pass. Five PostgreSQL contracts, four Pathways
  runtime contracts, and one SSH wire contract remain explicitly ignored and owned by Tasks 14,
  16, and 17.
- Coverage: not yet available; owned by Task 18.

## Task 14 — PostgreSQL integration contracts (partial)

- Canonical live-database variable: `PATHWARD_TEST_PG_URL` across backend, database-resource, and
  recording contracts. Default unit runs report all five contracts as explicitly ignored.
- `scripts/run-postgres-integration.sh` checks a configured database or provisions PostgreSQL 16 in
  a temporary Docker container, runs the three owner suites without broad name filters, sums the
  selected tests, and requires exactly 3 + 1 + 1 passing live contracts. Missing/unreachable
  infrastructure exits `BLOCKED`; command failure or zero/wrong selection exits `FAIL`.
- `bash scripts/test-postgres-integration.sh`: pass for simulated pass, test failure, missing
  service, unreachable service, and zero-tests-selected outcomes.
- Live integration execution: BLOCKED on 2026-07-15 because Docker CLI is installed but its daemon
  is not running (`/var/run/docker.sock` absent). This is not recorded as PostgreSQL behavior
  evidence; Task 14.2 remains open until the five real tests execute.
- Warnings-denied workspace Clippy: pass. Default scoped backend/database/recording tests pass with
  five PostgreSQL tests explicitly ignored.
- Highest evidence rung: rung 2 for runner behavior and selection contracts. Live PostgreSQL
  integration (rung 3) remains unproven pending Docker Desktop or an externally supplied database.

## Task 15 — DynamoDB-Local conformance and watchers (partial)

- Added one explicitly owned DynamoDB-Local integration test that creates an isolated table, runs
  the complete shared backend conformance suite (CRUD, conditional create/CAS, ranges, TTL, ordered
  watch, conflicts, and missing-key behavior), verifies malformed stored rows fail explicitly, and
  deletes its table.
- Dynamo range scans now paginate through `LastEvaluatedKey` and reject missing/wrong-type primary
  keys instead of silently omitting malformed rows.
- Added three in-process watcher tests for prefix filtering/order, lag recovery, and sender-drop
  cancellation. DynamoDB Streams/checkpoint and duplicate/out-of-order remote-event handling remain
  unimplemented, so Task 15.2 remains open.
- `scripts/run-dynamodb-integration.sh` probes or provisions DynamoDB-Local, runs excluded-manifest
  warnings-denied Clippy, executes the ignored owner test, and requires exactly one selected live
  test. Its self-test passes simulated pass, command failure, missing/unreachable service, and
  zero-selection cases.
- Excluded-manifest Clippy: pass. Default excluded-manifest tests: 3 watcher tests passed and the one
  live DynamoDB-Local test was explicitly ignored.
- Highest evidence rung: rung 2 for runner/watcher behavior. Live DynamoDB-Local integration (rung
  3) remains unproven while the Docker daemon is unavailable.

## Task 17 — SSH and CLI end-to-end contracts (partial)

- Removed the final SSH test exemption. The pinned russh 0.62 inline certificate signer was replaced
  in the test client with its supported external-signer/OpenSSH-agent-compatible path; the mandatory
  wire test now authenticates, opens a session channel, executes `echo hello-ssh`, and verifies the
  returned command output.
- A second non-ignored wire test rejects certificates from an untrusted CA, a login absent from the
  certificate principals, an expired certificate, and a host certificate presented as a user
  identity. `pw-ssh`: 25 passed, 0 failed, 0 ignored.
- Browser login is now exercised through an injectable polling boundary: pending-to-fulfilled
  polling, credential contents and 0600 key mode, token expiry, response failure, and bounded timeout
  all pass. `pathward`: 8 passed, 0 failed, 0 ignored.
- `scripts/run-ssh-cli-integration.sh` requires its command shell and Cargo runner, executes exactly
  25 SSH plus 8 CLI tests, and rejects failures or wrong/zero selection. Its self-test proves pass,
  command failure, missing prerequisite, and zero-selection outcomes. The real named runner passed
  all 33 contracts; the same tests are non-ignored in the default workspace job.
- Task 17.2 remains open only for an actual SSH protocol connection through the TLS
  `pathward-proxy-ssh` route with command exit-status assertions. Existing proxy route-byte coverage
  and the direct SSH wire test are separate evidence and are not represented as that missing
  end-to-end contract.
- Warnings-denied workspace Clippy: pass after every edit and at this task boundary. Highest evidence
  rung: rung 3 for the local SSH wire and CLI polling contracts.

## Task 18 — Coverage and security regression gates (partial)

- Added a seven-row machine-readable Markdown security matrix covering authentication,
  authorization, credential issuance, locks, audit durability, backend atomicity/watchers, and
  protocol identity. Every row names distinct positive and negative tests, its package, owner job,
  and prerequisites.
- `scripts/check-test-coverage-matrix.sh` executes all 14 tests by exact name and requires exactly one
  passing, non-ignored selection for each. The real matrix run passed 14/14; its self-test passes the
  simulated success case and proves command failure and zero-selection are rejected.
- Added named memory-backend atomic-create rejection and ordered-watcher tests so the backend matrix
  does not reuse one aggregate conformance test as both positive and negative evidence.
- Pinned cargo-llvm-cov 0.8.7 and nightly-2026-07-15 with `llvm-tools-preview` for branch
  instrumentation. `scripts/run-coverage.sh` is syntax-checked and configured to produce workspace
  plus all eight executable-package JSON reports while recording selected/ignored job state; the
  ratchet checks exact tool versions, package completeness, required contributing jobs, and
  workspace/per-package line and branch regressions.
- The pinned tools are now installed. The branch-instrumented workspace test phase passed, including
  all non-ignored default tests, but LLVM's exporter terminated with SIGSEGV in
  `CoverageMapping::getInstantiationGroups` before it could write the workspace JSON. The same
  failure reproduces with a single `pw-backend` object, with JSON and LCOV export, and with
  nightly-2026-05-25 as well as the pinned nightly-2026-07-15. The identical backend collection
  without branch instrumentation exports successfully at 96.04743083003953% line coverage, which
  isolates the failure to unstable Rust branch coverage rather than a test failure or object-count
  limit. `coverage-debug-journal.md` records the commands and discriminating results.
- Coverage remains fail-closed: no line-only substitute, provisional percentage, summary, or
  baseline was accepted. The ratchet correctly reports BLOCKED because no complete branch-aware
  summary or reviewed baseline exists. Tasks 18.1 and 18.3 remain open until a branch-capable
  compiler/LLVM pair can export this workspace and every required live job has contributed a
  passing run.
- Warnings-denied workspace Clippy and shell syntax checks: pass. Highest evidence rung: rung 3 for
  the security matrix; coverage metrics remain unproven.
