# Tasks — Clippy and Error-Handling Hardening

Approved by: requester  
Date: 2026-07-15  
Status: approved

Each task is one reviewable change. A task may be checked only when its scoped commands and blocking
gates pass and its evidence records prohibited-call and allowance counts, Clippy diagnostics, test
outcomes (including ignored/skipped/blocked), and coverage where available. During package waves,
workspace Clippy is executed as a boundary diagnostic and may fail only on exact paths assigned to
later unchecked waves; it becomes blocking after all package waves. Workspace tests are blocking
after every batch. If a mechanical conversion exposes a behavioral defect, add a separate numbered
regression-fix task before continuing that package; do not conceal the fix in the cleanup.

- [x] 1. Replace the incomplete no-panic check with a tested migration ratchet
  - References: Requirements 1.1, 1.2, 3.1, 3.2, 3.5, 7.2, 7.3
  - [x] 1.1 Rewrite `scripts/check-no-panic.sh` to scan every first-party `.rs` file under
    `crates/`, `services/`, and `bins/`, including tests, examples, build scripts, code after inline
    test modules, and the excluded DynamoDB package; detect whitespace variants and prohibited
    `allow`/`cfg_attr` overrides while excluding generated `target/` trees only.
  - [x] 1.2 Add `--ratchet <baseline>` support and generate a temporary repository-relative,
    per-file baseline containing unwrap, expect, and allowance counts; reject new violating files
    and count increases while permitting decreases.
  - [x] 1.3 Add `scripts/test-check-no-panic.sh` fixtures for every required layout and pattern,
    clean input, full diagnostic output, ratchet decreases/increases, and final zero-mode failure;
    run the self-test and the repository ratchet.

- [x] 2. Add non-panicking shared test-result support
  - References: Requirements 1.3, 1.5, 1.6, 4.1, 4.3, 4.4
  - [x] 2.1 Add workspace member `crates/test-support` with `TestResult<T>` and a contextual
    `required(Option<T>, context)` conversion; give the crate no production dependencies and no
    panic/assertion-bypass helpers.
  - [x] 2.2 Add unit tests proving heterogeneous errors propagate, missing required values return
    an error containing safe context, present values are preserved, and the implementation itself
    passes the no-panic ratchet and `cargo clippy -p pw-test-support --all-targets -- -D warnings`.

- [x] 3. Resolve the known production Clippy failures without suppressions
  - References: Requirements 2.1, 2.3, 7.1, 7.2
  - [x] 3.1 Replace the manual modulo predicate in `pw-database-client` with the supported
    `is_multiple_of` form and add/retain boundary tests for zero, exact multiples, and adjacent
    values.
  - [x] 3.2 Indirect the large `ResourceRecord::Active` payload in `pw-database`, updating
    construction, matching, serialization, and persistence call sites while preserving encoded and
    stored compatibility tests.
  - [x] 3.3 Run package tests and package Clippy for `pw-database-client` and `pw-database`, then run
    `cargo clippy --workspace --all-targets -- -D warnings` and record every remaining diagnostic.

- [x] 4. Wire the migration enforcement and complete Clippy matrix into CI
  - References: Requirements 2.1, 2.2, 2.4, 3.3, 3.4, 7.3
  - [x] 4.1 Change `scripts/ci.sh` to run the ratcheted source-policy self-test/gate before tests,
    run workspace Clippy with all targets and denied warnings, and explicitly run the same Clippy
    policy using `crates/backend-dynamo/Cargo.toml`.
  - [x] 4.2 Make each command emit an unambiguous pass/fail/skip/blocked status, preserve non-zero
    failures, use `cargo test --workspace --no-fail-fast`, and add shell tests proving a missing or
    non-executed required command cannot be reported as passed.

- [x] 5. Convert Wave A leaf and shared packages to explicit `Result` handling
  - References: Requirements 1.1–1.6, 4.1–4.5, 7.1, 7.3, 7.4
  - [x] 5.1 Remove prohibited calls and lint overrides from `pw-errs`, `pw-backend-sql`,
    `pw-metrics`, `pw-scim`, `pw-mux`, `pw-tls`, `pw-session`, and `pw-upgrade`; convert tests to
    `pw_errs::Result` or `pw_test_support::TestResult` while preserving exact success/error
    assertions.
  - [x] 5.2 Apply the production error-policy table to `pw-supervisor` and `pw-debug`, including
    explicit handling of every fallible `let _ =` or `.ok()` sink and spawned-task result.
  - [x] 5.3 Run the ratchet plus package-scoped Clippy/tests for every Wave A package, then the
    workspace Clippy/test commands; remove Wave A paths from the temporary baseline only at zero.

- [x] 6. Convert backend implementations and conformance helpers
  - References: Requirements 1.1–1.6, 4.1–4.5, 5.1, 5.2, 7.1, 7.3, 7.4
  - [x] 6.1 Remove prohibited calls/allowances and explicitly handle result sinks in `pw-backend`,
    `pw-backend-sqlite`, `pw-backend-pg`, and their shared conformance tests, preserving exact CAS,
    watch, TTL, conflict, and failure assertions.
  - [x] 6.2 Perform the equivalent conversion in excluded `pw-backend-dynamo`, including its local
    conformance harness, without silently treating absent DynamoDB infrastructure as success.
  - [x] 6.3 Run each backend's scoped Clippy/tests (using `--manifest-path` for DynamoDB), the source
    ratchet, and the workspace gates; remove backend paths from the baseline only at zero.

- [x] 7. Convert identity, cryptography, configuration, and security-state crates
  - References: Requirements 1.1–1.6, 4.1–4.5, 6.3, 7.1, 7.3, 7.4
  - [x] 7.1 Remove prohibited calls/allowances and handle all material result sinks in
    `pw-identity`, `pw-ca`, `pw-config`, `pw-audit`, `pw-locks`, and `pw-inventory`; production
    authentication, credential, lock, and audit failures must propagate or fail closed.
  - [x] 7.2 Convert tests without weakening typed negative assertions, certificate/key identity
    checks, lock contention outcomes, audit durability checks, or asynchronous completion checks.
  - [x] 7.3 Run each package's scoped Clippy/tests, the ratchet, and workspace gates; remove these
    paths from the baseline only at zero.

- [x] 8. Convert database, web-user, and administrative state crates
  - References: Requirements 1.1–1.6, 4.1–4.5, 5.1, 7.1, 7.3, 7.4
  - [x] 8.1 Remove prohibited calls/allowances and explicitly handle result sinks in `pw-webuser`,
    `pw-database`, `pw-database-client`, and `pw-adminops`, retaining contextual typed errors at
    storage and authorization boundaries.
  - [x] 8.2 Preserve or add exact tests for missing records, conflicts, cross-instance updates,
    resource serialization, and administrative denial paths.
  - [x] 8.3 Run each package's scoped Clippy/tests, the ratchet, and workspace gates; remove these
    paths from the baseline only at zero.

- [x] 9. Convert policy, federation, and authentication-client libraries
  - References: Requirements 1.1–1.6, 4.1–4.5, 6.3, 7.1, 7.3, 7.4
  - [x] 9.1 Remove prohibited calls/allowances and handle material result sinks in `pw-rbac`,
    `pw-join`, `pw-federation`, `pw-sso`, `pw-webauthn`, `pw-websession`, and `pw-authclient`.
  - [x] 9.2 Preserve exact positive and negative assertions for policy denial, issuer/audience/state
    validation, replay/expiry, WebAuthn challenges, session invalidation, and join-task failures.
  - [x] 9.3 Run each package's scoped Clippy/tests, the ratchet, and workspace gates; remove these
    paths from the baseline only at zero.

- [ ] 10. Convert connector, recording, tunnel, and Pathways libraries
  - References: Requirements 1.1–1.6, 4.1–4.5, 5.3, 6.3, 7.1, 7.3, 7.4
  - [ ] 10.1 Remove prohibited calls/allowances and handle result sinks in `pw-connector`,
    `pw-recording`, `pw-tunnel`, `pw-pathways`, `pw-pathways-remote`, and `pw-pathways-egress`.
  - [ ] 10.2 Convert `pw-pathways-firecracker`, `pw-pathways-cloud-hypervisor`, `pw-pathways-qemu`,
    and `pw-pathways-kata`, ensuring absent runtimes yield an explicit ignored/blocked state rather
    than a successful early return.
  - [ ] 10.3 Preserve exact recording integrity, tunnel lifecycle, connector failure, runtime
    lifecycle, cleanup, and spawned-task assertions; run scoped and workspace gates and remove paths
    from the baseline only at zero.

- [x] 11. Convert authentication, proxy, and SSH services
  - References: Requirements 1.1–1.6, 4.1–4.5, 5.4, 6.3, 7.1, 7.3, 7.4
  - [x] 11.1 Remove prohibited calls/allowances and handle material result sinks in `pw-auth` and
    `pw-proxy`, splitting changes by source module and propagating authorization, credential,
    auditing, connection, and detached-task failures according to the production policy.
  - [x] 11.2 Perform the equivalent conversion in `pw-ssh`, preserving fail-closed certificate,
    principal, trust, channel, and command-execution behavior.
  - [x] 11.3 Run service-scoped Clippy/tests, the ratchet, and workspace gates; remove each complete
    service from the baseline only at zero.

- [ ] 12. Convert application, Kubernetes, Pathways, and web-admin services
  - References: Requirements 1.1–1.6, 4.1–4.5, 5.3, 6.3, 7.1, 7.3, 7.4
  - [ ] 12.1 Remove prohibited calls/allowances and handle result sinks in `pw-app`, `pw-kube`, and
    `pw-pathways-svc`, preserving lifecycle, cleanup, streaming, and background-task outcomes.
  - [x] 12.2 Convert `pw-webadmin` module by module, preserving authentication/authorization status,
    response payload, embedded UI, and async task assertions.
  - [ ] 12.3 Run service-scoped Clippy/tests, the ratchet, frontend checks where affected, and
    workspace gates; remove each complete service from the baseline only at zero.

- [ ] 13. Convert all binaries and add direct command-boundary tests
  - References: Requirements 1.1–1.6, 4.1–4.5, 5.5, 6.4, 7.1, 7.3, 7.4
  - [ ] 13.1 Refactor `pathward` command logic behind injectable library interfaces and remove
    prohibited calls/allowances/result sinks from `pathward`, `pathwardctl`, and `pathward-server`;
    add direct parsing, filesystem mode/path, response-failure, and kubeconfig assertions.
  - [ ] 13.2 Convert `pw-relay-bin`, `pw-connector-bin`, `pathways-host`, `pathway-agent`, and
    `pw-mock-bin`, explicitly propagating startup/shutdown, configuration, join, and I/O failures.
  - [ ] 13.3 Run binary-scoped Clippy/tests, the ratchet, and workspace gates; remove binary paths
    from the baseline only at zero.

- [ ] 14. Make PostgreSQL integration contracts mandatory and observable
  - References: Requirements 3.4, 4.2, 5.1, 5.6, 6.5, 7.3
  - [x] 14.1 Replace PostgreSQL early-success paths with an explicit integration feature/ignored
    owner and one canonical connection variable; add a runner script that provisions/checks the
    service and reports missing infrastructure as blocked.
  - [ ] 14.2 Execute shared backend conformance, cross-instance CAS/watch, database resource-store,
    and recording matrix tests in the PostgreSQL job, with assertions proving each suite actually
    ran and with no broad test filter.
  - [x] 14.3 Add runner self-tests for pass, test failure, missing service, and zero-tests-selected
    outcomes; verify the default unit job reports PostgreSQL tests as ignored rather than passed.

- [ ] 15. Add DynamoDB-Local conformance and watcher coverage
  - References: Requirements 2.2, 3.4, 5.2, 5.6, 6.3–6.5, 7.3
  - [x] 15.1 Implement shared backend conformance tests for `pw-backend-dynamo` against
    DynamoDB-Local, including conditional-write/CAS, TTL, watch ordering, conflict, and failure
    behavior.
  - [ ] 15.2 Implement and test Streams/fallback watcher behavior, including unavailable stream,
    resume/checkpoint, duplicate/out-of-order event, and cancellation paths.
  - [x] 15.3 Add a named runner that executes excluded-manifest Clippy and tests and distinguishes
    pass/fail/blocked/zero-tests; verify the default unit job cannot claim these tests passed.

- [ ] 16. Execute real Pathways runtime conformance jobs
  - References: Requirements 3.4, 5.3, 5.6, 6.5, 7.3
  - [ ] 16.1 Replace runtime-availability success returns with explicit prerequisites and lifecycle
    assertions for Firecracker, Cloud Hypervisor, QEMU, and Kata: create/start/inspect/stop/delete,
    cleanup after failure, and invalid configuration.
  - [ ] 16.2 Add compatible per-runtime runner scripts/jobs that validate KVM/containerd/runtime
    prerequisites, report absence as blocked, reject zero selected tests, and preserve each test's
    stdout/stderr evidence.
  - [ ] 16.3 Add runner self-tests for pass, lifecycle failure, missing prerequisite, and zero-test
    selection; verify default workspace tests report the runtime suites as ignored/feature-gated.

- [ ] 17. Complete mandatory SSH and CLI end-to-end contracts
  - References: Requirements 3.4, 4.1–4.4, 5.4–5.6, 6.3–6.5, 7.3, 7.4
  - [x] 17.1 Resolve the pinned `russh` certificate-auth test incompatibility and make the wire test
    authenticate with a valid OpenSSH certificate, open a channel, execute a command, and assert
    invalid trust, invalid principal, expiry, and identity-derivation rejection paths.
  - [ ] 17.2 Add `pathward` browser-token polling/success/expiry/response-failure tests and a local
    end-to-end SSH connection through `pathward-proxy-ssh`, asserting command output, exit status,
    filesystem permissions, and kubeconfig content.
  - [x] 17.3 Add named SSH/CLI runners that reject missing prerequisites and zero-test selection;
    verify the tests are mandatory in their owner jobs and explicit in the default job.

- [ ] 18. Add executable coverage and security-test regression gates
  - References: Requirements 4.3, 6.1–6.5, 7.3
  - [ ] 18.1 Pin `cargo-llvm-cov`, add scripts that produce workspace and per-package line/branch
    data for every executable workspace package, and merge only results from jobs recorded as
    executed; ignored/skipped/blocked tests must remain distinguishable.
  - [x] 18.2 Add a machine-checked coverage matrix mapping authentication, authorization,
    credential issuance, locks, audit durability, backend atomicity/watchers, and protocol identity
    criteria to named positive and negative tests plus their owning job/prerequisites; fail when a
    named test is absent or not selected.
  - [ ] 18.3 Record `coverage-baseline.json` from the first complete conforming run and implement a
    ratchet that fails on workspace or per-package line/branch regression, missing packages, changed
    tool versions, or incomplete contributing jobs unless an explicitly reviewed baseline update is
    supplied.

- [ ] 19. Cut over to the permanent zero gate and prove the complete invariant
  - References: Requirements 1.1–1.6, 2.1–2.4, 3.1–3.5, 4.1–4.5, 5.1–5.6, 6.1–6.5, 7.3–7.5
  - [ ] 19.1 Delete the temporary no-panic baseline and migration mode from CI; make the absolute
    zero-match scanner the permanent gate and prove it prints all violations and rejects prohibited
    calls and lint overrides in every first-party target class.
  - [ ] 19.2 Finalize `scripts/ci.sh` ordering: source policy, workspace and DynamoDB Clippy,
    workspace tests with no fail-fast, coverage/matrix ratchets, then existing supply-chain checks;
    require every named infrastructure job and reject blocked/skipped mandatory contracts.
  - [ ] 19.3 Run and capture the final evidence: scanner self-tests and zero scan,
    `cargo clippy --workspace --all-targets -- -D warnings`, excluded DynamoDB Clippy, workspace and
    excluded-package tests, every named integration job, and the coverage ratchets.
  - [ ] 19.4 Re-run the original code-review checks across every Cargo module; confirm zero blocking
    findings, no weakened/deleted/hidden tests, direct or named integration coverage for executable
    packages, and resolution of every Requirement 1–7 criterion.
