---
schema_version: 1
id: OKF-FD2GT3K98NQY
type: requirement
---

# Requirements Document

## Problem

Phase 3 #15 of the internal v1.0.0 gameplan: **load/soak validation**. PathWarden's HA story — Postgres-backed leader election, `NOTIFY`-driven fan-out, reverse-tunnel relays across multiple server instances — is a load-bearing part of the compliance pitch, but it is currently unquantified: there is no repeatable way to drive sustained tunnel/session churn, watch the cluster hold up, and publish numbers (relays × sessions × instances). A buyer evaluating PathWarden for production has to take stability on faith.

This spec builds a **repeatable load/soak harness** and a **measurement methodology** so those numbers can be produced and published. It drives the real binaries (`pathward-server`, `relay`, `connector`, `pathward-mock`, `pathwardctl`) exactly as the e2e harness does, provisions a configurable fleet of relays, sustains session churn for a configured duration, samples the server's `/metrics` and process liveness, and emits a pass/fail summary against thresholds.

**Scope decision (agreed):** this deliverable is the *harness + methodology*, validated by a **local single-instance smoke run**. Publishing real **multi-instance Postgres-HA** numbers requires a live PG-HA environment that is out of scope for this sandbox; the harness is built to run there, and the methodology documents exactly how, with results recorded as "not yet measured" until produced in that environment.

Non-goals (documented, not silently dropped): standing up Postgres or a multi-instance cluster within this repo's test sandbox; a continuous performance-regression gate in CI (the smoke run is a fast liveness check, not a benchmark threshold enforced per-commit); micro-benchmarks of individual functions (this is system-level soak, not `cargo bench`).

## Requirements

### Requirement 1 — Parameterized load/soak harness

#### User Story: As a maintainer, I want one script that stands up a cluster and drives a configurable load, so that I can reproduce a soak run on demand.

#### Acceptance Criteria

[REQ-234] A harness script (`scripts/soak.sh`) SHALL boot a `pathward-server`, provision a configurable number of relays, and drive a configurable number of concurrent sessions for a configurable duration, taking those parameters from environment variables or flags with documented defaults.
[REQ-235] WHEN the harness finishes THEN it SHALL tear down every process it started (server, relays, connectors, traffic generators), leaving no orphaned processes or listeners.
[REQ-236] The harness SHALL fail with a clear message and non-zero exit if a required binary is missing or the server does not become ready within a bounded timeout.

### Requirement 2 — Sustained churn, not just steady state

#### User Story: As a maintainer, I want the load to exercise continuous tunnel and session churn, so that the soak surfaces leaks and instability that steady-state traffic would hide.

#### Acceptance Criteria

[REQ-237] The harness SHALL continuously establish and tear down sessions over the run duration (churn), rather than opening a fixed set once and holding them idle.
[REQ-238] The harness SHALL drive traffic through the reverse-tunnel data path (relay/connector + `pathward-mock`) so that tunnel establishment and teardown are exercised, not only the auth API.

### Requirement 3 — Metrics capture and pass/fail summary

#### User Story: As a maintainer, I want the run to report measured numbers and a verdict, so that a soak result is objective rather than a subjective "it seemed fine".

#### Acceptance Criteria

[REQ-239] The harness SHALL sample the server's `/metrics` endpoint and process liveness at intervals over the run and record the series.
[REQ-240] WHEN the run completes THEN the harness SHALL emit a summary reporting the configured scale (relays × sessions × instances × duration), the observed counts (e.g. joins, sessions, errors), and a PASS/FAIL verdict against documented thresholds (server stayed live, error rate under threshold).
[REQ-241] IF the server exits, stops responding on `/metrics`, or the observed error rate exceeds the threshold during the run THEN the harness SHALL report FAIL with the offending measurement.

### Requirement 4 — Multi-instance Postgres-HA mode (numbers deferred)

#### User Story: As a maintainer, I want the harness to support pointing multiple instances at one Postgres, so that HA behavior can be measured in a real environment.

#### Acceptance Criteria

[REQ-242] The harness SHALL support a multi-instance mode that starts N server instances against a shared `PATHWARD_PG_URL` with `PATHWARD_MULTI_INSTANCE=true`, gated behind a flag/env so single-instance is the default.
[REQ-243] WHEN multi-instance mode is requested but no `PATHWARD_PG_URL` is configured THEN the harness SHALL exit with a clear message rather than silently falling back to single-instance.
[REQ-244] The multi-instance mode SHALL support an optional leader-disruption step (terminating one instance mid-run) so that failover can be observed, documented as the method for measuring failover time.

### Requirement 5 — Local single-instance smoke run

#### User Story: As a maintainer, I want a fast local smoke mode, so that the harness itself is proven to work without a Postgres cluster.

#### Acceptance Criteria

[REQ-245] The harness SHALL support a short-duration single-instance smoke run using the default (non-Postgres) backend that completes quickly and returns PASS on a healthy build.
[REQ-246] The smoke run SHALL exercise the full path (boot → provision relay → drive churned sessions → sample metrics → summary) so that a regression in any stage is caught.

### Requirement 6 — Methodology documentation

#### User Story: As an evaluator, I want documented methodology and results, so that I can trust and reproduce the published numbers.

#### Acceptance Criteria

[REQ-247] A methodology document SHALL describe the measurement matrix (relays × sessions × instances), what each metric means, the thresholds, and how to run the harness against a real Postgres-HA environment.
[REQ-248] The document SHALL record the multi-instance HA results as explicitly "not yet measured (requires a live PG-HA environment)" rather than presenting unmeasured or fabricated numbers, and SHALL state where measured numbers will be published.

### Requirement 7 — Gate and verification

#### User Story: As a maintainer, I want this work to leave the build green, so that adding the harness never regresses the code quality bar.

#### Acceptance Criteria

[REQ-249] WHEN this work is complete THEN `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, and `scripts/check-no-panic.sh` SHALL all pass, and the local smoke run SHALL return PASS.
[REQ-250] Any new Rust code SHALL contain no `unwrap`/`expect`/`panic!` outside `#[cfg(test)]` and SHALL keep the no-panic gate clean.

## Success Metrics

TODO

## Risks

TODO

## Assumptions

TODO

