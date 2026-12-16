---
schema_version: 1
id: OKF-VH63BPJ4MQJ8
type: requirement
---

# Requirements Document

## Problem

Phase 2 #11 of the internal v1.0.0 gameplan: **docs as product**. PathWarden's target buyer is the compliance-driven SMB/mid-market team leaving Teleport, and for that buyer the documentation *is* part of the product — it is how they evaluate trust, estimate switch cost, and satisfy an auditor. Yet the only account of PathWarden's capabilities that exists today is the matrix in the internal v1.0.0 gameplan, and it is **stale**: it predates durable session recording with web playback (#7), per-role session TTL and per-session MFA-gated cert issuance (#8), the Kubernetes ServiceAccount delegated join (#9), and the Teleport importer (#10).

An evaluator reading the current repo has no accurate, self-contained account of what v1.0 actually does, how to stand it up, how to operate it safely, or what its security posture is. This spec delivers the v1.0 documentation surface — a quickstart (single binary + Helm), an admin guide, a threat model, a refresh of the existing `ARCHITECTURE.md`/`README.md`, and an honest, verified "PathWarden vs Teleport" comparison.

The organizing discipline is *verification*: the value of these documents is that their claims are true. Prose comparisons and quickstarts rot — a renamed flag or removed command turns a helpful doc into a support burden and an honesty problem for a product whose entire wedge is transparency. So, following the precedent set by the Teleport migration guide (#10), every document that makes a concrete, checkable claim about the software — a CLI flag, a command, a configuration key, or the presence of a capability — is guarded by an automated drift-check test derived from the real code surface.

Non-goals (documented, not silently dropped): a formal external security audit (that is a v1.x trust milestone, Phase 3 #17); a documentation site / static-site generator (the docs are Markdown in-repo for v1.0); tutorials for capabilities PathWarden does not ship (database/desktop access, SAML).

## Requirements

### Requirement 1 — Verified "PathWarden vs Teleport" comparison

#### User Story: As an engineer evaluating a move off Teleport, I want an honest side-by-side of what PathWarden does and does not do, so that I can trust the project and scope my migration without being oversold.

#### Acceptance Criteria

[REQ-187] The comparison page SHALL present a capability matrix covering the axes in the gameplan matrix (SSH, Kubernetes, app access, session recording and playback, short-lived certs, RBAC and locks, audit, OIDC, SAML, MFA/WebAuthn, per-session MFA, machine identity, delegated join, federation, HA, access requests, web console).
[REQ-188] WHEN the page marks a PathWarden capability as present THEN that claim SHALL correspond to a shipped symbol, endpoint, CLI flag, or test in the repository.
[REQ-189] The page SHALL reflect the current verified state — durable recording with playback, per-session MFA, and the Kubernetes ServiceAccount join present; database and desktop access, SAML, and access requests absent — rather than the stale gameplan matrix.
[REQ-190] WHEN a capability is partial or absent THEN the page SHALL state that plainly without presenting roadmap language as present fact.
[REQ-191] A drift-check test SHALL fail if the comparison page names a `pathwardctl` or `pathward-server` command or flag that the corresponding CLI parser does not accept.

### Requirement 2 — Quickstart (single binary and Helm)

#### User Story: As a new operator, I want to get a working PathWarden cluster and reach one resource in minutes, so that I can evaluate it before committing to a migration.

#### Acceptance Criteria

[REQ-192] The quickstart SHALL document a single-binary local path: launching `pathward-server`, bootstrapping the first admin, and issuing a credential with `pathwardctl`.
[REQ-193] The quickstart SHALL document a Helm path using the chart at `deploy/helm/pathwarden`, including the minimum values required to boot.
[REQ-194] WHEN the quickstart shows a configuration key THEN that key SHALL be a real `PATHWARD_*` environment variable or a real chart value present in `values.yaml`/`values.schema.json`.
[REQ-195] A drift-check test SHALL fail if the quickstart names a `PATHWARD_*` environment variable that no crate or binary reads.

### Requirement 3 — Admin guide

#### User Story: As an operator running PathWarden in production, I want one reference for configuring auth, roles, joins, SSO, recording, and session limits, so that I can administer the cluster without reading source.

#### Acceptance Criteria

[REQ-196] The admin guide SHALL document the server configuration surface grouped by section (auth, proxy, ssh, kube, app, recording, pathways, federation, sso) with the real `PATHWARD_*` variable names.
[REQ-197] The admin guide SHALL document role authoring against the `pw_rbac::Role` model (resources, actions, label selectors, `session_ttl`, `require_mfa`) and how roles are applied via `POST /auth/v1/roles`.
[REQ-198] The admin guide SHALL document the available join methods — static/dynamic token and the Kubernetes ServiceAccount join — with their configuration variables.
[REQ-199] The admin guide SHALL document session controls, covering per-role session TTL resolution and MFA-gated (per-session MFA) issuance.
[REQ-200] A drift-check test SHALL fail if the admin guide names a `PATHWARD_*` variable or an auth API route that does not exist in the code.

### Requirement 4 — Threat model

#### User Story: As a security reviewer or auditor, I want a written threat model, so that I can assess PathWarden's trust boundaries and residual risks against my compliance requirements.

#### Acceptance Criteria

[REQ-201] The threat model SHALL enumerate the assets (CA keys, certificates, audit log, backend state, session recordings), the trust boundaries, and the adversaries considered.
[REQ-202] The threat model SHALL map each primary threat to the concrete mitigation present in the code (for example fail-closed RBAC, sealed CA keys, per-hop cert re-verification, source-IP pinning, lock-based live teardown, and the no-panic/no-unsafe posture).
[REQ-203] The threat model SHALL state residual risks and explicit non-goals for v1.0 (no external audit yet; database and desktop access out of scope) so the posture is not overstated.
[REQ-204] The threat model SHALL cross-reference the trust-boundary section of `ARCHITECTURE.md` rather than contradict it.

### Requirement 5 — ARCHITECTURE and README refresh

#### User Story: As a developer or evaluator reading the repo's front door, I want the top-level docs to reflect what v1.0 actually ships, so that my first impression of the project is accurate.

#### Acceptance Criteria

[REQ-205] `ARCHITECTURE.md` SHALL be updated so its component catalog and key flows reflect the shipped Phase 1 capabilities (durable recording, per-session MFA, Kubernetes ServiceAccount join).
[REQ-206] `README.md` SHALL link to the new documentation set (quickstart, admin guide, threat model, comparison, migration guide) from a discoverable documentation index.
[REQ-207] WHEN the README or ARCHITECTURE describes capability status THEN it SHALL NOT present a still-pending capability as already shipped.

### Requirement 6 — Documentation index and drift-check discipline

#### User Story: As a maintainer, I want the documentation set indexed and its checkable claims guarded by tests, so that the docs stay honest as the code evolves.

#### Acceptance Criteria

[REQ-208] A `docs/` index (`docs/README.md`) SHALL list every document in the v1.0 set with a one-line description and link, including the existing migration guide.
[REQ-209] Each new document that asserts concrete CLI flags, commands, or `PATHWARD_*` configuration keys SHALL have an associated drift-check test, extending the pattern established for the migration guide.
[REQ-210] The drift-check tests SHALL derive their expectations from the real code surface (CLI parser, env-var readers, route table) rather than a hand-maintained duplicate list.

### Requirement 7 — Gate and verification

#### User Story: As a maintainer, I want the documentation work to leave the build green, so that adding docs never regresses the code quality bar.

#### Acceptance Criteria

[REQ-211] WHEN the documentation work is complete THEN `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, and `scripts/check-no-panic.sh` SHALL all pass.
[REQ-212] Any drift-check test code added SHALL keep the no-panic gate clean, using no `unwrap`/`expect`/`panic!` outside `#[cfg(test)]` modules.

## Success Metrics

TODO

## Risks

TODO

## Assumptions

TODO

