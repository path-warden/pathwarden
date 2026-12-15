---
schema_version: 1
id: OKF-1JMDBJ6XZKN9
type: requirement
---

# Requirements Document

## Problem

TODO

## Requirements

### Requirement 1 — Per-role session TTL declaration

#### User Story: As a cluster administrator, I want to declare a maximum session lifetime on individual roles, so that high-privilege roles issue short-lived credentials without shortening every role.

#### Acceptance Criteria

[REQ-123] WHEN an administrator defines or updates a role THEN the system SHALL accept an optional `session_ttl` duration (in seconds) on that role.
[REQ-124] IF a role omits `session_ttl` THEN the system SHALL treat that role as imposing no cap beyond the existing global `TtlCaps`.
[REQ-125] WHEN a role definition is persisted and reloaded THEN a present `session_ttl` SHALL round-trip unchanged, and an absent one remain absent.
[REQ-126] IF a `session_ttl` of zero is supplied THEN the system SHALL reject the role definition as invalid rather than treating zero as uncapped.

### Requirement 2 — Effective TTL is the minimum across the caller's roles

#### User Story: As a security engineer, I want a user's credential lifetime bounded by the most restrictive role they hold, so that adding a privileged role can only tighten, never loosen, their session lifetime.

#### Acceptance Criteria

[REQ-127] WHEN the system issues a credential for a caller THEN the effective maximum TTL SHALL be the minimum of the applicable global `TtlCaps` value and every `session_ttl` present on the caller's roles.
[REQ-128] WHEN a caller holds multiple roles that each declare `session_ttl` THEN the smallest of those values SHALL bound the credential.
[REQ-129] WHEN a caller holds only roles that omit `session_ttl` THEN the effective cap SHALL equal the global `TtlCaps` value.
[REQ-130] WHEN a caller requests a TTL longer than the effective cap THEN the system SHALL clamp the issued credential to the effective cap.
[REQ-131] WHEN a caller requests a TTL shorter than the effective cap THEN the system SHALL honor the shorter requested TTL.
[REQ-132] IF a role held by the caller cannot be resolved from the role store at issue time THEN the system SHALL fail closed and deny that credential request.

### Requirement 3 — MFA-verified step-up cert issuance

#### User Story: As an end user accessing a sensitive resource, I want to prove presence with my security key and receive a short-lived certificate marked as MFA-verified, so that I can reach resources that require per-session MFA.

#### Acceptance Criteria

[REQ-133] WHEN a caller completes a WebAuthn assertion against a valid, unexpired challenge on the step-up issuance path THEN the system SHALL issue a certificate carrying a tamper-evident `MFAVerified` claim.
[REQ-134] WHEN a step-up assertion fails verification THEN the system SHALL deny issuance without emitting any certificate that carries the `MFAVerified` claim.
[REQ-135] WHEN a WebAuthn challenge has already been consumed by a prior successful step-up THEN the system SHALL reject any second attempt to reuse that challenge.
[REQ-136] WHEN a WebAuthn challenge has expired THEN the system SHALL reject the step-up and deny issuance.
[REQ-137] WHEN a certificate is issued through the ordinary (non-step-up) path THEN it SHALL NOT carry the `MFAVerified` claim.
[REQ-138] WHEN a certificate carrying the `MFAVerified` claim is parsed THEN the claim SHALL decode via the same custom-OID mechanism, on the project's PEN arc, that encodes every other identity fact.
[REQ-139] WHEN the `MFAVerified` claim is stamped THEN it SHALL be bound to this issuance so the claim cannot be lifted from one certificate and asserted for another identity.

### Requirement 4 — Roles can require per-session MFA, enforced fail-closed

#### User Story: As a cluster administrator, I want to mark a role as requiring per-session MFA, so that holders of that role are denied access unless their certificate proves a fresh MFA step-up.

#### Acceptance Criteria

[REQ-140] WHEN an administrator defines or updates a role THEN the system SHALL accept an optional `require_mfa` flag on that role.
[REQ-141] IF a role omits `require_mfa` THEN the system SHALL treat it as not requiring MFA (default false).
[REQ-142] WHEN an access decision is made for a caller holding at least one role with `require_mfa` set THEN the system SHALL deny access unless the caller's certificate carries a valid `MFAVerified` claim.
[REQ-143] WHEN a caller holding a `require_mfa` role presents a certificate without the `MFAVerified` claim THEN the system SHALL deny access at the same fail-closed authorization gate that enforces other RBAC decisions.
[REQ-144] WHEN a caller holds only roles that do not set `require_mfa` THEN the `MFAVerified` claim's presence or absence SHALL NOT by itself change the access decision.
[REQ-145] WHEN a role definition with `require_mfa` is persisted and reloaded THEN the flag SHALL round-trip unchanged.

### Requirement 5 — Auditability and observability

#### User Story: As a compliance auditor, I want MFA step-ups and MFA-denied access recorded, so that I can evidence per-session MFA enforcement.

#### Acceptance Criteria

[REQ-146] WHEN a step-up issuance succeeds THEN the system SHALL emit an audit event recording the verified user identity and that MFA was satisfied.
[REQ-147] WHEN access is denied specifically because a required `MFAVerified` claim was absent THEN the system SHALL emit an audit event distinguishable from an ordinary RBAC denial.
[REQ-148] WHEN a step-up issuance is denied due to a failed, reused, or expired challenge THEN the system SHALL emit an auth-failure audit event that does not leak the challenge or assertion material.

### Requirement 6 — Compatibility, safety, and quality gates

#### User Story: As a maintainer, I want these additions to preserve existing behavior and the project's quality bar, so that deployments upgrade without surprises.

#### Acceptance Criteria

[REQ-149] WHEN an existing deployment upgrades with role definitions that predate this feature THEN those roles SHALL continue to parse and behave exactly as before.
[REQ-150] WHEN certificates issued before this feature (without an `MFAVerified` claim) are parsed THEN they SHALL continue to parse and be treated as not MFA-verified.
[REQ-151] WHEN this feature is built THEN `cargo clippy --workspace --all-targets -- -D warnings` and the no-panic gate SHALL remain clean, with no `unwrap`/`expect`/`panic` outside `#[cfg(test)]`.
[REQ-152] WHEN the feature is implemented THEN each new behavior SHALL be covered by unit tests asserting specific decisions, including the boundary and fail-closed cases above.

## Success Metrics

TODO

## Risks

TODO

## Assumptions

TODO

