---
schema_version: 1
id: OKF-YKP5C6BYEN42
type: requirement
---

# Requirements Document

## Problem

Today the only way a node, relay, or bot bootstraps trust with PathWarden is a shared bearer secret — either a static configured join token or an admin-minted per-relay token. Shared secrets must be distributed to every joiner, can leak in transit or at rest, and undercut the security narrative against Teleport (16+ delegated, secretless join methods). This feature adds PathWarden's first delegated join method: Kubernetes ServiceAccount JWT.

A pod running in Kubernetes already carries a projected ServiceAccount token — a short-lived JWT signed by the cluster and carrying the pod's ServiceAccount identity. PathWarden can verify that token offline against the cluster's published JWKS and bind the grant to specific `namespace:serviceaccount` identities. No secret is distributed and none can leak: the joiner proves its identity cryptographically. This is cheap to build (it reuses the existing JWKS-verification seam in `crates/sso`), and it is a large win for the Helm-native deploy story where every PathWarden agent is itself a Kubernetes pod.

Scope (MVP — "one delegated join method"): offline static-JWKS validation. The operator supplies the cluster's JWKS, issuer, and required audience (obtained once via `kubectl get --raw /openid/v1/jwks` and `/.well-known/openid-configuration`); grants are bound to an allowlist of `namespace:serviceaccount` subjects and wired into the existing `/auth/v1/join` endpoint via a declared join method. The existing secret-token path is unchanged.

Non-goals (deferred, documented not silently dropped): in-cluster TokenReview API validation (needs a Kubernetes API client + RBAC); live OIDC discovery over HTTP at join time (the JWKS is configured statically to avoid a network dependency and SSRF surface at bootstrap); AWS IAM join (the gameplan's "second" delegated method); admin-minted/dynamic Kubernetes join tokens; single-use semantics (a pod legitimately rejoins on restart — bound-token expiry bounds the replay window).

## Requirements

### Requirement 1 — Offline ServiceAccount-JWT signature and claim validation

#### User Story: As a platform operator, I want a Kubernetes pod to bootstrap using its own ServiceAccount token, so that I never distribute or store a shared join secret.

#### Acceptance Criteria

[REQ-153] WHEN a join request declares the Kubernetes method THEN the auth server SHALL verify the presented ServiceAccount JWT's signature against the configured static JWKS before granting any roles.
[REQ-154] IF the presented JWT's signature verifies against no key in the configured JWKS THEN the auth server SHALL deny the join.
[REQ-155] WHEN verifying the JWT THEN the auth server SHALL reject a token whose `iss` claim does not equal the configured issuer.
[REQ-156] WHEN verifying the JWT THEN the auth server SHALL reject a token whose `aud` claim does not contain the configured required audience.
[REQ-157] WHEN verifying the JWT THEN the auth server SHALL reject a token whose `exp` claim is in the past.
[REQ-168] WHEN verifying the JWT THEN the auth server SHALL constrain the accepted signature algorithm to the algorithm of the matched JWKS key so that a token whose header selects a different algorithm is rejected.

### Requirement 2 — ServiceAccount subject allowlist binding

#### User Story: As a security-conscious operator, I want each Kubernetes join token to grant roles only to explicitly named ServiceAccounts, so that any pod in the cluster cannot bootstrap arbitrary authority.

#### Acceptance Criteria

[REQ-158] WHEN a validated JWT's ServiceAccount subject matches an entry in the token's configured `namespace:serviceaccount` allowlist THEN the auth server SHALL grant the token's configured roles.
[REQ-159] IF the validated JWT's ServiceAccount subject is not in the configured allowlist THEN the auth server SHALL deny the join.
[REQ-160] WHEN a Kubernetes join token's subject allowlist is empty THEN the auth server SHALL deny every join attempt against it.

### Requirement 3 — Method routing that preserves the secret-token path

#### User Story: As a maintainer, I want the delegated method to sit alongside the existing secret path without changing it, so that current joins behave identically.

#### Acceptance Criteria

[REQ-161] WHEN a join request omits a method or declares the token method THEN the auth server SHALL validate it through the existing secret-token path unchanged.
[REQ-162] IF a join request declares the Kubernetes method but no Kubernetes join token is configured THEN the auth server SHALL deny the join.

### Requirement 4 — Granted authority parity

#### User Story: As an operator, I want a Kubernetes join to grant the same kind of bootstrap credential a token join grants, so that downstream services treat the two identically.

#### Acceptance Criteria

[REQ-163] WHEN a Kubernetes join succeeds THEN the auth server SHALL issue a bootstrap certificate carrying exactly the roles configured on the matched Kubernetes join token.

### Requirement 5 — Audit without secret leakage

#### User Story: As an auditor, I want every Kubernetes join outcome recorded with the acting ServiceAccount, so that I can attribute bootstraps without exposing bearer material.

#### Acceptance Criteria

[REQ-164] WHEN a Kubernetes join succeeds THEN the auth server SHALL emit an audit event recording the join method and the matched ServiceAccount subject.
[REQ-165] IF a Kubernetes join fails THEN the auth server SHALL emit a join-failure audit event whose recorded reason does not contain the raw JWT.

### Requirement 6 — Rate-limiting and safety-gate parity

#### User Story: As an operator, I want the delegated method held to the same abuse and code-quality gates as the rest of the auth surface, so that it introduces no regression.

#### Acceptance Criteria

[REQ-166] WHEN Kubernetes join attempts arrive THEN the auth server SHALL apply the same per-IP rate limiting it applies to secret-token joins.
[REQ-167] WHEN this feature is built THEN it SHALL introduce no `unwrap`, `expect`, or `panic` outside `#[cfg(test)]` so that the workspace no-panic gate and `cargo clippy --workspace --all-targets -- -D warnings` stay clean.

## Success Metrics

TODO

## Risks

TODO

## Assumptions

TODO

