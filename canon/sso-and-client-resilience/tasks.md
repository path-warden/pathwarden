---
schema_version: 1
id: OKF-8R4V66RJ1CV8
type: roadmap
---

# SSO and Client Resilience Implementation Plan

## Outcomes

- Relay and connector processes recover from ordinary server restarts without client process restart while permanent identity failures remain terminal.
- One typed, atomic SSO connector registry serves administration, diagnostics, and live login.
- OIDC is fail-closed and production-hardened; Okta OIDC, GitHub OAuth, SAML, delegated MFA, and logout policies have protocol-level conformance evidence.
- Operators receive secret-safe health, metrics, diagnostics, audit events, and documented recovery guarantees.

## Initiatives

- [ ] RES-001: Introduce typed retry and terminal-failure contracts with deterministic timing and cancellation tests. Covers REQ-001, REQ-002, REQ-006, REQ-010, REQ-011, REQ-013, REQ-016, and REQ-027.
- [ ] RES-002: Add secret-safe lifecycle status models for health, diagnostics, and metrics. Covers REQ-034, REQ-049, and REQ-050.
- [ ] RES-003: Implement connector bot credential supervision, expiry scheduling, and atomic publication. Covers REQ-001 through REQ-004, REQ-010, REQ-024, and REQ-025.
- [ ] RES-004: Supervise application credential slots independently in both resilience modes. Covers REQ-005 through REQ-008, REQ-010, and REQ-023 through REQ-025.
- [ ] RES-005: Supervise required local-forward listeners and publish unready before terminal exit. Covers REQ-003, REQ-009, REQ-010, REQ-023, and REQ-049.
- [ ] RES-006: Cut the connector binary over to `CredentialSupervisor` and remove duplicated lifecycle policy. Covers REQ-001 through REQ-010, REQ-023 through REQ-025, REQ-049, and REQ-050.
- [ ] RES-007: Add atomic relay identity publication, renewal, authenticated CA refresh, and terminal expiry policy. Covers REQ-015 through REQ-017 and REQ-025.
- [ ] RES-008: Retry transient relay bootstrap with finite stage deadlines and terminal failure classification. Covers REQ-012 through REQ-014, REQ-022, and REQ-025.
- [ ] RES-009: Implement jittered relay reconnect, fresh DNS resolution, and dead-tunnel invariant preservation. Covers REQ-011, REQ-014, REQ-019, REQ-021, and REQ-027.
- [ ] RES-010: Publish an immediate inventory heartbeat before relay readiness and separate liveness. Covers REQ-020, REQ-021, REQ-049, and REQ-050.
- [ ] RES-011: Cut every relay caller over to `RelaySupervisor` while preserving immutable rollout semantics. Covers REQ-011 through REQ-021, REQ-049, and REQ-050.
- [ ] RES-012: Prove restart recovery with unchanged client process identifiers in a fault-injection fixture. Covers REQ-011 through REQ-027.
- [ ] RES-013: Define versioned typed connector resources with validated secret references and secret-free projections. Covers REQ-028, REQ-034, REQ-051, REQ-053, REQ-055, and REQ-058.
- [ ] RES-014: Implement atomic `ProviderRegistry` snapshots across static and backend connector sources. Covers REQ-031 through REQ-034.
- [ ] RES-015: Cut administration and login over to typed connector resources and remove opaque representations. Covers REQ-028, REQ-031 through REQ-034, REQ-046, and REQ-047.
- [ ] RES-016: Implement single-use connector-revision-bound login transaction state with PKCE and MFA context. Covers REQ-035, REQ-043, REQ-044, and REQ-058.
- [ ] RES-017: Centralize bounded OIDC discovery, exchange, JWKS HTTP, issuer, and client-authentication behavior. Covers REQ-036 through REQ-039, REQ-051, and REQ-052.
- [ ] RES-018: Add PKCE, strict token verification, bounded JWKS caching, and single-flight key rotation. Covers REQ-035 and REQ-040 through REQ-042.
- [ ] RES-019: Enforce explicit fail-closed role resolution and secret-free verified session traits. Covers REQ-028 through REQ-030, REQ-044, and REQ-045.
- [ ] RES-020: Wire the hardened OIDC adapter end to end and remove duplicate callback logic. Covers REQ-028 through REQ-045.
- [ ] RES-021: Add staged secret-safe SSO connector diagnostics with actionable categories. Covers REQ-046 and REQ-054.
- [ ] RES-022: Emit complete categorized and redacted SSO lifecycle audit events. Covers REQ-047.
- [ ] RES-023: Publish bounded SSO metrics and authenticated connector/relay readiness telemetry. Covers REQ-048 through REQ-050.
- [ ] RES-024: Add the Okta validation profile and deterministic OIDC conformance fixtures. Covers REQ-051 and REQ-052.
- [ ] RES-025: Add the GitHub authenticated identity, organization, and team provider adapter. Covers REQ-053 and REQ-054.
- [ ] RES-026: Qualify and pin a maintained SAML verifier against an adversarial XML corpus. Covers REQ-055 through REQ-057.
- [ ] RES-027: Implement validated SAML metadata, response, replay, mapping, and trust-rotation behavior. Covers REQ-055 through REQ-057.
- [ ] RES-028: Enforce provider-delegated OIDC or SAML MFA context and represent Duo only upstream. Covers REQ-058 and REQ-059.
- [ ] RES-029: Apply explicit upstream logout and account-disablement local-session revocation policy. Covers REQ-060.
- [ ] RES-030: Complete canonical operator and security documentation and remove obsolete examples. Covers REQ-009, REQ-018, REQ-025, REQ-028, and REQ-046 through REQ-060.
- [ ] RES-031: Remove obsolete code paths and run focused, workspace, Clippy, and Pyra release validation. Covers REQ-001 through REQ-060.

## Success Measures

- The restart fault-injection scenario restores relay and new connector-forward traffic while preserving both client process identifiers.
- Deterministic tests prove retry classification and timing, expiry scheduling, atomic publication, cancellation, and resilient/non-resilient behavior.
- No SSO callback can issue a session for replayed or mismatched state, invalid tokens, insufficient MFA context, empty roles, or raw provider groups.
- OIDC, Okta, GitHub, and SAML conformance suites cover their security and interoperability contracts before support is documented.
- Secret-safety tests cover public errors, logs, audit records, metrics, diagnostics, resource views, and session persistence.

## Assumptions

- Restart recovery retains the durable backend, encryption key, cluster identity, endpoint, and applicable join policy.
- Recovery applies to tunnels and new forwarded connections, not replay of interrupted application streams.
- Static SSO connectors remain a validated startup source but names are globally unique across static and backend resources.
- Okta uses the generic OIDC engine, and Duo is an upstream OIDC or SAML provider.

## Risks

- SAML XML signature validation is the largest new attack surface; RES-026 blocks activation until a maintained verifier passes the adversarial corpus.
- Backend-driven connector activation can expose partial or secret-bearing state; immutable snapshots and explicit secret-free projections are mandatory.
- Retry can mask permanent authorization failures; all retry decisions depend on typed boundary classification.
- Aggressive readiness can create orchestration churn; recoverable backoff remains live but unready.
- Real providers can drift independently of deterministic fixtures; opt-in provider smoke tests detect drift without making CI nondeterministic.

## Related Requirements

- OKF-KH91573Y4CQB
- OKF-PTQZ2GNGT7Y7
- OKF-Q0G2YJMGWPPW
- OKF-WRJ7BBR19ECH

## Related Designs

- OKF-8N89ZZ9ZMDV9
- OKF-NSD3GGT2AGZN

