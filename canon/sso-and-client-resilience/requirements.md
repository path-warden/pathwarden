---
schema_version: 1
id: OKF-KH91573Y4CQB
type: requirement
---

# SSO and Client Resilience Requirements

## Problem

Pathwarden's relay can reconnect after an ordinary server restart, but the guarantee is inferred from a low-level retry loop rather than proven end to end. Relay bootstrap, identity renewal, CA refresh, endpoint reconciliation, and readiness are incomplete. The connector has no persistent reverse tunnel and can serve new local-forward connections after a short outage, but its credential renewal and per-application refresh behavior does not conform to `OKF-WRJ7BBR19ECH` REQ-042, REQ-050, and REQ-051.

Pathwarden also has a useful generic OIDC authorization-code flow, but it lacks production protocol hardening, fail-closed role resolution, one operational connector source of truth, provider conformance testing, lifecycle audit, and operator diagnostics. Okta can be configured as generic OIDC but is unproven. GitHub OAuth, native SAML, and provider-delegated SSO MFA are absent.

This specification turns the findings of a private SSO and restart-resilience analysis (kept outside this repository) into testable requirements. It deepens the existing modules instead of reproducing Teleport's implementation structure.

## Requirements

### Connector credential lifecycle — P0

- [REQ-001] WHEN connector bot credential renewal fails with a transient error THEN the connector MUST retry at delays of 1, 2, 4, 8, 16, 32, and 60 seconds before terminating after the seventh failed attempt.
- [REQ-002] WHEN renewal reports a generation mismatch, revocation, lock, invalid identity, or authorization denial THEN the connector MUST terminate without attempting token rejoin.
- [REQ-003] WHEN renewed bot credentials are persisted THEN the connector MUST replace the prior credential set atomically only after the complete new set has been validated.
- [REQ-004] WHEN a connector schedules bot renewal THEN it MUST derive the deadline from the authenticated certificate's expiry while preserving any stricter configured renewal interval.
- [REQ-005] WHEN an application credential approaches expiry THEN the connector MUST begin refresh no later than 30 seconds before expiry.
- [REQ-006] WHEN resilient sessions are enabled and one application's issuance fails THEN the connector MUST retry that application independently with exponential backoff from 2 seconds to a maximum of 5 minutes.
- [REQ-007] WHEN resilient sessions are enabled and one application is retrying THEN the connector MUST continue refreshing and serving every unaffected application.
- [REQ-008] WHEN resilient sessions are disabled and an application credential operation fails THEN the connector MUST terminate with a nonzero exit status.
- [REQ-009] WHEN a required local-forward listener exits unexpectedly THEN the connector MUST mark itself unready and apply one documented terminal-or-restart policy.
- [REQ-010] WHEN connector shutdown begins THEN cancellation MUST interrupt renewal, issuance, listener acceptance, connection establishment, and retry waits.

### Relay recovery and identity lifecycle — P0/P1

- [REQ-011] WHEN an established relay tunnel closes or its transport fails THEN the relay MUST reconnect without process restart using cancellable exponential backoff capped at 60 seconds with full jitter.
- [REQ-012] WHEN a relay starts while the server is transiently unavailable THEN the relay MUST retry CA bootstrap and join without process restart.
- [REQ-013] WHEN relay bootstrap receives invalid configuration, denied join, invalid token, revoked identity, or incompatible protocol THEN the relay MUST terminate instead of retrying indefinitely.
- [REQ-014] WHEN a relay reconnects THEN each dial attempt MUST enforce finite TCP, TLS, and SSH handshake deadlines.
- [REQ-015] WHEN a relay credential approaches expiry THEN the relay MUST renew it early enough to preserve an authenticated tunnel without operator restart.
- [REQ-016] WHEN relay renewal is denied because the identity is revoked or locked THEN the relay MUST remove itself from readiness and terminate.
- [REQ-017] WHEN the cluster CA rotation changes the active trust set THEN the relay MUST refresh the accepted CA set through an authenticated path before the old trust set becomes invalid.
- [REQ-018] WHEN an operator changes the immutable relay ConfigMap reference THEN the deployment MUST continue to use rollout semantics required by `OKF-Q0G2YJMGWPPW` rather than in-place file watching.
- [REQ-019] WHEN the configured proxy hostname resolves to a changed address THEN a subsequent relay reconnect MUST use the current DNS result.
- [REQ-020] WHEN a relay tunnel is restored THEN the relay MUST immediately refresh its inventory heartbeat before reporting ready.
- [REQ-021] WHEN a relay tunnel is dead THEN routing MUST preserve the pruning, live-only selection, fallback, reconnection, and resource-release invariants in `OKF-PTQZ2GNGT7Y7` REQ-009 through REQ-014.

### Restart recovery contract — P0

- [REQ-022] WHEN a Pathwarden server restarts with the same durable backend, encryption key, cluster identity, and endpoint THEN an already-running relay MUST restore authenticated traffic without process restart.
- [REQ-023] WHEN a Pathwarden server restarts while connector credentials remain valid THEN an already-running connector MUST serve a new local-forward connection without process restart.
- [REQ-024] WHEN the server restart overlaps connector renewal THEN the connector MUST recover within the retry and expiry bounds defined by REQ-001 through REQ-008.
- [REQ-025] WHEN a server outage exceeds an identity's recoverable lifetime THEN each client MUST follow its approved rejoin-or-terminal policy instead of serving expired credentials.
- [REQ-026] WHEN recovery automation runs THEN it MUST prove the relay and connector process identifiers remain unchanged across the server stop/start.
- [REQ-027] WHEN multiple clients recover from the same outage THEN jitter MUST prevent all clients from using identical retry timing.

### OIDC configuration and authorization — P0

- [REQ-028] WHEN an OIDC connector is activated THEN configuration validation MUST reject an empty or duplicate name, a non-HTTPS issuer outside explicit test mode, an unsafe redirect URI, partial explicit endpoints, empty mapping roles, and mappings to nonexistent Pathwarden roles.
- [REQ-029] WHEN no explicit claim mapping matches THEN OIDC authorization MUST deny login instead of treating raw IdP group values as Pathwarden role names.
- [REQ-030] WHEN OIDC role resolution produces no roles THEN session issuance MUST deny login.
- [REQ-031] WHEN a root-provisioned connector is committed to the backend THEN the live login registry MUST adopt the validated connector atomically without server restart.
- [REQ-032] WHEN a root-provisioned connector is updated or deleted THEN the live login registry MUST atomically replace or remove it without exposing a partially constructed connector.
- [REQ-033] WHEN static connector configuration and a backend connector use the same name THEN startup MUST fail with an actionable source-conflict error.
- [REQ-034] WHEN a connector secret is stored or projected THEN secret-bearing representations MUST remain inaccessible to secret-free list, view, diagnostic, and audit interfaces.

### OIDC protocol and network hardening — P0

- [REQ-035] WHEN Pathwarden sends an OIDC authorization request THEN it MUST use authorization-code flow with PKCE S256, state, and nonce.
- [REQ-036] WHEN Pathwarden performs discovery, token exchange, or JWKS retrieval THEN it MUST use one configured HTTP client with finite connect and request deadlines.
- [REQ-037] WHEN an OIDC endpoint returns a non-success status THEN Pathwarden MUST reject the operation before decoding a success payload.
- [REQ-038] WHEN an OIDC endpoint returns a body THEN Pathwarden MUST enforce a finite response-size limit.
- [REQ-039] WHEN OIDC discovery completes THEN Pathwarden MUST require the discovered issuer to equal the configured issuer under OIDC issuer comparison rules.
- [REQ-040] WHEN an ID token is verified THEN Pathwarden MUST enforce an administrator-approved asymmetric signing-algorithm allow-list independent of the token header.
- [REQ-041] WHEN a valid ID token references an unknown `kid` THEN Pathwarden MUST force at most one immediate JWKS refresh before denying the login.
- [REQ-042] WHEN JWKS retrieval succeeds THEN Pathwarden MUST cache the key set for a bounded lifetime while permitting rotation through REQ-041.
- [REQ-043] WHEN an authorization callback contains an IdP error THEN Pathwarden MUST consume any valid single-use state and return a sanitized categorized failure.
- [REQ-044] WHEN a callback state is expired, replayed, or bound to a different connector THEN Pathwarden MUST deny the login before token exchange.
- [REQ-045] WHEN login succeeds THEN the issued session MUST retain the verified external traits required by role evaluation and audit without persisting tokens, authorization codes, or connector secrets.

### SSO diagnostics, audit, and health — P1

- [REQ-046] WHEN an operator tests a connector THEN Pathwarden MUST report secret-safe stages for configuration, discovery, redirect construction, callback, token exchange, token validation, username extraction, and role mapping.
- [REQ-047] WHEN an SSO connector is created, updated, deleted, tested, skipped, or used for login THEN Pathwarden MUST emit a categorized audit event without raw tokens, codes, secrets, or complete claim bodies.
- [REQ-048] WHEN an SSO protocol operation runs THEN Pathwarden MUST expose success, failure category, and latency metrics by connector and protocol stage.
- [REQ-049] WHEN relay or connector readiness is queried THEN readiness MUST reflect authenticated tunnel state or credential freshness rather than process liveness alone.
- [REQ-050] WHEN relay or connector recovery is in progress THEN metrics MUST expose connection state, consecutive failures, next retry, last successful authentication, and certificate time-to-expiry.

### Provider integrations — P1/P2

- [REQ-051] WHEN the Okta OIDC profile is selected THEN Pathwarden MUST validate Okta issuer forms, supported client authentication, group claim configuration, redirect URI, and key rotation through the generic OIDC module.
- [REQ-052] WHEN Okta conformance verification runs THEN it MUST cover an authorization-server path issuer, group-to-role mapping, callback error, unknown-key rotation, and unsupported client-authentication rejection.
- [REQ-053] WHEN GitHub OAuth login is configured THEN Pathwarden MUST identify the user through GitHub's authenticated identity endpoint and map only configured organizations and teams to existing Pathwarden roles.
- [REQ-054] WHEN GitHub organization SSO restricts membership visibility THEN Pathwarden MUST fail closed with an actionable connector diagnostic.
- [REQ-055] WHEN a SAML connector is activated THEN Pathwarden MUST validate metadata, issuer, audience, assertion consumer URL, signing keys, bindings, attribute mappings, and referenced roles before accepting login.
- [REQ-056] WHEN a SAML response is consumed THEN Pathwarden MUST validate XML signatures, destination, recipient, audience, `InResponseTo`, time conditions, and replay state before role mapping.
- [REQ-057] WHEN SAML metadata or signing certificates rotate THEN Pathwarden MUST refresh trust through a bounded, authenticated, fail-closed process.
- [REQ-058] WHEN provider-delegated SSO MFA is required THEN Pathwarden MUST request and verify configured OIDC ACR or SAML authentication-context values before issuing a session.
- [REQ-059] WHEN Duo is used as an upstream SSO or MFA provider THEN Pathwarden MUST integrate through the approved OIDC or SAML profile rather than introduce a proprietary Duo API in this scope.
- [REQ-060] WHEN upstream account disablement or IdP logout occurs THEN Pathwarden MUST apply the explicitly configured local-session revocation policy and document any propagation delay.

## Success Metrics

- A fault-injection suite repeatedly restarts the server and restores relay and new connector-forward traffic without restarting either client.
- Connector retry timing, fatal classification, expiry scheduling, and both resilient-session modes pass deterministic paused-time tests.
- No SSO callback can issue a session with an empty role set or an unmapped raw group name.
- OIDC interoperability tests cover PKCE, issuer/audience/nonce, HTTP failures, timeout, size limits, JWKS rotation, and state replay.
- Okta OIDC, GitHub OAuth, SAML, and provider-delegated MFA each have protocol-level conformance fixtures before being documented as supported.
- Recovery and SSO diagnostics contain no credentials, authorization codes, tokens, or raw claim bodies.

## Risks

- Native SAML substantially increases parser, signature, metadata-rotation, and interoperability attack surface; use a mature maintained library and isolate it behind a protocol module.
- Backend-driven connector activation introduces a dynamic secret-bearing configuration path; atomic validation and secret-free projections are mandatory.
- Automatic join retry can hide permanent authorization failures unless errors are classified before retry.
- Credential renewal and CA rotation can create split-brain trust if new credentials are installed before their complete chain is validated.
- Aggressive health semantics can cause orchestration restart loops during recoverable outages; liveness and readiness must remain distinct.
- GitHub and provider-specific behavior can drift; opt-in real-provider smoke tests must complement deterministic fixtures.

## Assumptions

- Durable backend state, encryption key, cluster identity, and join-token policy survive the server restart being recovered from.
- Existing connections interrupted by a server failure are not replayed; the recovery contract applies to tunnels and new forwarded connections.
- Static SSO configuration remains supported during migration, but connector names are globally unique across configuration sources.
- Okta login uses standards-based OIDC in the first supported profile.
- Cisco Duo is consumed as an upstream OIDC/SAML identity or MFA provider in this scope; native Duo enrollment, Universal Prompt APIs, device trust, and bypass administration are excluded.
- Okta workforce user/group/application synchronization is excluded.
- Relay configuration changes continue to use immutable ConfigMap rollout semantics from `OKF-Q0G2YJMGWPPW`.

## Related Requirements

- OKF-AN1FZXARVXEV
- OKF-PTQZ2GNGT7Y7
- OKF-Q0G2YJMGWPPW
- OKF-WRJ7BBR19ECH

## Related Designs

- OKF-3QY5N5RBE80Z
- OKF-NSD3GGT2AGZN

