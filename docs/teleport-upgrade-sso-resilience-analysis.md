# Teleport comparison: SSO and restart resilience

## Okta operator parity

**Verdict: not interchangeable.** For standalone Pathwarden today, use a dedicated Okta OIDC
Web Application and the [standalone configuration and login procedure](saml.md#okta-oidc).
Do not point the Okta catalog's **Teleport** application at Pathwarden or paste a Teleport
connector manifest into `server.yaml`. The comparison below uses the adjacent Teleport checkout's
operator guides, CLI and public source. Its `e/` directory is empty; its Enterprise authenticator
was not executed. No live Okta tenant was used.

| Operator capability | Teleport reference | Pathwarden result |
|---|---|---|
| Register an application | [Okta SAML](../../teleport/docs/pages/zero-trust-access/sso/integrate-idp/okta.mdx): catalog app or custom SAML app; guided enrollment is optional. [OIDC preset](../../teleport/tool/tctl/sso/configure/oidc.go) is a separate choice. | `sso.connectors` constructs generic OIDC with a named callback. `sso.resources` accepts typed Okta OIDC (Basic/POST) or SAML. Use a dedicated app, not the catalog's Teleport app. |
| Publish and test | `tctl sso configure … --preset=okta`, `tctl sso test` on the candidate, then `tctl create`. The [tester](../../teleport/tool/tctl/sso/tester) reports actual attributes/claims and effective roles before publication. | [Managed enrollment](saml.md#enroll-a-managed-draft-without-changing-login) supports drafts and status in Web and CLI. A signed Web candidate completed an offline IdP login without granting a session. On success the console displays the mapped local roles; it does not expose raw assertions or claims. CLI testing, matched-rule diagnostics and guarded publish/rollback are not established. |
| Map identity and permissions | [Trait mappings](../../teleport/lib/services/traits.go) support patterns and substitutions; OIDC username defaults to email. | OIDC defaults to `sub`. [Role mapping](../crates/sso/src/lib.rs) uses explicit existing local roles, exact claim values or `*`; no matching role denies login. Select the **ID-token claim in each mapping**. Do not expect a Teleport regex or all upstream group traits to be carried into the local identity. |
| Sign in via browser or CLI | Web button; `tsh login --proxy=…` uses the default, `--auth=okta` chooses a named connector. | `pathward login --browser --auth okta --ca …` selects the named connector and polls using a secret that is not in the browser URL. Managed default cutover is not verified. |
| Okta SAML handoff | The documented default workflow uses SAML. Optional IdP-initiated login and single logout are separate settings. | The [adapter](../services/webadmin/src/sso.rs) requires signed metadata, a pending request and a POST response. It selects the configured username attribute or an email-format NameID. The offline Keycloak fixture exercised signed requests, cross-replica callbacks, signer rotation and signed SLO; a subsequent login required credentials. This does not qualify Okta tenant SLO. |
| MFA | [Teleport SSO for MFA](../../teleport/docs/pages/zero-trust-access/sso/sso-for-mfa.mdx) includes a separate step-up workflow. | Typed OIDC can require specific ACR values. The [callback](../services/webadmin/src/sso.rs) checks for `mfa` in the verified ID token's `amr` array, not merely the presence of `acr`. This does not establish a fresh action-bound step-up. |
| Provision and govern users | [Okta governance](../../teleport/docs/pages/identity-governance/integrations/okta/okta.mdx) distinguishes SSO-only, inbound SCIM, pull-based reconciliation and app/group Access Lists with optional write-back. [Identity Security](../../teleport/docs/pages/identity-security/integrations/okta.mdx) is separate. | The [reader](../crates/okta-client/) can read direct and inherited assignments in the offline fixture. This does not verify synchronization, SCIM-driven revocation or governed write-back. These are in scope for the [Okta operator plan](../specs/okta-operator-parity/tasks.md#phase-3--workforce-identities-pull-and-scim-push), not prerequisites for login-only mode. |

**Browser evidence.** A cross-site assertion POST may omit the `SameSite=Lax` flow cookie.
The [callback](../services/webadmin/src/web.rs) stages the verified result. A same-site
landing request must present the initiating browser's binding before credential release.
This path has been exercised against the offline fixture, not an Okta tenant.

**Acceptance before claiming SSO parity:** use an assigned Okta test user to complete both web
and CLI login and verify the resulting username, effective roles and access to one protected
resource. An unassigned user and an assigned user with no mapped group must receive no credentials.
Repeat with a custom issuer, signing-key rollover and configured MFA policy; for SAML use an actual
cross-site POST and verify that the result is still bound to the initiating browser. Demonstrate a
candidate test that returns the intended mappings without granting a normal session. Governance
acceptance needs separate authority and tests; a green login does not exercise it.

## Executive decision (historical snapshot)

The remainder records the original source revisions below; its statements about missing SAML or
Okta adapters are not the current capability inventory.

Pathwarden has a usable generic OIDC authorization-code flow and a reconnecting reverse-tunnel loop, but it does not yet provide the operational guarantees expected from Teleport's mature service supervisors.

- **Relay after a Pathwarden server restart:** conditionally yes. An already-joined app or Kubernetes relay retries a lost tunnel with exponential backoff and should reconnect when the same proxy endpoint and trust chain return. The guarantee is incomplete because startup bootstrap is single-shot, relay credentials are not renewed or rejoined, the retry has no jitter or explicit dial deadline, and no end-to-end server-restart test proves recovery.
- **Connector after a Pathwarden server restart:** only partially. The connector does not own a persistent reverse tunnel. Its local listeners remain alive and each new connection dials the proxy again, but an in-flight connection is lost. Startup bootstrap is single-shot. Credential renewal gets one renewal attempt and one rejoin attempt, then waits the full configured renewal interval. This does not implement the retry and expiry guarantees already required by Pathwarden Canon.
- **SSO:** Pathwarden supports generic OIDC, so Okta can be used as an OIDC identity provider. It has no Okta-specific conformance path, no native SAML, no GitHub OAuth connector, and no Cisco Duo integration. "OAuth" alone is not a generic identity protocol; the implemented login flow is specifically OIDC and requires an ID token.

The immediate work should be resilience and correctness, not copying Teleport's entire connector catalogue. P0 is a tested restart-recovery contract, Canon-conformant connector renewal, and closing the split between provisioned SSO resources and the runtime login connector set. Native SAML, Okta lifecycle/synchronization, or Duo-specific features require separately approved requirements and design.

## Scope and method

This analysis compares local source snapshots, not product marketing or a hosted edition:

| Repository | Revision |
|---|---|
| Pathwarden | `f6de7b85fcbf27cbd257c25b464d0210bdb0b912` (`f6de7b8-dirty`) |
| Teleport | `1283425b60ec5f60d509ba4c791183d452923ff7` (`api/v19.0.0-prealpha.2-2103-g1283425b60e`) |

The Teleport checkout is Community source plus public interfaces. Its current source explicitly gates OIDC and SAML on Enterprise entitlements; their complete provider implementations are not present in the inspected tree. GitHub OAuth is inspectable in Community source. Okta workforce identity/synchronization code is a separate feature family from using Okta as an OIDC or SAML identity provider. References to `duo-labs/webauthn` are a WebAuthn library and are not evidence of Cisco Duo support.

Pathwarden Canon consulted:

- `OKF-WRJ7BBR19ECH` — Rust-port requirements, including connector renewal and resilient per-application behavior.
- `OKF-NSD3GGT2AGZN` — Rust-port design.
- `OKF-PTQZ2GNGT7Y7` — Teleport-parity hardening requirements, including dead-relay pruning and reconnection.
- `OKF-AN1FZXARVXEV` — security and scale hardening requirements; SAML and GitHub SSO were explicitly outside that scope.
- `OKF-Q0G2YJMGWPPW` and `OKF-3QY5N5RBE80Z` — external relay configuration requirements and design.

This document is analysis and prioritization, not approved requirements or design for new features.

## SSO capability matrix

| Capability | Pathwarden | Teleport snapshot | Gap / implication |
|---|---|---|---|
| Generic OIDC login | Implemented: discovery or explicit endpoints, authorization code, state, nonce, ID-token signature/issuer/audience validation, claim-to-role mapping | Public resource and auth interfaces exist; auth operations are gated by the `OIDC` Enterprise entitlement in `lib/auth/auth_with_roles.go` | Pathwarden has the basic protocol without Teleport Enterprise, but needs production hardening and lifecycle management |
| Okta login | Possible through generic OIDC configuration | Okta can act through Enterprise OIDC/SAML; separate `lib/auth/okta` and `lib/okta` code concerns workforce identity/access integration | Add an Okta conformance profile and tests before inventing a distinct Okta connector |
| Generic OAuth login | Not implemented; current flow requires an OIDC `id_token` | GitHub has a dedicated OAuth2 connector | Do not label OIDC as generic OAuth. Add provider-specific OAuth only for a concrete provider and identity API |
| GitHub OAuth | Not implemented | Community source contains connector resources, OAuth flow, teams-to-roles mapping, organization SSO checks, diagnostics/tests, and connector audit events | Add only if GitHub identity is a product requirement |
| SAML | Not implemented; documentation recommends brokering SAML through an OIDC provider | Interface/resource lifecycle is public, but auth is gated by the `SAML` Enterprise entitlement and `lib/auth/saml.go` delegates to an Enterprise plugin | Keep the OIDC-broker recommendation unless direct SAML is justified by approved requirements |
| Cisco Duo | No implementation found | No inspectable standalone Cisco Duo SSO/MFA implementation found in this snapshot; `duo-labs/webauthn` is unrelated to the Cisco Duo product integration | Define whether the need is Duo MFA, Duo SSO as IdP, or device posture before selecting a protocol |
| Dynamic connector resources | Root-to-leaf administration can persist connector JSON, but server login is built from static `config_root.sso` at startup | Connectors are first-class resources with CRUD, audit, test/diagnostic flows, and backend lifecycle | Pathwarden's provisioned resources are not wired into runtime login and config changes require restart |
| Connector diagnostics and audit | No equivalent end-to-end SSO test flow or connector lifecycle audit was found in the login implementation | GitHub source exposes SSO test flow and connector CRUD audit events; OIDC/SAML public interfaces expose diagnostic context | Add operator-visible test and sanitized failure stages |

## Pathwarden OIDC findings

### What is already correct

`crates/sso/src/oidc.rs` and `services/webadmin/src/sso.rs` implement important baseline properties:

- authorization-code flow;
- random, backend-stored, single-use state and nonce;
- nonce verification on the returned ID token;
- issuer and audience validation;
- JWK selection by `kid` and signature verification;
- arbitrary string/string-array claims converted to traits and mapped to roles;
- secrets omitted from the view projection;
- startup discovery bounded to five seconds, with one bad connector skipped instead of blocking all login.

These are worth retaining. The recommended work deepens this path rather than replacing it.

### Correctness and operational gaps

1. **Provisioned connectors are not runtime connectors.** `crates/adminops/src/sso.rs` persists root-provisioned connector JSON and exposes get/list operations. Outside tests and admin operations, no consumer of those records was found. `bins/pathward-server/src/main.rs:810-815` builds the live connector set only from `config_root.sso`. Provisioning a leaf connector therefore does not make it a login option in the running server.
2. **OIDC HTTP behavior is weakly bounded.** Discovery and JWKS use top-level `reqwest::get`; token exchange creates a new client. Token and JWKS calls have no explicit operation timeout. Responses are decoded directly without first rejecting non-success HTTP status, obscuring IdP failures and potentially accepting error-shaped JSON too far into the flow.
3. **No JWKS cache or rotation recovery.** Every callback fetches the full JWKS. There is no bounded cache, cache-header handling, or one-time refresh on unknown `kid`. A transient IdP outage can therefore break every login, while high login volume needlessly amplifies IdP traffic.
4. **No PKCE.** State and nonce defend different threats; neither binds the authorization code to this client instance. Add S256 PKCE to authorization requests and token exchange. Retain state and nonce.
5. **Algorithm policy follows the token header.** `verify_id_token` constructs validation from `header.alg`. JWK compatibility still constrains successful verification, but the connector has no explicit allow-list. Configure a conservative allowed signing-algorithm policy and reject `none`, symmetric algorithms for asymmetric clients, and unsupported key/algorithm combinations.
6. **Client authentication is fixed to form-posted secret.** Only `client_secret_post` is available. Provider metadata and connector configuration cannot choose `client_secret_basic`, `private_key_jwt`, or a public-client mode.
7. **Callback error handling and diagnostics are thin.** The path is centered on `code` and `state`; there is no structured operator diagnostic covering IdP error response, state consumption, exchange, JWKS resolution, claims validation, mapping, and session issuance.
8. **Static startup snapshot.** Endpoint discovery and connector construction happen at server startup. Connector or signing-policy changes are neither watched nor atomically reloaded.
9. **Provider interoperability is unproven.** No Okta integration fixture or conformance test was found. A generic implementation should be proven against issuer path handling, group claims, key rotation, error callbacks, and client authentication modes used by supported Okta configurations.
10. **Role resolution is not fail-closed.** `map_roles` falls back to treating raw values from the configured groups claim as Pathwarden role names when no mapping matches (`crates/sso/src/lib.rs:28-57`). Although its module contract says an empty result must deny login, the callback passes even an empty role vector directly to session issuance (`services/webadmin/src/web.rs:130-153,199-222`). Require explicit mappings to existing roles and reject an empty result before creating a session; otherwise IdP-controlled group text can become authorization input without an administrator-approved mapping.

## Restart and reconnection analysis

### Relay

The relay bootstrap in `bins/relay/src/main.rs:122-155` fetches active CA certificates and joins once. The resulting relay certificate, private key, and CA are retained in memory. App mode then starts one task per configured proxy address (`bins/relay/src/main.rs:195-217`). App and Kubernetes relay implementations call the shared `pw_tunnel::run_reconnecting` primitive.

`crates/tunnel/src/lib.rs:41-90` retries indefinitely until shutdown, starting at one second and doubling to a 60-second ceiling. A clean tunnel close resets the delay. SSH keepalives run every 60 seconds and close a tunnel after three missed responses (`crates/tunnel/src/lib.rs:35-39`). The unit test at `crates/tunnel/src/lib.rs:426-461` proves retry and cancellation behavior for the generic primitive.

**Expected restart behavior:** after the server closes or stops answering the existing tunnel, keepalive or I/O failure removes it. The relay retries and should reconnect once the configured address serves the same cluster again. Multiple configured proxy addresses are independently maintained.

**Limits on that guarantee:**

- bootstrap CA fetch and join are single attempts, so a relay started while the server is unavailable exits;
- the reconnect loop has no jitter, so many relays can synchronize after an outage;
- `TcpStream::connect` has no explicit enclosing dial deadline in the relay path;
- the relay's address list is a startup snapshot rather than service discovery continuously reconciled with desired endpoints;
- relay identity is not renewed or rejoined after startup, so a long outage crossing certificate expiry cannot self-heal;
- CA material is not refreshed in the relay process, so rotation outside the initially pinned set can strand it;
- inventory heartbeat is independent and periodic, so recovery may not trigger immediate re-advertisement;
- there is no end-to-end test that keeps the relay process alive across a real Pathwarden server stop/start and proves traffic recovery.

Teleport's corresponding pattern is a deeper supervisor. `lib/reversetunnel/agentpool.go` manages desired connection count, active agents, proxy discovery/tracking, and jittered retry. `lib/service/connect.go` continuously reconnects service identity to Auth with error classification and jittered bounded backoff. The proxy can also send a `reconnect@goteleport.com` advisory, and CA changes trigger reconnection. Pathwarden should copy those invariants, not the Go object graph.

### Connector

The connector has no persistent reverse tunnel. Each local-forward connection constructs a fresh TCP/TLS bridge (`bins/connector/src/main.rs:295-334`). Therefore:

- an in-flight proxied stream fails when the server restarts and is not transparently replayed;
- the local listener process can remain up, but an unexpected listener error ends that listener task and it is not supervised or restarted (`bins/connector/src/main.rs:273-292`);
- a later local connection can succeed after the server returns, provided stored application credentials remain valid and trusted.

Credential behavior is the larger risk. `bins/connector/src/main.rs:107-129` performs bootstrap once. A fresh join failure exits. If startup renewal fails, existing credentials are retained. The main loop sleeps the full `renew_secs`, attempts renewal once, attempts token rejoin once after a non-lock renewal error, and then waits until the next full interval (`bins/connector/src/main.rs:154-195`). Per-application issuance is called once after a bot refresh and logs/skips individual failures.

That behavior conflicts with binding `OKF-WRJ7BBR19ECH` requirements:

- REQ-042 requires renewal failures to retry with exponential backoff from one to 60 seconds, up to seven attempts, then fail fatally;
- REQ-050 requires each application's credentials to refresh within 30 seconds of expiry;
- REQ-051 requires explicit resilient-session behavior: per-application retry from two seconds to five minutes while other applications continue when enabled, and process exit on any application failure when disabled.

The current loop can wait longer than the remaining credential lifetime and does not implement either branch of the configured per-application resilience contract. Consequently, "connector automatically reconnects after server restart" is not a reliable contract today.

## Prioritized upgrade plan

### P0 — required for a supportable guarantee

1. **Implement a connector credential supervisor conforming to `OKF-WRJ7BBR19ECH`.** Schedule from actual certificate expiry, not only a fixed interval. Retry renewal at 1, 2, 4, 8, 16, 32, and 60 seconds; classify lock/revocation as fatal; rejoin only under the approved policy. Guarantee the 30-second-before-expiry application refresh boundary. Implement both resilient-session branches exactly. Supervise required local-forward listeners so an unexpected accept-loop failure changes readiness and is either restarted under a bounded policy or terminates the connector.
2. **Make transient startup outage survivable.** Relay and connector bootstrap should retry transient network/unavailable errors with cancellable, jittered bounded backoff. Invalid token, denied join, malformed configuration, version incompatibility, and revoked/locked identity remain terminal. This needs approved requirements because it changes startup failure semantics.
3. **Add a real restart fault-injection test.** Keep server state, encryption key, relay, and connector processes alive; prove traffic; stop the server; observe loss; restart at the same endpoint; prove the relay is pruned and re-registers and a new connector-forward connection succeeds without restarting either client. Run the case with an outage spanning one renewal attempt. Assert bounded recovery and no duplicate relay inventory.
4. **Unify SSO source of truth.** Either load validated backend connector resources into the live login registry with atomic watch/reload, or remove the provisioning path and document static configuration as the sole source. Do not retain two connector models where one is operationally inert.
5. **Make SSO authorization fail closed.** Require nonempty mappings to known roles, remove the implicit raw-group-to-role fallback unless an explicit reviewed policy enables it, and reject empty resolved roles before session issuance. Validate connector names, HTTPS issuers/endpoints, redirect URIs, endpoint all-or-none rules, and mapping targets before activation.
6. **Harden OIDC network and verification behavior.** Use one configured HTTP client with connect/request deadlines, bounded response bodies, success-status checks, safe redirects, and sanitized errors. Add S256 PKCE and an explicit signing-algorithm policy. Cache JWKS with a bounded lifetime and perform one forced refresh on unknown `kid`.

### P1 — operational maturity

1. **Provider conformance suites.** Add a protocol fixture and a real, opt-in Okta smoke profile covering discovery, issuer with authorization-server path, groups/role mapping, error callback, expired token, nonce mismatch, unknown-`kid` rotation, and supported client authentication.
2. **Connector test/diagnostic flow.** Expose a secret-safe staged test that reports discovery, authorization redirect, callback, token exchange, ID-token validation, username extraction, mapping, and role result. Emit connector lifecycle and login outcome audit events without tokens, codes, secrets, or raw claims.
3. **Relay identity lifecycle.** Renew relay credentials before expiry, refresh accepted CA sets during rotation, and rejoin only when policy allows. Immediately heartbeat/re-advertise after a tunnel is restored.
4. **Reconcile desired relay endpoints.** Resolve and diff endpoints continuously, maintain the intended connection count, retire removed endpoints, and add full jitter to reconnect delay. Add an explicit connect/TLS/SSH handshake deadline.
5. **Recovery observability.** Metrics should include connection state, consecutive failures, next retry, last successful join/renewal, certificate time-to-expiry, active proxy endpoints, per-application issuance state, and categorized failure counts.
6. **GitHub OAuth only if required.** Follow Teleport's useful behaviors: first-class resource lifecycle, organization/team mapping, organization SSO handling, test flow, and audit events. Reuse Pathwarden session and role-mapping policy rather than creating a second authorization model.

### P2 — separate product decisions

1. **Native SAML.** Continue recommending a SAML-to-OIDC broker unless direct SAML is required. Native SAML adds metadata/signing-key rotation, encrypted assertions, XML signature hardening, clock and audience policy, logout semantics, IdP interoperability, and a larger security surface. It requires approved requirements and design.
2. **Okta workforce lifecycle/synchronization.** Treat user/group/application synchronization, access requests, and device posture as a separate subsystem from Okta OIDC login. Teleport's Okta-specific packages are evidence that this distinction matters.
3. **Duo-specific integration.** First decide the product contract: Duo as an OIDC/SAML IdP, Duo Universal Prompt as a second factor, or Duo device trust. Prefer standards-based upstream enforcement when it satisfies the requirement; native MFA requires its own enrollment, recovery, bypass, audit, and failure-policy design.
4. **Additional OIDC client modes.** Add `client_secret_basic`, `private_key_jwt`, public clients, ACR, `max_age`, and provider-specific authorization parameters only from demonstrated interoperability requirements.

## Acceptance criteria for the recovery work

A restart-recovery claim should not be made until automation proves all of these:

1. Relay and connector start, authenticate, and pass traffic.
2. The server is terminated ungracefully; existing connections fail or drain according to documented semantics.
3. The proxy removes the dead relay within the keepalive/pruning bound.
4. The server restarts using the same durable backend and cluster identity.
5. Neither relay nor connector process is restarted.
6. Relay traffic and a new connector-forward connection recover within a stated bound.
7. Recovery still succeeds when restart overlaps a credential-renewal deadline.
8. An outage extending past credential expiry follows the approved rejoin/fatal policy rather than looping indefinitely on unusable credentials.
9. Invalid/revoked credentials remain fatal and are not hidden by transient retry.
10. A multi-replica restart uses jitter and does not produce a synchronized reconnect storm.
11. CA rotation during the interruption either recovers through the approved trust refresh path or fails with a precise terminal diagnostic.
12. Multi-application connector failure demonstrates both REQ-051 modes.

## Source index

Pathwarden:

- `crates/sso/src/oidc.rs`
- `services/webadmin/src/sso.rs`
- `bins/pathward-server/src/main.rs:810-815`
- `crates/adminops/src/sso.rs`
- `bins/relay/src/main.rs:122-217`
- `services/app/src/relay.rs`
- `services/kube/src/relay.rs`
- `crates/tunnel/src/lib.rs:35-90,426-461`
- `bins/connector/src/main.rs:107-195`
- `crates/connector/src/forward.rs`
- `docs/saml.md`

Teleport:

- `lib/auth/auth_with_roles.go:4804-5042,4918-4923,5244-5264`
- `lib/auth/oidc.go`
- `lib/auth/saml.go:40-50`
- `lib/auth/github.go`
- `api/types/oidc.go`
- `api/types/github.go`
- `lib/reversetunnel/agentpool.go:59-220`
- `lib/reversetunnel/agent.go:524-530,764-765`
- `lib/reversetunnel/leaf_cluster.go:104-106,565-582`
- `lib/service/connect.go:73-125`
- `lib/service/service.go:7327-7382`
