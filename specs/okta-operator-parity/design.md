# Okta operator parity design

## Status

Approved by the project owner for implementation planning. Governing requirements: **OKF-JS464GKZ8ZF9** ([approved source and acceptance cases](requirements.md)). No implementation or live Okta qualification is claimed. Do not use production Okta for development, fixture capture, or testing.

## Context

Extend the existing SSO registry design (`OKF-8N89ZZ9ZMDV9`) and preserve the account, audit, revocation and recovery authority in `OKF-765QEJJMF2T2`. The [current behavior inventory](../../docs/teleport-upgrade-sso-resilience-analysis.md#okta-operator-parity) distinguishes a typed connector from an installed standalone login path. In particular, a connectivity diagnostic does not exercise the callback, the SAML pending request is currently process-local, and the current binding cookie is absent on a cross-site POST. Existing [provisioning records](../../crates/scim/DESIGN.md) are not an Okta client or an assignment ledger.

## User Need

Operators need to test a login change without granting access or disturbing the active connector, then optionally synchronize assigned users and govern selected Okta resources. Reviewers and users need to distinguish an approval from an assignment actually observed in Okta.

## Constraints

Production Okta is never a development or qualification target. Use the existing revisioned backend, account lifecycle and revocation authority. Login alone grants no management access; observe-only has no writer; an unresolved remote revoke survives restart or disablement.

## Design

**Keep authentication and workforce management independent.** Enrolling a login app neither obtains a management token nor starts a worker. SCIM adds an inbound credential for one app; pull adds a separate outbound reader. Only an explicit write plan introduces an outbound writer. The portal, CLI and workers share policy and durable state, not separate copies of connector configuration.

| Module | Interface and owner | What does not cross the seam |
|---|---|---|
| Connector enrollment | Extend `pw_adminops` connector operations with draft, test, publish, set-default, disable and rollback. Web admin and `pathwardctl` send the same revision-checked commands. `pw_sso` validates and resolves the revision used at login. | Clients never activate a connector by writing an arbitrary resource or see secret material on readback. |
| Login transaction | `pw_sso` verifies protocol responses and returns either test evidence or a verified login/step-up result. `pw_webadmin` owns browser transport; the existing device flow owns CLI release. | A candidate result cannot be exchanged for an identity, device release, session or certificate. |
| Workforce reconciliation | A proposed Okta module owns scoped enumeration, checkpoints and provider assignment operations. `pw_scim` decodes provisioning inputs; both routes submit observations to the same lifecycle owner. | The Okta adapter does not mint credentials, decide roles, or directly update the account store. |
| Access governance | A proposed governance module owns lists, request/review decisions, effective access and the assignment ledger. The reconciler accepts a fenced intent and reports an observation, not an authorization decision. | Clients cannot write ledger rows or transform an approval into a provider confirmation. |

### Durable records and concurrency

Use the existing [revisioned backend and conditional batches](../../crates/backend/DESIGN.md), not a separate worker database. Every key below is qualified by cluster/tenant and immutable integration ID. Each record has a backend revision; timestamps are not lock tokens. Encode opaque key parts, do not interpolate provider names as paths.

| Record (proposed) | Identity and durable facts |
|---|---|
| Integration and connector pointers | Stable integration ID, trusted org origin, workforce app ID, source (`static` or managed), candidate/active revisions, mode, filter/policy revision, lease epoch, secret references. Cluster default is a checked pointer to an active connector. A change of org or workforce app requires new enrollment, not an in-place retarget. |
| Login transaction | Random opaque ID, purpose (test/login/device/step-up), connector revision, browser-binding digest, protocol correlation and expiry, single-use state. Sensitive verifier material is secret-protected; no assertions in logs. |
| External subject | `(integration, Okta user ID)` mapped uniquely to an internal subject; local aliases, per-source observations, denial generation, provider freshness and current disposition. SCIM resource ID and login identifier are separate keys. |
| Scan | Per-domain run ID, scope revision, worker epoch, cursor, start/cutoff, last **completed** run. Stage pages under a generation; publish its completion pointer only after the last authorized page. |
| Governed target/list | `(integration, kind, provider ID)` stable across renames. Separate imported fields from local owner/review fields. Store explicit nested-list edges, direct membership sources and inherited evidence separately. |
| Request, review and assignment | Immutable decision/actor/reason/policy/expiry. For `(target, subject)`, keep independent bases, owner classification, desired generation, last confirmed direct provider state, pending operation, attempts and residual revoke. No TTL on an unresolved obligation. |

Use conditional batches for decisions plus audit intent, scope changes plus invalidation, and restrictive account transitions plus durable revoke work. Split large scans/fan-outs into bounded pages: commit the root denial/expiry first; affected local decisions consult it immediately. Expand remote cleanup from a durable cursor. Watchers accelerate invalidation but are not confirmation of provider state. On loss of continuity, re-read authoritative state before issuing or writing.

### Enrollment, login and assurance — REQ-001, REQ-002, REQ-003, REQ-004, REQ-005, REQ-006, REQ-007

1. **Draft.** UI and CLI select SAML or OIDC and render connector-specific callback/ACS, audience, required claims, assignment and optional signing/encryption settings, before saving a secret reference. Accept secret input through protected input/file, not argv or exported manifests. Existing static connectors keep their source and callback; a duplicate managed name is a conflict. Moving ownership is an explicit migration: test under a distinct name, switch the default by revision and retire the old source separately.
2. **Test and publish.** A tester receives a short-lived browser link bound to the candidate digest, tester and purpose. Use the actual provider callback and production mapper; terminate at a short-lived, tester-only result showing verified subject, allowlisted inputs, matched rules, authorized expansions and rejection reason. No ordinary issuer is reachable in test mode. Publish requires a successful test of the exact candidate, its secret/trust version and current role policy, plus compare-and-swap on the active pointer. Reject stale tests/edits. Rollback selects a retained, still-valid revision after checking trust and policy; do not restore revoked keys. A failed test never changes the default. Preserve an independent local recovery path.
3. **Select.** Browser buttons and `pathward login --browser` resolve the same default; a proposed `--auth <name>` binds the named connector into the device transaction. A disabled/unknown explicit selection is terminal. Only the initiating client's proof releases credentials. An Okta tile may open an SP initiation URL; it cannot submit an unsolicited assertion to create a session.
4. **Correlate SAML across sites and replicas.** Initiation sets a short-lived, host-only, `Secure`, `HttpOnly`, `SameSite=Lax` browser-binding cookie and stores its digest in the shared transaction. At the cross-site ACS POST do **not** authenticate from the missing cookie: validate the response against the outstanding request and pinned revision; atomically stage a verified result once, with a short expiry. Return a Pathwarden top-level landing document (no third-party resources; `no-store`, no referrer) that continues via a same-site request. That request must prove the original binding before single-use completion. A posted result or landing handle alone never logs anyone in. Use separate opaque handles for simultaneous transactions; no session-cookie weakening. Limit pending items per initiator, payload sizes, and TTL. Repeat submission, wrong browser, expired handle, disabled revision and wrong-purpose completion fail on every replica.
5. **Verify and map.** OIDC uses exact pinned issuer (org or custom server), discovery bound to it, Basic/POST as registered, code+PKCE, state/nonce, allowed algorithms, audience/authorized party, time and JWK rollover. SAML validates trusted metadata, signature on the element actually consumed, destination/recipient, issuer, audience, time and `InResponseTo`. Support overlapping pinned signing certs, signed requests and configured encrypted assertions, rejecting plaintext when encryption is required. NameID format and username attribute are explicit selectors, never account-linking proof. Local logout revokes first; optional authenticated SAML SLO and OIDC RP logout are separate, correlated actions with a fixed return destination.
6. **Authorize.** Compile exact/anchored bounded pattern rules at draft time; constrain substitutions to an explicit set of existing role IDs and mapped trait keys. Recheck at completion. An unmatched or no-longer-existing role cannot create authority. A verified email can be a display/login attribute, not an immutable link. For delegated step-up store the requested context, action, actor and freshness bound. Request OIDC `acr_values` and a freshness constraint; verify allowed `acr` and `auth_time`. For SAML request configured AuthnContext and fresh authentication; verify returned AuthnContext and AuthnInstant. Bind the result to the initiating session/action and consume once. Missing, stale or merely present contexts cannot elevate access.

### Provisioning and reconciliation — REQ-008, REQ-009, REQ-010, REQ-011, REQ-012

**Outbound trust.** Register a dedicated API Services client against the org authorization server, not the workforce app's custom login issuer. Use `private_key_jwt`, short-lived audience-bound assertions with unique IDs and mode-specific token caches. Publish only public JWKS or provide public JWK export for a private installation. Rotate with old/new key overlap, verify the new key, then retire the old key and its token cache. Separate read and write credentials/capabilities. Enrollment shows the exact endpoint-to-scope matrix (user, app and group reads; only the app/group assignment management needed for selected writes), custom admin role and resource set. Recheck capabilities on activation; broad token scopes alone are not evidence of resource access. Only follow HTTPS pagination links on the enrolled API origin and permitted path; check redirect destinations as well.

**Pull.** Start from the enrolled SSO app's assigned users, join by immutable upstream user ID to authoritative user status; an active org-wide user is not necessarily assigned. Stage users, groups, app-user assignment type and memberships independently; completion of one domain does not authorize deletions in another. A complete enumeration provides candidates for absence, not proof of a consistent instant: before destructive changes based on absence, confirm target status/assignment by scoped read. A permission change or ambiguous not-found is not authoritative removal. If changes race a scan, a subject restriction accepted after its start wins. A newer affirmative assignment/status read (or authorized recovery for push-only) is needed to clear denial; repeated old SCIM `active:true` is not sufficient.

**Push.** Expose an integration-scoped SCIM v2 base URL. The Okta client calls Pathwarden, not the reverse. Verify the app-bound credential on every call; overlapping credential versions permit rotation. Publish only implemented capabilities through discovery; implement Users/Groups GET by ID and supported filtered/paged lists, POST, PUT/PATCH, deactivate and group membership changes for the advertised profile. Use stable server resource IDs, `ListResponse`, one-based pagination and SCIM error/uniqueness responses. Never treat an omitted `active` in a patch as reactivation. For linking, configure and verify an immutable upstream user-ID mapping in the app profile or resolve it via the scoped reader; an Okta-assigned SCIM server ID or arbitrary `externalId` is not proof of Okta user ID. Without a verified common key quarantine the collision for authorized resolution; never link by email. Repeated creates/updates and push/pull overlap produce one subject. Reject protected/local account adoption.

**Restrict.** Use `pw_adminops::accounts::AccountLifecycle` with `pw_scim` prepared changes, subject epoch and existing serving cutoff. Record reason/source, audit intent and cleanup cursor with the denial. Gate login, renewal and device release on subject usability; honor existing stop/acknowledgment rules before reporting success. Old certificates do not become valid again on reactivation. Report local enforcement separately from upstream removal, including outstanding remote access during outages. In push-only mode explain that unsent suspension events cannot be detected; pull observes them. Provisioning can assign requester eligibility, never standing resource access; expose both provisioning and login mapping switches in the effective-role preview.

**Schedule.** Lease per integration/domain with a monotonic fence and policy revision. Check both when publishing scans or claiming assignment work. Preserve last complete scope/checkpoint on interruption, 403 or 429. Expose interval, elapsed age and configured maximum stale age; stop new grants past that bound. Honor `Retry-After`/rate reset, bounded backoff with jitter and an operator-visible retry budget. Failed jobs leave durable work, not synthetic success; continue processing expiries and local denies independently of the provider.

### Govern access and apply assignments — REQ-013, REQ-014, REQ-015, REQ-016, REQ-017

**Discover.** Start with no selection. Preview immutable target IDs for exact, glob, or anchored bounded regex filters; “all” requires explicit consent. Apply import labels in ascending numeric priority; reject duplicate priorities to keep overwrites predictable. A selected populated target gets one list, a scoped member grant, and reviewer authority only after owners are set. An empty target is not a new list. Keep inherited app access visible as inherited, never as a direct assignment to reproduce. A last-member removal marks an existing list for retirement, not immediate deletion. Refresh only importer-owned fields; preserve edits to owners and review policy (initial review due six calendar months after creation). Portal discovery checks eligibility; launch requires confirmed effective access and a validated provider app link. Never proxy Okta credentials or represent a link as authorization.

**Decide.** Keep request/decision state separate from assignment delivery. Requests record reason and bounded expiry. An approval checks current scoped reviewer authority, forbids self-approval and stores the governing policy revision and immutable actor. An expiry is evaluated against the clock on every authorization, not just when the cleanup job runs. Reviewers can certify or remove a membership; overdue review is visible and never silently extends a grant. Enforce cycle and bounded depth/expansion checks on list edits and fail closed on invalid expansion. Union valid direct and nested bases by subject. Import an unrepresented upstream member at the root, but never turn a mirrored managed assignment into an independent grant. A removal of one basis does not remove another.

**Apply.** Compute direct desired assignments separately from effective/inherited access. Existing direct provider assignments are independent by default; adoption requires a plan that names the specific edge. Bind confirmation to scope, targets, policy and observations and invalidate it when those change. Record the consented target scope and ownership policy for subsequent approvals. Observe-only has no write-capable sender. Immediately before a write compare generation, scope, policy, expiry and ownership. Serialize operations per edge; write durable intent before the HTTP call. Confirm via an independent provider read, not an HTTP success alone. On timeout record unknown and read before retry; a late grant after expiry schedules a compensating revoke only for the owned edge. On ambiguous provenance retain the remote edge, block new management for it and notify the operator. If a managed edge should still exist, repair manual removal only while the approval and write policy remain valid. A local lease cannot fence a request already received by Okta: show residual exposure until readback confirms cleanup, never promise exactly-once remote writes.

### Operate, drain and remove — REQ-018, REQ-019

Separate privileges for enrollment/test, publication, sensitive evidence, scope/rule changes, review, write consent and cleanup. Render the same redacted projection in Web and CLI: org and integration identifiers, active revision, actual mode, per-domain last complete scan, lag, local denial/remote confirmation, pending count, oldest obligation, last bounded error and next safe operator action. Audit decisions and transitions with actor, target, operation ID and revision; exclude claims dumps, tokens, secrets, callback bodies, and raw provider errors. Use aggregate metrics rather than user IDs as metric labels.

`pause` fences ordinary work including grants. Report queued revokes; allow an explicitly authorized revoke-only drain while the scoped writer is still valid. `disable` rejects new activity and never discards obligations. Offboarding previews locally owned vs independent objects: unassign intended workforce app users, reconcile and deny locally, drain owned remote revokes, independently read back, then disable sync and revoke credentials. Removing the integration does not delete an upstream directory object, a separately owned connector, or a nested/referenced list. If credentials are gone first, retain a tombstone and require scoped operator-assisted confirmation; do not acknowledge deletion as cleanup. On re-enrollment verify tenant/app identity, retained subjects and obligations before lifting the fence. Default-connector removal requires a replacement or verified independent recovery route.

### Verification and release evidence

Use two labels: **offline contract** for simulated provider behavior and **tenant interoperability** for Okta-specific behavior. Never promote the first into the second. No production access, production recordings, copied secrets or fallback tenant. Pin fixture sources/images, seed only synthetic identities, isolate browser and backend workers on a disposable network with denied external egress, issue local TLS certs, allowlist exact fixture origins, and fail setup if a configured integration can reach a public tenant. Keep fault controls on a test-only interface inaccessible to the product. Use production protocol clients and trust validation; do not add a production “skip verification” switch.

| Approved case | Offline observation at the actual Pathwarden interface | What remains unqualified without a non-production Okta org |
|---|---|---|
| A01 — enrollment | Through CLI/UI run candidate login against a local IdP, verify mapping but no credentials, publish and roll back; inspect zero management requests. | Okta app setup and admin experience. |
| A02 — browser and CLI | Two distinct HTTPS sites, real browser, two replicas; login, rollover, wrong browser, named CLI, logout, no elevation from stale/untrusted context. Verify access to a protected resource. | Okta assertion format, encrypted/signature settings, MFA policy and logout behavior. |
| A03 — provisioning | SCIM **client** drives Pathwarden and stateful directory supplies pull data. Reorder/repeat changes; deny old credentials after disable/reactivate. | Okta connection test, emitted identifiers, assignment and suspension event semantics and real scoped OAuth. |
| A04 — faults | Interrupt final page, race restrictive push against pull, rotate keys, lose write response, restart/overlap workers and advance clock. Inspect authority and durable obligations, not just call counts. | No tenant required by A04; this proves the local recovery contract only. |
| A05 — discovery | Seed direct and inherited memberships, empty targets and collision cases; observe independent ownership and actual portal/review decisions. | Provider listing, inheritance and launch semantics. |
| A06 — write-back | Independent fixture state/journal confirms scoped mutations, no observe-only writes, and retained unrelated assignments across ambiguous responses and expiry. | Real resource-set enforcement, assignment propagation and eventual readback. |
| A07 — drain | Interrupt pending revoke; prove cleanup blocked, drain and confirm fixture state, re-enroll with no stale privilege. | Independent tenant-side confirmation of residual access and teardown. |

See [offline provider research and fixture selection](../../specs/okta-operator-parity/mock-research.md). The offline lane is the development path now. A release can report which offline scenarios passed; it cannot claim the six tenant-marked acceptance cases until a dedicated authorized non-production org is available.

## Rationale

Sharing the active connector revision prevents candidate tests and live login from evaluating different policy. Independent assignment readback distinguishes local approval from remote delivery, especially after a timeout.

## Alternatives

- A single “Okta enabled” toggle conflates login authority with assignment mutation, and makes it unsafe to deploy SSO alone.
- Extending only the static YAML or only the web handler leaves candidate and runtime policy on different paths. A second copy of identity or grant state would race the existing revocation owner.
- A request recorder with fixed successful JSON responses can test parsing but cannot demonstrate convergence, absence of accidental writes or read-after-write confirmation. A generic IdP can exercise browser protocols; it cannot establish Okta management compatibility.

## Accessibility

Represent approval, pending delivery, confirmed access, local denial and outstanding remote revocation as distinct text states in both operator surfaces; do not rely on color to convey a security decision.

## Style Guidance

Use the same status names and redaction rules in the portal and CLI. Show the next safe action instead of returning provider payloads.

## Open Questions

Tenant-specific behavior remains unverified until a dedicated authorized non-production organization is available. This is an acceptance limitation, not an implementation dependency.
