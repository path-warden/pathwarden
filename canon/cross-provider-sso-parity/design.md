---
schema_version: 1
id: OKF-EW26SKVTQ9SD
type: design
---

# Cross-provider SSO parity design

## Context

The [comparison](../../docs/reference/teleport-compatibility/sso-provider-parity.md) locates the consequential failures between the callback and the protected resource, not in the presence of an OIDC or SAML button. Design for effective access and observed upstream state. Teleport's private Enterprise validators are not a reusable implementation or an acceptance oracle.

## User Need

An administrator can stage and prove a connector without granting access, migrate without changing who can reach a resource, and recover from an IdP outage without locking out other users. An employee gets the intended session lifetime and only the resource/action authority that was actually verified. A workforce administrator can delegate read, provisioning and narrowly owned write authority independently of login.

## Design

### Verified identity to effective access — REQ-001, REQ-002

Keep protocol verification in `pw_sso` and its runtime adapters; move shared post-verification decisions out of per-protocol web return paths. Supply verified provider identity, evidence timestamp, independently identified source limits, and allowlisted mapping inputs to one evaluator for ordinary login and candidate simulation. Use an immutable provider namespace (issuer + `sub`, GHES installation/server + numeric account ID, SAML issuer + a configured stable identifier). Treat mutable NameID/email as a label unless a reviewed provider profile guarantees a stable identifier. Preserve existing managed `(tenant, integration, immutable uid)` bindings. On collision or ambiguous migration withhold issuance; explicit privileged linking records both subjects and requires fresh proof. Do not use display-name equality to share the MFA subject of separate registrations.

The evaluator normalizes bounded inputs, applies ordered transformations, determines roles from explicit rules and permitted existing targets, then projects only allowlisted external traits into the credential. Preserve signed evidence provenance and protected local fields. Model GitHub's team-to-role-before-trait-transform semantics explicitly in the migration profile or flag an unsupported translation. Limit mapping expression features, capture length, rule count and output bytes; rejection of oversized evidence is whole-decision, not truncation into a different policy. `pw_websession` and credential issuers carry the released projection; `pw_rbac` still makes resource decisions. A test-purpose result has diagnostics, never an issuance interface.

Introduce distinct deadlines: consume-by for the verified callback, deliver-by for the CLI, and authority-until for the authenticated grant. Token/assertion acceptance windows decide whether evidence may be consumed now. Model actual upstream session limits separately (e.g. SAML `SessionNotOnOrAfter`); do not silently convert every short-lived ID token into either a twelve-hour grant or a ten-minute grant. Explicit connector policy chooses whether credential expiry also caps local login; absent trusted upstream session limits use an explicitly configured local ceiling. Existing deployments retain a bounded compatibility ceiling until an operator reviews the proposed change. Compute issued expiry as the earliest of the source grant deadline, cluster and role caps, any requested shorter duration and parent expiry. Recheck current authority at issuance and renewal. Never extend old grants or infer the reason for an untyped historical deadline. Migrate storage readers before new writers; exercise stale old records through expiry.

### Directory, protocol and profile adapters — REQ-003, REQ-004, REQ-007

Directory resolution returns a complete, scoped membership result or a categorized failure, not roles. Scope it to configured origin/tenant, subject, credential and membership mode; define freshness at the authorization decision. First release can resolve on demand with no cross-login cache. Bound deadlines, pages, bytes, group count and concurrency; honor rate limits within a total budget. Do not send credentials across origins or silently use stale/partial results. Entra trusts a verified overage indicator but chooses its own Graph base, tenant, credential and continuation policy. Google uses delegated read-only scopes, distinguishes transitive Cloud Identity from direct Directory membership, and never silently switches semantics. GitHub OAuth keeps existing org/team behavior, including org-only mappings, while binding identity to the installation and durable numeric ID. GHES web/API origins and TLS trust are registered configuration, not derived from callback data.

Extend the typed OIDC/SAML resource, not a separate engine per logo. Carry the selected registered callback and client auth through the transaction; keep login and MFA registration/settings distinct. Check ordinary max age against signed `auth_time`; verify UserInfo `sub` before allowing supplemental attributes and never let it override confirmed identity/assurance. Signed request objects use a dedicated signing reference and vetted algorithms. SAML POST requests and inline descriptors use the same pinned or explicitly operator-authenticated trust model as fetched metadata; a certificate merely present in untrusted XML is not a trust anchor. Retain sign/encrypt and browser binding requirements. Build versioned profiles for dialects and preset-only vendors with explicit fields, not hidden behavior based on connector name. Dashboard launch starts a solicited transaction. Support signed SLO correlation and bounded session indexes with local-first revocation.

### Operator lifecycle and assurance — REQ-005, REQ-006, REQ-008

Deepen `pw_adminops` existing candidate operations and `pw_sso::ProviderRegistry`. Managed Okta enrollment keeps its org/material restrictions; shared operations own candidate ID, connector revision, actor/browser, material and **policy** digests, proof expiry, activation/default CAS and monotonic rollback revision. Read-only static definitions can be cloned to a new managed name, not mutated through a controller. Generalize the default pointer without competing with the old managed default. A failed explicitly selected connector stays unavailable rather than routing around it. Isolate provider-specific construction/refresh failures; keep global ownership/schema ambiguity fatal. Separate preflight, full protocol test, explanation and issuance. Bind proof to the exact inputs tested, invalidate it on rotation/role changes, and require independent recovery access before default cutover. Terraform and Kubernetes reconcile candidate intent/status; a recorded, still-valid human test authorizes activation. They do not impersonate an operator or persist test credentials.

Generalize the single-use action record from managed publication. Bind original principal, compatible verified subject binding, session, action, target, request parameters or digest, connector/policy revisions, freshness and (for CLI) requesting key. Check again when consuming proof and performing the operation. OIDC validates fresh signed `auth_time` and accepted ACR; SAML requests ForceAuthn and validates fresh AuthnInstant and class on the same verified statement. Support same or separately registered MFA app only with an approved stable-subject correlation (pairwise subjects need explicit binding). Existing native WebAuthn remains available; GitHub alone cannot satisfy delegated MFA. No global MFA upgrade to the parent identity. Web/CLI/desktop use one approval contract. CLI enrollment signs a client-generated key, not a private key supplied by the server; headless approvals mint short-lived action-specific authority, no durable profile. Desktop approval is a separate client deliverable. Signout always revokes locally before best-effort authenticated upstream logout; browser explicitly performs top-level navigation to a validated destination, and CLI distinguishes local cleanup from central revocation.

Delegated approval is an opt-in role rule scoped to resource and action. It does not replace `require_mfa`: native certificate MFA remains mandatory wherever that flag applies (`OKF-1JMDBJ6XZKN9`, REQ-142/143). When both rules match, admission requires both. Derive the target and action from the operation being admitted and bind approval to current role and connector revisions. A change to either invalidates approval. A role that omits the delegated rule keeps its existing behavior.

For native clients, bind the SHA-256 fingerprint of the issued leaf certificate (DER) to its exact accepted device grant on the server. Resolve the fingerprint only from the verified transport. At delegated admission, require the live grant, its verified provider subject, and fresh approval of the exact operation. A username, client-provided handle, or certificate MFA marker cannot supply a missing origin. Unbound certificates remain usable for ordinary operations but require a new sign-in for delegated operations. No certificate-format change or fallback to account-level connector selection.

For SSH, the protected operation is admission of one shell or exec channel, not issuance of an SSH certificate. Bind approval to the server, requested OS login, shell versus exec, and the exact exec command. Consume it at channel admission before launching the process. A second channel on the same authenticated connection needs a separate approval when its role rule matches. Keep ordinary RBAC and native certificate MFA checks in force.

For protected Pathway SSH, keep the verified routed TLS connection for destination selection. Inside that connection, the source proxy terminates a second mutually authenticated TLS handshake requiring the original device certificate and key. Both credentials must identify the same principal; neither can add roles or MFA to the other. Use the inner verified transport only to resolve the native origin. Carry the SSH stream inside that handshake and retain both trust lifetimes. An ordinary SSH connection without this handshake cannot satisfy delegated approval.

### Separately enrolled workforce, issuer and telemetry — REQ-009

Generic SCIM binds an OAuth client, connector/tenant and pre-created governed lists; external groups affect membership, not role definitions. Entra workforce pull has its own graph scopes/checkpoints and reconciles users and nested list memberships from complete observations. AWS Identity Center reconciles scoped account/permission-set/principal assignments through durable intent, asynchronous completion and independent readback. Reuse fenced observation/denial/cleanup semantics, not Okta identifiers, event classifications or blanket writer authority. Existing local approvals do not automatically claim manual or inherited edges. A downstream SAML IdP is a separate issuer: registered SP metadata, exact ACS, independent signer/rotation, per-SP policy and attribute release, distinct audit. A telemetry reader ingests tenant logs/inventory with a cursor, deduplication and retention, but cannot grant, provision or repair access. Qualify these as separate products; no generic interactive OIDC IdP is inferred from cloud-specific signing.

**P18 and P19 permission review — owner approved for local implementation and isolated testing.** For [P18](../../specs/cross-provider-sso-parity/p18-scim-protocol-review.md), Pathwarden issues client-credentials access tokens for a confidential client bound to one tenant, one SAML source, pre-created lists and explicit read/write scopes. Never adopt by email, create roles from group names, or change existing Okta route ownership. Use the pinned independent generic SCIM client; no SailPoint support claim follows. For [P19](../../specs/cross-provider-sso-parity/p19-graph-permission-review.md), separately enroll a read-only Graph application for tenant-consented application, user and group membership reads. Pin queries to the configured tenant and resource service principal. Nested membership affects governed lists only for independently app-assigned users. Never request write rights or reuse a login registration. This approval grants no tenant consent, production access, deployment or remote write authority.

**P20 and P21 permission reviews — owner approved for local implementation and isolated tests.** [P20](../../specs/cross-provider-sso-parity/p20-aws-assignment-review.md) uses independently enrolled reader and writer credentials for expressly registered direct user/group edges. Require exact-edge consent and expiry, persist async operation IDs, and confirm outcomes by independent readback. Quarantine ambiguous delivery and preexisting assignments; never automatically adopt or blindly retry. [P21](../../specs/cross-provider-sso-parity/p21-downstream-saml-review.md) accepts signed SP requests for exact registered ACS endpoints, issues short-lived signed POST assertions with pairwise subjects and per-SP attribute policy, and uses dedicated outbound signing keys with rollover overlap. A fresh authorized dashboard launch starts at the registered SP. No unsolicited endpoint or upstream key reuse. Prove isolation and replay with two local SPs. Neither approval authorizes live AWS writes, production keys, deployment or external qualification.

**P22 permission review — owner approved for local implementation and isolated tests.** The [telemetry profile](../../specs/cross-provider-sso-parity/p22-okta-telemetry-review.md) enrolls an independent read-only Okta service app for System Log, registered app assignments, referenced users' roles and active API-token metadata. Commit validated continuations with privacy-allowlisted observations; publish only complete inventory. Distinguish observed and inferred paths, staleness and gaps. Scope view, disable and purge by enrollment; retain live data seven days by default (one to thirty configurable). No login, RBAC or workforce writer consumes telemetry. No live tenant, deployment or external qualification is authorized.

## Constraints

Production credentials, remote writes, deployments and interoperability claims are not authorized by this plan. Use independent test registrations and synthetic users. Never record raw tokens, private keys, assertions or broad directory attributes in audit, IaC state, metrics or evidence. Preserve existing Okta isolation, break-glass, source conflicts and direct-edge consent. No ordinary login depends on a management writer, downstream IdP or tenant-wide telemetry reader.

## Rationale

Using the same evaluator and verifier for candidate and active login makes effective-access comparisons meaningful. Separating the local grant deadline from replay expiry fixes the session defect without introducing unbounded renewal. Keeping discovery, workforce sync and outbound issuance independent makes differences in upstream read/write authority testable.

## Alternatives

A broker-only plan would hide vendor behavior without solving local traits, MFA, lifetime or operator cutover. Duplicating the Okta management stack per vendor would force login customers to enroll unnecessary privileges. Copying Teleport's broad authoritative assignment model or allowing unsolicited SAML by default conflicts with existing authority; retain the narrower behavior and disclose the difference.

## Accessibility

TODO

## Style Guidance

TODO

## Open Questions

TODO

## Related Requirements

- OKF-1JMDBJ6XZKN9
- OKF-765QEJJMF2T2
- OKF-7WFE4W4DQX47

