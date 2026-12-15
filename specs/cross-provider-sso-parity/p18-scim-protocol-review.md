# P18 — SCIM protocol and permission review

**Status:** research input only. This review does not approve implementation, claim protocol readiness, or qualify a tenant/client. P18 remains a separately released REQ-009 capability.

## Scope and authority

The approved local authority is REQ-009 and the P18 row in the implementation plan: generic SCIM/OAuth is to be bound to an enrolled identity source and pre-created governed lists; it must provide discovery, Users/Groups lifecycle, stable IDs, scoped filtering/paging, mapping, audit, durable denial, and explicit handling of ambiguous identity matches. Incoming group names must not create roles. The independent proof calls for an authorized SailPoint or generic SCIM client plus a supported SAML identity, including rename, concurrent patch/retry, list removal, deactivate/re-provision, and cross-tenant/ambiguous-list denial ([requirements](requirements.md), REQ-009; [tasks](tasks.md), P18).

The existing repository is evidence of constraints, not evidence that P18 is complete. `pw-scim` currently models users/groups and group-to-role resolution, while lifecycle disable/delete must be combined with account tombstone, subject epoch, serving cutoff, and audit intent ([`crates/scim/DESIGN.md`](../../crates/scim/DESIGN.md)). Existing workforce design keeps login, SCIM push, pull readers, and governance separate; the SCIM adapter does not mint credentials, decide roles, or directly update the account store ([Okta parity design](../../canon/okta-operator-parity/design.md), “Workforce reconciliation”).

## Approved facts (local policy)

- SCIM/OAuth workforce management is not implied by adding an inbound login connector. Its client, tenant/integration binding, scopes, list bindings, lifecycle, audit, denial, and release evidence are separate.
- Membership is an input to a pre-created governed list. It is not a role definition. A SCIM `Group.displayName`, `externalId`, or incoming group name cannot create or select a Pathwarden role without an explicit local binding.
- Stable SCIM resource IDs and login identifiers are distinct. Equal email/display name is insufficient for adoption or cross-source linking. Any adoption of a temporary subject must be explicit and approved.
- Disable, delete, removal, and re-provision must preserve restrictive lifecycle semantics: durable local denial/revocation first; reactivation does not restore old sessions, certificates, or expired authority.
- A partial page sequence, timeout, 403, rate limit, ambiguous not-found, or failed retry is not an authoritative empty membership set. Absence-based removal requires a complete scoped observation and the applicable local confirmation policy.
- Credentials and observations are integration/tenant scoped. A login token, SAML assertion, OIDC claim, Graph overage result, or another tenant's SCIM object does not authorize this workforce integration.

## Protocol authority and interoperability facts

### RFC 6749 (OAuth 2.0)

RFC 6749 defines OAuth roles and says an access token denotes scope, lifetime, and other access attributes ([§1](https://www.rfc-editor.org/rfc/rfc6749.html#section-1)). The client-credentials grant is for a client acting on its own behalf; the client authenticates to the token endpoint and requests `grant_type=client_credentials` ([§4.4](https://www.rfc-editor.org/rfc/rfc6749.html#section-4.4), [§3.2.1](https://www.rfc-editor.org/rfc/rfc6749.html#section-3.2.1)). Scope is a space-delimited, authorization-server-defined set; the server may reduce the requested scope and must report the effective scope when it differs ([§3.3](https://www.rfc-editor.org/rfc/rfc6749.html#section-3.3), [§5.1](https://www.rfc-editor.org/rfc/rfc6749.html#section-5.1)).

**Qualification consequence:** “OAuth client credentials” does not establish tenant, list, resource, read/write, or role authority by itself. Enrollment must record the token endpoint, client authentication method, requested/effective scopes, audience/resource conventions where used, tenant/integration binding, and separately verified permissions. Tokens must be protected and never written to audit/evidence.

### RFC 7643 (SCIM core schema)

RFC 7643 supplies the platform-neutral JSON schema for Users, Groups, extensions, and service-provider configuration ([abstract and §§3–5](https://www.rfc-editor.org/rfc/rfc7643.html)). Common resource metadata includes server-assigned `id`, `externalId` (client-provided identifier), and `meta`; these have different ownership and correlation implications ([§3.1](https://www.rfc-editor.org/rfc/rfc7643.html#section-3.1)). User and Group schemas define the core attributes and group member references ([§§4.1–4.2](https://www.rfc-editor.org/rfc/rfc7643.html#section-4.1)). Service-provider configuration advertises supported patch, bulk, filter, change-password, sort, and etag capabilities and limits ([§5](https://www.rfc-editor.org/rfc/rfc7643.html#section-5)).

**Qualification consequence:** do not assume optional capabilities. The advertised configuration, resource types, schemas, mutability/returned attributes, and actual behavior must agree. `id` is not an immutable upstream login subject, and `externalId` is not proof of identity ownership without an enrolled mapping policy.

### RFC 7644 (SCIM protocol)

SCIM uses HTTP and leaves authentication/authorization to standard mechanisms; the service provider must map the authenticated client to an access-control policy ([§2](https://www.rfc-editor.org/rfc/rfc7644.html#section-2)). Base URIs may include a path prefix and clients must percent-encode URLs ([§1.3](https://www.rfc-editor.org/rfc/rfc7644.html#section-1.3)). Core operations are resource GET, query POST/GET, create POST, replace PUT, partial PATCH, and DELETE ([§§3.2–3.6](https://www.rfc-editor.org/rfc/rfc7644.html#section-3.2)).

- **Discovery:** service-provider configuration, resource types, and schemas are discovery resources; use them to determine advertised endpoints and capabilities ([§4](https://www.rfc-editor.org/rfc/rfc7644.html#section-4), with schemas defined by RFC 7643 §§5–7).
- **Filtering/paging:** list queries use `filter`, `sortBy`, `sortOrder`, `startIndex`, `count`, and `attributes`/`excludedAttributes`; `ListResponse.totalResults` and `itemsPerPage` describe the result ([§3.4.2](https://www.rfc-editor.org/rfc/rfc7644.html#section-3.4.2)). Filter grammar and server limits are not permission grants; an unsupported/invalid filter is an error, not permission to use an unbounded or cross-tenant fallback.
- **Updates and concurrency:** PATCH has operation/path/value semantics and must be validated against the resource schema ([§3.5.2](https://www.rfc-editor.org/rfc/rfc7644.html#section-3.5.2)); PUT replaces attributes according to mutability rules ([§3.5.1](https://www.rfc-editor.org/rfc/rfc7644.html#section-3.5.1)). `ETag`/`If-Match` conditional requests are the protocol’s precondition mechanism for avoiding lost updates; resource versioning and conditional retrieval are described in [§3.14](https://www.rfc-editor.org/rfc/rfc7644.html#section-3.14).
- **Errors/retry:** SCIM defines HTTP status and SCIM error response shapes, including `scimType` ([§3.12](https://www.rfc-editor.org/rfc/rfc7644.html#section-3.12)). Retry policy must classify transport failures, 429/rate limits, 5xx, authentication/authorization failures, conflicts, validation errors, and precondition failures separately. Retrying a non-idempotent create without an idempotency strategy can duplicate resources; retrying a stale PATCH/PUT without re-reading its version can overwrite a concurrent change.

RFC 7644 is updated by RFC 9865 (cursor-based pagination) and RFC 9967. Cursor support is therefore a possible later compatibility profile, not a reason to silently reinterpret the RFC 7644 index/count contract ([RFC 9865](https://www.rfc-editor.org/rfc/rfc9865)).

## SDK/client compatibility observations

SailPoint’s first-party SCIM 2.0 connector documentation is a compatibility target, not a conformance oracle. It documents schema and `ResourceType` discovery before account loading; account and group filters; optional explicit attribute requests; page sizes (default 50); and delta aggregation only when `lastModified` plus filtering are supported ([SailPoint connection and aggregation guide](https://documentation.sailpoint.com/connectors/scim_2_0/va/help/connecting.html)). It supports OAuth client credentials among several authentication modes, so a client-credentials-only profile must be explicitly qualified rather than inferred from all SailPoint configurations (same guide, OAuth 2.0 section).

SailPoint documents provisioning as disabled by default and separately configurable, and its connector retry behavior is configured by matching provider error strings; aggregation retry has operator-configured wait and maximum retry count ([provisioning/retry guide](https://documentation.sailpoint.com/connectors/scim_2_0/va/help/retry_configurations.html)). This means qualification must test the exact connector mode, provisioning switch, error body/status combinations, page/filter behavior, and retry settings. It does **not** justify treating arbitrary error-message substring matches as a safe server-side retry contract.

For the independent generic-client test, the repository already pins [`scim2-client==0.14.1` and `scim2-models==0.12.4`](../../test/okta/clients/requirements.lock). Its [existing SDK fixture](../../services/auth/src/tests/workforce_acceptance/sdk.rs) exercises the Okta profile, not P18. Reuse the client against a separately enrolled generic endpoint and complete a SAML login and a protected-resource decision. This would not qualify SailPoint.

## Membership authority explicitly **not** implied

The following are not membership authority for a governed list: successful SAML/OIDC login; a SAML group/role claim; an OAuth access token without an enrolled integration/list binding and effective scope; an inbound SCIM group name or display name; equal email, username, title, or other mutable label; a SCIM `externalId` supplied without a verified mapping policy; a stale/partial list page; a failed or ambiguous lookup; a login-time directory-overage result; an Okta login app assignment; or a local role binding copied from another tenant. No inbound connector grants standing resource access merely because its subject can authenticate.

The local authority remains the explicit governed-list binding plus a complete, current, tenant-scoped SCIM observation accepted by the lifecycle owner. Existing role bindings are local policy; SCIM may change membership in the bound list, but cannot invent roles or bypass lifecycle denial.

## Unresolved decisions / qualification requirements

These are release gates, not approved facts:

1. Name the supported SCIM client(s), versions, OAuth token endpoint/authentication profile, tenant binding, scopes, and exact Users/Groups/schema extensions. Record unsupported combinations.
2. Decide and document the discovery policy: required endpoints, capability minimums, schema/resource-type checks, path-prefix handling, and behavior when a provider omits or misreports discovery.
3. Define supported filter operators, maximum page size, deterministic ordering, one-based `startIndex` behavior, response-size limits, and whether RFC 9865 cursor pagination is supported. Prove no cross-tenant query or continuation is followed.
4. Define update preconditions and conflict handling: ETag requirements, behavior on missing ETag/`412`, PATCH/PUT field ownership, concurrent rename/member edits, and safe create retry/idempotency handling.
5. Define retry classes, `Retry-After` handling, bounded backoff/jitter and durable retry budget. A timeout or 429 must not become an empty authoritative set or synthetic success.
6. Define identity correlation and explicit temporary-subject adoption. Prove rename preservation, ambiguous display/title/email matches, stable-ID behavior, and no cross-tenant adoption.
7. Define list lifecycle and authority cutoffs: pre-created list enrollment, mapping revision, removal/deactivation denial ordering, re-provision behavior, stale-observation ceiling, audit fields, and cleanup/recovery after a worker crash.
8. Qualify with an authorized SailPoint or generic SCIM client and a supported SAML identity. Exercise provision, rename, concurrent PATCH/retry, list removal, deactivate, re-provision, malformed/absent data, stale revision, cross-tenant and ambiguous-list cases, and final protected-resource allow/deny outcomes. Record versions, exact profile, result, residual access, teardown, and no secrets/assertions.

Until those decisions and independent evidence exist, P18 is an unresolved, separately governed capability—not a claim of SCIM support or readiness.
