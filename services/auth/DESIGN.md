# auth — Design

## Purpose
The auth service is the cluster's certificate authority front end and identity API. It exposes an
HTTP/JSON interface (an `axum::Router` over a shared `AuthState`) for node/bot join, X.509/SSH/JWT
credential issuance, bot impersonation, browser web sessions, CLI login tokens, WebAuthn enrollment
and verification, admin operations (locks, CA rotation, audit search), SCIM Users/Groups
provisioning, and resource inventory CRUD. It speaks plain HTTP: the proxy terminates TLS (the
service is fronted by ALPN `pathward-auth`) and forwards requests here. Caller identity for issuance
endpoints comes from the client certificate passed in `Authorization: Bearer <base64(DER)>`, never
from the request body.

## Public API / Endpoints
All routes are registered in `router()` (`src/lib.rs`). Handlers live in `src/handlers.rs`; DTOs in
`src/dto.rs`. "Admin-gated" means the handler calls `require_admin` (caller cert must carry the
`admin` role). "Cert-authed" means the handler calls `authed_identity` (a valid, non-expired client
cert is required) but not admin.

Join & CA material:
- `POST /auth/v1/join` — typed node, bot, relay, or Kubernetes service-account enrollment.
  The body is `JoinCtx { token, method, target: { kind, name } }`; missing/dual/unknown target
  fields, unknown methods, wrong kinds, and allowlist mismatches deny before consumption.
  Token or verified service-account authority—not a preexisting user session—authorizes this
  rate-limited route. Audited identity/generation publication and issuance preserve single-use,
  expiry, theft-lock, and exact-operation recovery guarantees.
- `POST /auth/v1/join/status` — the same typed request and operation key can recover only the
  original accepted operation under current source authority; it cannot retarget a grant.
- Federation enrollment uses its separate scoped-token handshake. Leaf requests configure
  `root_ca_pem` before transport; token consumption, trust, and the public replay receipt are
  atomically bound. Malformed/non-CA peer material cannot consume the token; changed enrollment
  material cannot recover an earlier accepted operation.
- `GET /auth/v1/ca/certs` — return active CA certs for a CA type selected by the `x-ca-type` header
  (`tls` default, `ssh`, `jwt`). Public material, but clients fetch it only over already verified TLS.

Certificate / token issuance (all cert-authed unless noted):
- `POST /auth/v1/issue/tls` — renew/re-issue the caller's TLS cert. `renew:true` requires the
  presented cert be renewable. Checks locks; caps TTL to `caps.renewal`. Preserves the caller's
  username, roles, traits, `bot_name`, and `pinned_ip`.
- `POST /auth/v1/issue/tls/impersonate` — issue an impersonated TLS cert (see Architecture). Requires
  a renewable bot cert; requested roles must be a subset of the bot record's permitted roles. Result
  is non-renewable, carries no `bot_name`. TTL capped to `caps.impersonated`.
- `POST /auth/v1/issue/tls/app` — issue an app-scoped TLS cert carrying a `RouteToApp`. Requires an
  impersonated cert (non-`bot` role AND non-renewable); rejects bot certs. TTL capped to
  `caps.app_cert`. Current reviewed relay definitions, required roles, port policy, and app RBAC
  are mandatory; there is no permissive legacy issuance path.
  An explicit `App:Connect` rule also applies; it does not replace `App:Read`. Delegated
  issuance binds the reviewed name or alias, port, cluster, session and effective TTL.
  `pathway/<id>` is a different namespace, checked against the owner's accepted grant.
  A routed Pathway credential alone cannot authorize a protected SSH shell or exec.
  Each such channel needs fresh approval bound to its destination, login and command.
- `POST /kube/v1/kubeconfig` binds a delegated `KubeCluster:Connect` to the configured
  Kubernetes target (`PATHWARD_KUBEACCESS_CLUSTER`), not the Pathwarden issuer name.
  Before dialing upstream, the service checks the verified leaf's issuance receipt,
  the live policy and parent session. It spends that receipt once per connection.
  An unnamed reverse tunnel cannot satisfy a target-specific grant or rule out a
  deny or delegated rule. Unconditional ordinary relay access is unchanged.
- Delegated database approval releases one scoped certificate, binding the database resource
  revision, protocol, session and effective TTL. This does **not** enable database proxying:
  the public proxy rejects database ALPN until a database session coordinator is wired in.
- For a delegated `Cluster:Write` role update, the browser submits `x-admin-approval-id`
  on `PUT /admin/v1/roles/{name}` with the reviewed operation key and role definition.
  The role write and challenge consumption share an audited transaction. Approval does
  not set `mfa_verified` or authorize other admin mutations. Remote desktop and moderated
  sessions need their own resource and admission point before they can use this flow.
- `POST /auth/v1/issue/tls/delegated` — issue from an accepted Pathway delegation grant.
  The TLS caller must hold `pathways-orchestrator`. `DelegatedReq` accepts only `pathway_id` and
  optional `ttl_secs`; caller-supplied owner, roles, and traits are rejected. Subject, traits,
  delegated roles, route, and lifetime come from the stored owner grant. Both actor and owner
  remain subject to current role, MFA, and lock policy. The result is non-renewable, has no
  `bot_name`, and is bounded by the grant, source credential, and `caps.pathway`.
- `POST /auth/v1/issue/mfa` — authenticated-subject WebAuthn step-up. Requires a stable
  `Idempotency-Key`, signed UP and required UV, and an accepted atomic ceremony transition before
  credential issuance. Preserves source routing/identity authority, creates a non-renewable
  `mfa_verified` child, and caps expiry to source/policy and the original ceremony result.
  Retry after ceremony commit can complete issuance once. A lost server-generated private-key
  response returns typed `operation_indeterminate` with `fresh_authorization_required`, never
  blind secret replay or another signing effect.
- `POST /auth/v1/issue/ssh` — issue an SSH user cert (principals default to the caller's username).
  Checks locks; TTL capped to `caps.ssh_user`.
- `POST /auth/v1/issue/ssh/host` — issue an SSH host cert for the calling node. Checks locks; TTL
  capped to `caps.ssh_host`.
- `POST /auth/v1/issue/jwt/app` — derive an application JWT only from a matching app-scoped TLS
  source. App, session, and audience must match its signed route. Current app authority is
  rechecked, and expiry is bounded by the source and `caps.app_jwt`.

Bot records:
- `GET /auth/v1/bots/:name` — read a bot record's permitted roles. Cert-authed; requires the `bot`
  role AND the cert's `bot_name` to match `:name` (a bot may only read its own record).

Pathways lifecycle (specs/pathways §3.9; thin handlers delegating to an `Arc<Orchestrator>` —
registered only when `AuthState.pathways` is `Some`, else these routes return `not_found`/404). Caller
identity always comes from the client cert, never the body:
- `POST /auth/v1/pathways` — create a Pathway and block until it is `Ready` (`create_pathway` →
  `Orchestrator::create`). Requires a client-supplied `Idempotency-Key`; the server derives an
  actor/action-scoped operation identity and never generates a fallback for this request.
- `GET /auth/v1/pathways` — list the caller's Pathways; owner-scoped, an `admin` sees all
  (`list_pathways` → `Orchestrator::list`).
- `GET /auth/v1/pathways/:id` — fetch one Pathway (`get_pathway` → `Orchestrator::get`). A non-owner
  read returns a **generic `AccessDenied`** with no existence disclosure (non-disclosure).
- `DELETE /auth/v1/pathways/:id` — tear down and remove a Pathway (`delete_pathway` →
  `Orchestrator::delete`). Requires a client-supplied `Idempotency-Key`.

Web sessions (browser auth):
- `POST /auth/v1/web_sessions` — issue a browser session. Merges SCIM group-derived roles into the
  requested roles (`merge_group_roles`); TTL defaults to 12h. Returns a token + session id.
  (Not cert-authed — invoked by the SSO/connector flow.)
- `DELETE /auth/v1/web_sessions` — revoke all sessions for `?username=` (query param required).
- `GET /auth/v1/web_sessions/:id` — fetch a session record by id.
- `DELETE /auth/v1/web_sessions/:id` — revoke a single session.

Login tokens (CLI browser login):
- `POST /auth/v1/login_tokens` — accepts `{}` or `{"connector":"<name>"}`. Returns a public
  request ID, a private polling secret and a five-minute deadline. Only the ID goes in the browser URL.
- `GET /auth/v1/login_tokens/:id` — requires `Authorization: Bearer <poll_secret>`. A verified
  browser login matching the selected connector authorizes server-side issuance. The initiating
  CLI can consume the resulting credentials once; the browser cannot upload PEM to fulfill a request.

Admin operations (admin-gated):
- `POST /auth/v1/locks` — create a lock on a target (optional TTL); emits `lock.created`.
- `DELETE /auth/v1/locks/:target` — delete a lock; emits `lock.deleted`.
- `POST /auth/v1/ca/rotate` — rotate the CA of `ca_type` (`tls`/`ssh`/`jwt`); emits `ca.rotation`.
- `GET /auth/v1/audit` — search audit events by optional `kind` and `limit` (default 100).

RBAC roles (admin-gated; mirror the admin console's role CRUD so `pathwardctl role` can configure a
cluster from the command line):
- `POST /auth/v1/roles` — create an editable role from a `pw_rbac::Role` body (serde rejects invalid
  resource/action enums before the handler runs). Rejects a duplicate name (get-then-put) with
  **409 Conflict**; on success persists via `roles.put` and emits `role.created` with the acting
  `admin`, returning **201 Created**.
- `GET /auth/v1/roles` — list every role; returns `Vec<pw_rbac::Role>` (the stored `origin` is
  omitted).
- `DELETE /auth/v1/roles/:name` — delete an editable role; the store rejects deleting an immutable
  (built-in/config) role, and a missing name returns **404**. On success emits `role.deleted` with
  the acting `admin` and returns **204 No Content**.

WebAuthn:
- `POST /auth/v1/webauthn/credentials` — store a credential for a user. **Admin-gated.**
- `GET /auth/v1/webauthn/credential_ids/:user` — list credential ids + names (no public key).
- `GET /auth/v1/webauthn/has_credentials/:user` — boolean: does the user have any credentials.
- `POST /auth/v1/webauthn/challenges` — accepts `{}` and creates a challenge for the authenticated
  subject, including its UV policy. Client-selected usernames are rejected; self-service is not admin-gated.
- `POST /auth/v1/webauthn/verify` — accepts `challenge_id` and `response`, not a username. Uses
  authenticated subject/source, a stable operation key, and atomic audited verification/consumption.

SCIM (provisioning; not cert-/admin-gated in-process — fronted by the proxy/SCIM connector):
- `POST /scim/v2/Groups` — create/upsert a `UserGroup`; emits `usergroup.updated`.
- `GET /scim/v2/Groups` — list groups.
- `GET /scim/v2/Groups/:name` — get one group.
- `DELETE /scim/v2/Groups/:name` — delete a group (idempotent); emits `usergroup.deleted`.
- `POST /scim/v2/Users` — create/upsert a `ScimUser`.
- `GET /scim/v2/Users` — list users.
- `DELETE /scim/v2/Users/:name` — delete a user (idempotent).

Resources (inventory):
- `PUT /auth/v1/resources/:kind/:ns/:name` — register a resource with a TTL (default 600s); the `ns`
  path segment is accepted but unused (namespace fixed to `default` in keys).
- `DELETE /auth/v1/resources/:kind/:ns/:name` — deregister a resource.
- `GET /auth/v1/resources/:kind/:ns` — list resources of a kind.

### AuthState (shared state)
`AuthState` (in `src/lib.rs`) is the `Arc`-wrapped state injected into every handler. Fields:
- `ca: Arc<dyn Issuer>` — issues TLS/SSH/JWT credentials and manages CA rotation (`pw_ca`).
- `validator: Arc<dyn Validator>` — validates join tokens, returns granted + impersonate roles
  (`pw_join`).
- `rate: Arc<RateLimiter>` — per-IP join rate limiting (`pw_join`).
- `locks: Arc<dyn LockStore>` — user/target lockout store (`pw_locks`).
- `registry: Arc<dyn Registry>` — resource inventory (`pw_inventory`).
- `backend: Arc<dyn Backend>` — KV store for bot records, login tokens, SCIM users/groups
  (`pw_backend`).
- `audit: Arc<dyn Log>` — audit event sink (`pw_audit`).
- `web_sessions: Arc<dyn pw_websession::SessionManager>` — browser session issue/get/revoke.
- `webauthn: Arc<dyn pw_webauthn::Manager>` — credential/challenge storage and atomic audited ceremony verification.
- `group_role_bindings: BTreeMap<String, Vec<String>>` — **static** group name → roles granted by
  membership (SCIM group-to-role binding), seeded from config. At resolution time these are overlaid
  with any runtime bindings the admin console has persisted under `/group_bindings/<group>`, so
  console binding edits take effect live (see Architecture).
- `cluster: String` — cluster name stamped into issued identities.
- `credentials: Arc<pw_credentials::CredentialAuthority>` — shared attenuation and durable
  issuance boundary, including configured per-family TTL caps.
- `join_cert_ttl: Duration` — default TTL for join-issued certs.
- `pathways: Option<Arc<pw_pathways_svc::Orchestrator>>` — the Pathways orchestrator handle, when the
  feature is enabled (specs/pathways). `None` disables the `/auth/v1/pathways` routes (they 404); the
  `issue_tls/delegated` route remains registered regardless (it gates on the caller's role, not on this
  field).
- `checker: Arc<dyn pw_rbac::Checker>` — the cluster authorization checker. This is the **same shared
  `DynamicChecker` instance the orchestrator uses**, so a role edited through the admin console affects
  auth decisions live, with no restart (specs/admin-console-completion R11). The credential
  authority uses the same checker for mandatory application and cluster authorization.
- `roles: Arc<dyn pw_rbac::RoleStore>` — the cluster role store backing the admin-gated `/roles`
  CRUD endpoints. It is the same store the shared `checker` reads from, so a role created via
  `pathwardctl role create` is immediately visible to app-access enforcement (no restart).

`pw_credentials::TtlCaps` holds `renewal`, `app_cert`, `app_jwt`, `ssh_host`, `ssh_user`,
`impersonated`, and `pathway` caps (defaults: 12h, 1h, 1h, 24h, 12h, 1h, 24h).

## Architecture & Implementation
The service is a thin HTTP composition layer over the domain crates: it owns no business logic for
crypto, RBAC, or storage — it wires requests to `pw_credentials`, `pw_ca`, `pw_join`, `pw_locks`, `pw_inventory`,
`pw_audit`, `pw_websession`, `pw_webauthn`, `pw_scim`, `pw_pathways_svc` (the `Orchestrator`, behind the
optional `pathways` handle), and `pw_backend`, all behind trait objects on `AuthState`. The router is built by `router(state)` and served by `serve()` via plain `axum::serve`
with graceful shutdown — TLS is the proxy's job.

Request → handler flow (credential derivation):
1. `AuthRequest` supplies a possession-backed `AuthContext` from verified TLS transport; a
   caller-provided certificate string is not authentication. Browser Pathway creation instead
   supplies the accepted session context, never fabricated certificate claims.
2. `CredentialAuthority::bind` selects this source. Derivation checks identity/trait attenuation,
   current roles and MFA requirements, locks, resource grants, and configured lifetime caps.
   Ordinary TLS/MFA reissues preserve routing and recheck current app, database, or cluster policy.
3. TLS sources resolve their DER fingerprint to the original accepted CA operation. Browser sources
   resolve the actual accepted session operation through the same bound `SessionManager`.
4. A source-bound operation records canonical purpose, request, parent operation/credential,
   policy predicates, and fixed effective expiry under `/auth/derivations/`.
5. Only accepted admission reaches `pw_ca::Issuer`; source and policy predicates remain held
   through its conditional signing outcome. Retries retain the original request and expiry;
   status access requires the original source, not merely the same username.

The implementation lives in `crates/credentials` so Auth and the co-located Pathways orchestrator
share one authority without a service dependency cycle. Bootstrap CA operations remain separate
from credential derivation. Existing TLS credentials without an accepted provenance index cannot
derive children; they require a fresh authorized join/login rather than synthetic backfilled authority.

Hardened bot-impersonation model (the security core of the service):
- On bot join, the granted `impersonate_roles` from the validator are persisted into a `BotRecord`
  at key `/bots/<name>` — this server-side record, **not the cert**, is the authority for what a bot
  may impersonate. The bot cert is renewable, carries the `bot` role and the `bot_name`.
- `issue_tls_impersonate` requires a renewable cert with the `bot` role and a `bot_name`; it loads
  the `BotRecord` and rejects any requested role not in `permitted_roles`. The issued impersonated
  cert is **non-renewable** and has **no `bot_name`**, so it cannot recurse back into impersonation
  or be renewed.
- `issue_tls_app` requires an impersonated cert specifically: it rejects any cert with the `bot`
  role or that is renewable. This forces the two-step `bot → impersonate → app` path and prevents a
  bot cert being used directly for app access. The app cert embeds a `RouteToApp` (app name, session
  id, target port, cluster).

Application grants come from the durable admin-published relay catalog, not caller-supplied labels
or live relay advertisements. Issuance requires an initialized catalog generation, matching app
definition, allowed target port, required role, and current app RBAC. The generation and matching
definition revisions fence publication. Missing catalog authority is unavailable, not an opt-out.

Pathway creation passes the owner's actual TLS or browser `AuthContext` to the shared authority.
It persists an immutable accepted delegation grant before signing: owner claims, original source
provenance, selected roles, Pathway ID, policy predicates, and bounded expiry. The selected roles
must be held by the owner and cannot include `admin`, `bot`, `pathways-orchestrator`, or `proxy`.
The HTTP orchestrator endpoint may subsequently refer to that grant, but cannot supply or expand
the owner's claims. Runtime certificates use the signed reserved route
`route_to_app.name = "pathway/<pathway_id>"` with `target_port = 0`. They are terminal:
the shared credential authority rejects them as parents for every issuance purpose,
including same-route app certificates. Non-renewability alone does not prevent minting.
Owner access uses a concrete target port; trusted egress derives from retained owner
authority rather than the guest leaf. Original owner and current actor policy are
rechecked at issuance; locks and grant revisions remain publication fences.

Group-role merge at web-session issuance: `create_web_session` calls `merge_group_roles`, which
range-scans `/usergroups/default/*` from the backend, resolves the user's groups via
`pw_scim::resolve_group_roles`, and merges those roles into the requested base roles with
`pw_scim::merge_roles`. The bindings it resolves against are the static `group_role_bindings`
**overlaid with any runtime bindings persisted by the admin console** at `/group_bindings/<group>`:
`merge_group_roles` range-scans `/group_bindings/*` and, for each key, inserts the decoded
`Vec<String>` role list over the static map (console value wins). This binds SCIM group membership to
RBAC roles at session time, and lets a console binding edit take effect live at the next cert/session
issuance with no restart (specs/admin-console-completion R10).

Login-token flow is a two-actor handoff: the CLI creates a pending token and polls it; a browser
session fulfills it with creds; the first fulfilled read returns the creds and deletes the record
(consume-on-read) to limit private-key lifetime; tokens carry a 300s backend expiry.

Errors are uniform: handlers return `Result<_, ApiError>` (or wrap into `Response`), and `ApiError`
maps `pw_errs::Error::http_status` to an HTTP status with a plain-text body.

## Key Design Decisions & Rationale
- **Identity from the client cert, never the body.** Issuance authority is the presented cert
  (`Authorization: Bearer <base64(DER)>`), so a caller cannot self-assert a username or roles.
- **Server-authoritative bot record.** Permitted impersonation roles live server-side in
  `/bots/<name>`, not in the bot's cert, so a compromised/forged cert cannot widen what it may
  impersonate; the role set is re-checked from the backend on every impersonation.
- **Non-renewable, bot-name-less impersonated certs.** Prevents impersonation recursion and long-
  lived impersonated identities, bounding blast radius to a single short TTL.
- **App access requires the impersonated cert (two-step).** A bot cert is explicitly rejected for
  app issuance, ensuring the role-narrowing impersonation step always happens before app access.
- **Delegation is orchestrator-only with a control-plane denylist.** Only the `pathways-orchestrator`
  identity may mint owner-attributed Pathway certs, and the auth service independently refuses to embed
  `admin`/`bot`/`pathways-orchestrator`/`proxy` in a delegated cert — bounding blast radius even if the
  orchestrator is compromised. Delegated certs are non-renewable and bot-name-less for the same
  recursion-prevention reasons as impersonated certs.
- **Pathways routes are gated by state presence; non-disclosure on reads.** `/auth/v1/pathways` exists
  only when an orchestrator is wired into `AuthState`; a non-owner `GET` returns a generic
  `AccessDenied` so a Pathway's existence is never leaked.
- **Shared cluster checker for mandatory live RBAC.** `checker` is the same
  `DynamicChecker` the orchestrator holds, so console role edits affect both auth (app) and Pathway
  decisions live without a restart. App enforcement is mandatory for issuance and scoped reissue;
  current catalog and role revisions remain conditional publication fences.
- **Runtime group bindings overlay static config.** `merge_group_roles` overlays console-persisted
  `/group_bindings/<group>` bindings on top of the static `group_role_bindings`, so an admin can
  re-map a group → roles at runtime and have it apply at the next issuance, while config still seeds
  the defaults.
- **Silent TTL capping.** Over-cap requests succeed but are clamped, so clients need not know exact
  caps yet cannot exceed policy.
- **Admin gating via cert role.** Locks, CA rotation, audit search, WebAuthn credential storage, and
  role CRUD require the `admin` role on the presented cert (`require_admin`).
- **Role CRUD mirrors the console for CLI parity.** The `/roles` endpoints let `pathwardctl` create/
  list/delete editable roles against the *same* store the console and the shared `checker` use, so
  the command-line configuration workflow and the browser workflow converge on one role table.
  Mutations emit `role.created`/`role.deleted` attributed to the acting admin; deleting a built-in/
  config role is refused by the store.
- **Two-step web-session validation / consume-on-read login tokens.** Browser sessions are issued
  with merged group roles and validated out of band; login-token creds are deleted on first
  fulfilled read to minimize key exposure.
- **Plain HTTP, ALPN-fronted by the proxy.** The service does no TLS itself; the proxy terminates
  `pathward-auth` and injects trusted headers (e.g. `x-pathward-client-ip`), keeping the service
  simple and unit-testable.
- **Lock check before issuance.** Every issuance path consults `locks.check` so a locked
  target/user is denied new credentials immediately.

## Dependencies
Internal pw-* crates: `pw-errs`, `pw-backend`, `pw-ca`, `pw-identity`, `pw-rbac` (the shared
`Checker`/`DynamicChecker` used for live app-access enforcement at `issue_tls_app`, plus the
`RoleStore`/`Role` types behind the `/roles` CRUD endpoints; group→role
resolution at issuance is via `pw-scim`), `pw-join`, `pw-locks`, `pw-inventory`,
`pw-audit`, `pw-websession`, `pw-webauthn`, `pw-scim`, `pw-pathways-svc` (the `Orchestrator` plus its
`CreateReq`/`Pathway` DTOs reused by the Pathways handlers).
External: `axum` 0.7 (router/handlers), `tokio` (async runtime, TCP listener), `serde`/`serde_json`
(DTOs), `http` (status/headers), `hex` + `ring` (token hashing, random ids), `base64` (cert decode).
Dev: `tower` (`oneshot` for router tests), `async-trait` (the in-test `MemRoleStore` stub).

## Testing
Tests live in `src/lib.rs` under `#[cfg(test)]`. They build an `AuthState` over in-memory
implementations (`MemoryBackend`, `CertAuthority`, `TokenValidator`, `BackendLockStore`,
`BackendRegistry`, `BackendManager` for WebAuthn, `BufferLog`) and drive the real router via
`tower::ServiceExt::oneshot` — no port binding. Coverage includes: join returns cert + roles and
writes the bot record; bad token → 403; CA certs listing; issuance without a cert → 401; renew
requires a renewable cert; locked user denied; TTL silently capped; JWT app issuance; the full
impersonation model (non-renewable cert for permitted roles, reject non-bot cert, reject roles
outside the permitted set); app issuance requires an impersonated cert and embeds the route, and
rejects a bot cert; WebAuthn store/query with admin gating; web-session group-role merge and
issue/get/revoke; login-token create/fulfill/consume; admin-only lock create/delete and non-admin
rejection; admin CA rotation; admin audit search; and bot-record self-read enforcement.
MFA tests in `src/tests/mfa.rs` use real ES256 assertions, mTLS-derived caller context, the Auth
router, and faults at the actual durable ceremony boundary. They cover missing signed flags,
no certificate before commit, lost-response reconciliation versus indeterminate secret delivery,
changed assertion/TTL/source/operation rejection, and retained app route and short parent expiry.

A dedicated fixture, `build_with_app_rbac`, wires a real reviewed relay catalog,
`BackendRoleStore`, and its `checker()`. `app_access_reflects_store_role_edits_live` proves the live
path: with no allow rule for the caller's role `issue_tls/app` is 403; granting an `App` read rule
through the shared store flips the next issuance to 200; deleting the role denies again — all without
a restart (specs/admin-console-completion R11).

Role-endpoint coverage uses a `MemRoleStore` stub wired into `AuthState.roles` (its `delete` returns
`NotFound` for an absent key, matching the real store). `role_endpoints_admin_gated_and_roundtrip`
asserts: a non-admin POST/GET/DELETE all 403; create → 201; duplicate create → 409; list reflects the
created role; delete → 204; and re-delete → 404.

Pathways coverage uses a second fixture, `build_with_pathways`, that wires an `Orchestrator` over an
in-memory VM `BackendRegistry` (a `MockBackend`), an owner-scoped `pathway-user` RBAC role, a
shared `CredentialAuthority`, and `ImmediateReadiness` (no real tunnel) into `AuthState.pathways`. Tests cover: the
Pathways routes 404 when the orchestrator is absent (`pathways_routes_404_when_disabled`); a full
create → get → list → delete round-trip including the non-owner generic-denial read
(`pathways_create_get_list_delete_roundtrip`); and the delegation route —
`delegated_issues_owner_scoped_nonrenewable_cert` (owner attribution, requested-roles subset,
non-renewable, no `bot_name`, runtime route, and actual mTLS guest denial of same-route
app minting), `delegated_rejects_non_orchestrator_caller`
(an `admin` is privileged for locks/CA but **not** for delegation),
`delegated_rejects_caller_supplied_owner_and_roles`, and `delegated_refuses_locked_owner`.

## Relay provisioning & unified command cores (specs/resources-console)

`POST /auth/v1/relays` (`provision_relay`, cert-admin) is the CLI door for relay creation
(`pathwardctl relay create`): it delegates to the shared `pw-adminops::relays::provision_relay` core —
the same implementation the web console's `POST /admin/v1/relays` calls — which mints a single-use,
TTL'd node-join token (`pw-join::NodeTokenStore`), persists a relay definition, and renders the relay
YAML (token excluded). `GET /auth/v1/relays/defs` lists definitions.

More broadly, every operation exposed by both this service and the webadmin console now shares one
implementation in `pw-adminops` rather than duplicating handler logic: roles (`create`/`list`/`delete`),
locks (`create` with TTL/`delete`), audit `search`, and federation (`mint_token`, list/delete remote &
trusted). These handlers are thin adapters doing only cert-auth + (where needed) DTO projection; the
core validates, mutates, and emits the audit event (with a uniform `actor` field) so the CLI and web
interfaces can't drift. The federation token response is enriched with the non-secret leaf-join
coordinates (`cluster_name`/`root_addr`/`tunnel_addr`) so either door can assemble a complete leaf
config. `AuthState` carries the proxy public address + SNI for the generated relay YAML. The single
`random_token` generator lives in `pw-adminops` (previously copy-pasted here).
