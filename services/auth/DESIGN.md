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
- `POST /auth/v1/join` — node or bot join. Rate-limited per client IP; validates the join token via
  `Validator`; for a bot, persists a `BotRecord` (server authority for impersonation roles) and
  issues a renewable cert; for a node, issues a non-renewable cert. Returns cert/key/CA PEM, roles,
  and `token_hash`. (Token-authed, not cert-authed.)
- `GET /auth/v1/ca/certs` — return active CA certs for a CA type selected by the `x-ca-type` header
  (`tls` default, `ssh`, `jwt`). (Unauthenticated — public trust material.)

Certificate / token issuance (all cert-authed unless noted):
- `POST /auth/v1/issue/tls` — renew/re-issue the caller's TLS cert. `renew:true` requires the
  presented cert be renewable. Checks locks; caps TTL to `caps.renewal`. Preserves the caller's
  username, roles, traits, `bot_name`, and `pinned_ip`.
- `POST /auth/v1/issue/tls/impersonate` — issue an impersonated TLS cert (see Architecture). Requires
  a renewable bot cert; requested roles must be a subset of the bot record's permitted roles. Result
  is non-renewable, carries no `bot_name`. TTL capped to `caps.impersonated`.
- `POST /auth/v1/issue/tls/app` — issue an app-scoped TLS cert carrying a `RouteToApp`. Requires an
  impersonated cert (non-`bot` role AND non-renewable); rejects bot certs. TTL capped to
  `caps.app_cert`.
- `POST /auth/v1/issue/ssh` — issue an SSH user cert (principals default to the caller's username).
  Checks locks; TTL capped to `caps.ssh_user`.
- `POST /auth/v1/issue/ssh/host` — issue an SSH host cert for the calling node. Checks locks; TTL
  capped to `caps.ssh_host`.
- `POST /auth/v1/issue/jwt/app` — issue an application JWT (audience defaults to `app_name`). Checks
  locks; TTL capped to `caps.app_jwt`.

Bot records:
- `GET /auth/v1/bots/:name` — read a bot record's permitted roles. Cert-authed; requires the `bot`
  role AND the cert's `bot_name` to match `:name` (a bot may only read its own record).

Web sessions (browser auth):
- `POST /auth/v1/web_sessions` — issue a browser session. Merges SCIM group-derived roles into the
  requested roles (`merge_group_roles`); TTL defaults to 12h. Returns a token + session id.
  (Not cert-authed — invoked by the SSO/connector flow.)
- `DELETE /auth/v1/web_sessions` — revoke all sessions for `?username=` (query param required).
- `GET /auth/v1/web_sessions/:id` — fetch a session record by id.
- `DELETE /auth/v1/web_sessions/:id` — revoke a single session.

Login tokens (CLI browser login):
- `POST /auth/v1/login_tokens` — mint a pending login token (300s expiry) for the CLI to poll.
- `GET /auth/v1/login_tokens/:id` — poll status; once `fulfilled`, returns the creds and then
  consumes (deletes) the record to minimize private-key exposure.
- `POST /auth/v1/login_tokens/:id/fulfill` — the browser side fills in cert/key/CA PEM, marking the
  token `fulfilled` (must not be expired).

Admin operations (admin-gated):
- `POST /auth/v1/locks` — create a lock on a target (optional TTL); emits `lock.created`.
- `DELETE /auth/v1/locks/:target` — delete a lock; emits `lock.deleted`.
- `POST /auth/v1/ca/rotate` — rotate the CA of `ca_type` (`tls`/`ssh`/`jwt`); emits `ca.rotation`.
- `GET /auth/v1/audit` — search audit events by optional `kind` and `limit` (default 100).

WebAuthn:
- `POST /auth/v1/webauthn/credentials` — store a credential for a user. **Admin-gated.**
- `GET /auth/v1/webauthn/credential_ids/:user` — list credential ids + names (no public key).
- `GET /auth/v1/webauthn/has_credentials/:user` — boolean: does the user have any credentials.
- `POST /auth/v1/webauthn/challenges` — mint a challenge for a username.
- `POST /auth/v1/webauthn/verify` — verify an assertion against a stored challenge.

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
- `webauthn: Arc<dyn pw_webauthn::Manager>` — WebAuthn credential/challenge/verify.
- `group_role_bindings: BTreeMap<String, Vec<String>>` — group name → roles granted by membership
  (SCIM group-to-role binding).
- `cluster: String` — cluster name stamped into issued identities.
- `caps: TtlCaps` — per-endpoint TTL caps.
- `join_cert_ttl: Duration` — default TTL for join-issued certs.

`TtlCaps` holds the per-endpoint maximum TTLs: `renewal`, `app_cert`, `app_jwt`, `ssh_host`,
`ssh_user`, `impersonated` (defaults: 12h, 1h, 1h, 24h, 12h, 1h respectively).

## Architecture & Implementation
The service is a thin HTTP composition layer over the domain crates: it owns no business logic for
crypto, RBAC, or storage — it wires requests to `pw_ca`, `pw_join`, `pw_locks`, `pw_inventory`,
`pw_audit`, `pw_websession`, `pw_webauthn`, `pw_scim`, and `pw_backend`, all behind trait objects on
`AuthState`. The router is built by `router(state)` and served by `serve()` via plain `axum::serve`
with graceful shutdown — TLS is the proxy's job.

Request → handler flow (issuance endpoints):
1. `authed_identity(state, headers)` calls `pw_identity::extract_client_cert` to parse the
   `Authorization: Bearer <base64(DER)>` cert into a `CertIdentity`, rejecting missing certs
   (401-ish `AccessDenied`/auth error) and expired certs, emitting `auth.failure` audit events on
   rejection.
2. Endpoint-specific guards run (renewable check, role checks, bot-name checks).
3. `state.locks.check(username)` enforces lockout (denies if a lock exists).
4. The requested TTL is clamped by `req_ttl(secs, cap)` → `pw_identity::cap_ttl`, applied silently
   (an over-cap request still returns 200 with a capped cert).
5. `state.ca.issue_*` mints the credential; a `cert.issued` audit event is emitted.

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

Group-role merge at web-session issuance: `create_web_session` calls `merge_group_roles`, which
range-scans `/usergroups/default/*` from the backend, resolves the user's groups via
`pw_scim::resolve_group_roles` against `group_role_bindings`, and merges those roles into the
requested base roles with `pw_scim::merge_roles`. This binds SCIM group membership to RBAC roles at
session time.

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
- **Silent TTL capping.** Over-cap requests succeed but are clamped, so clients need not know exact
  caps yet cannot exceed policy.
- **Admin gating via cert role.** Locks, CA rotation, audit search, and WebAuthn credential storage
  require the `admin` role on the presented cert (`require_admin`).
- **Two-step web-session validation / consume-on-read login tokens.** Browser sessions are issued
  with merged group roles and validated out of band; login-token creds are deleted on first
  fulfilled read to minimize key exposure.
- **Plain HTTP, ALPN-fronted by the proxy.** The service does no TLS itself; the proxy terminates
  `pathward-auth` and injects trusted headers (e.g. `x-pathward-client-ip`), keeping the service
  simple and unit-testable.
- **Lock check before issuance.** Every issuance path consults `locks.check` so a locked
  target/user is denied new credentials immediately.

## Dependencies
Internal pw-* crates: `pw-errs`, `pw-backend`, `pw-ca`, `pw-identity`, `pw-rbac` (declared
dependency; role/group logic at issuance is via `pw-scim`), `pw-join`, `pw-locks`, `pw-inventory`,
`pw-audit`, `pw-websession`, `pw-webauthn`, `pw-scim`.
External: `axum` 0.7 (router/handlers), `tokio` (async runtime, TCP listener), `serde`/`serde_json`
(DTOs), `http` (status/headers), `hex` + `ring` (token hashing, random ids), `base64` (cert decode).
Dev: `tower` (`oneshot` for router tests).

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
