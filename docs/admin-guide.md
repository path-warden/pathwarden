# Admin Guide

How to configure and operate a PathWarden cluster: server configuration, roles, join methods, SSO,
session recording, and session controls. This guide is drift-checked — every PATHWARD environment variable and
auth API route it names in code is verified to exist in the source.

## 1. Configuration model

PathWarden's effective configuration has three layers:

1. **A YAML file.** The [fresh-install examples and field reference](../examples/config/README.md)
   show the `v2` service sections. Existing `v1` files retain `auth`, `proxy`, `ssh`, `kube`, `app`,
   `recording`, `pathways`, `sso`, `connector` and `debug`. Do not mix document versions.
2. **Environment variables**, which override the file. Two forms exist:
   - **Direct-read** operational variables, listed below (e.g. `PATHWARD_PG_URL`).
   - **Section overrides** of the form `PATHWARD_<SECTION>_<KEY>` — e.g. the `recording` section's
     `enabled` key is overridden by `PATHWARD_RECORDING_ENABLED`. Unknown keys in recognized
     sections fail at startup. Not every `PATHWARD_*` name is a section override.
3. **Accepted backend policy changes.** Audited runtime-mutable patches override bootstrap values
   across replicas and survive restart. Changing a config file does not discard these overrides;
   submit another audited patch to change them. Non-runtime-mutable patches remain staged until
   restart and do not change the running policy early.

Admissions read authoritative policy and lock state and carry the observed revisions into the
conditional publication of a grant or resource. Display caches cannot authorize access. An
authority watch losing continuity makes dependent admissions unavailable immediately; recovery
requires a positioned snapshot and validated changes, not just a reconnected socket. One-second
backend heartbeats and the three-second dead-peer deadline detect monitor loss; they never permit
three seconds of cached authorization.

### Core server variables

| Variable | Purpose |
|---|---|
| `PATHWARD_CLUSTER_NAME` | Cluster name embedded in issued certificates. |
| `PATHWARD_PROXY_LISTEN_ADDR` | Single-port TLS ingress (default `0.0.0.0:443`). |
| `PATHWARD_PROXY_PUBLIC_ADDR` | Publicly reachable proxy address advertised to clients. |
| `PATHWARD_DEBUG_LISTEN_ADDR` | Debug/metrics listener (bind to localhost). |
| `PATHWARD_ENCRYPTION_KEY` | Persistent key that seals CA material at rest. **Required** for durable runs. |
| `PATHWARD_PG_URL` | Shared durable PostgreSQL backend. Shared data alone does not provide HA. |
| `PATHWARD_MULTI_INSTANCE` | Explicit multi-instance laboratory mode; rejects non-Postgres backends. Not a production scaling switch. |
| `PATHWARD_DEV` | Dev mode: in-memory store, ephemeral CA. Never in production. |
| `PATHWARD_PROXY_ADMIN_UI_ENABLED` | Overrides YAML `proxy.admin_ui_enabled` in the startup base configuration. The admin API defaults off. Accepted staged configuration patches are restored over that base before the API is assembled. |
| `PATHWARD_WEB_ADMIN_USER` / `PATHWARD_WEB_ADMIN_PASSWORD` | Local web-admin bootstrap credentials. |
| `PATHWARD_SCIM_TOKEN` | Bearer for the legacy provisioning API. It is not accepted at a workforce URL. |
| `PATHWARD_SCIM_SCOPED_CREDENTIALS` | Deployment secret: JSON object keyed by `tenant/integration`. Each value contains `token`, `cluster`, `org_id`, `org_origin`, `workforce_app_id`, and `immutable_id_attribute` (`externalId`). Optional `previous_token` permits overlap during rotation. Never reuse a bearer across registrations or use the global SCIM credential. |
| `PATHWARD_OKTA_READERS` | Deployment secret: JSON array with `cluster`, `tenant`, `integration`, `org_id`, `org_origin`, `workforce_app_id`, `client_id`, `private_key_pem`, `public_jwk` and optional `ca_cert_pem`. `interval_secs` defaults to 300 and `stale_after_secs` to 900; set `0 < interval_secs <= stale_after_secs`. No writer credential is needed. |
| `PATHWARD_OKTA_WRITERS` | Optional deployment secret: same reader registration fields plus a separate `writer` object (`client_id`, `private_key_pem`, `public_jwk`) and explicit `allowed_apps` and `allowed_groups` arrays of immutable IDs. An empty array authorizes no targets of that kind. A registration alone does not enable writes. |

The admin API flag uses the restored authoritative configuration snapshot. A staged
`proxy.admin_ui_enabled=false` patch leaves the running API enabled until restart,
then removes the API even if the unchanged YAML says `true`. That accepted overlay
also takes precedence over the startup environment value. Do not stage API disablement
without an approved recovery procedure: the disabled API cannot accept a subsequent
re-enable patch, and `pathwardctl` currently has no offline configuration-patch command.
Do not delete backend overlay or audit records to bypass this boundary.

### Okta operations

The complete operator procedure is maintained in [Okta operations](./okta-operations.md): safe disabled enrollment, browser-tested publication and default cutover/rollback; workforce pull and scoped SCIM; reader/writer rotation; app/group governance and review; optional assignment write-back consent; and drain, recovery, and re-enrollment. It also distinguishes disposable fixture checks from Okta tenant qualification and documents SCIM-only detection limits.

### Browser administration

The browser SPA document is public at `GET /web/login`; local authentication is the JSON action
`POST /web/auth/login` with `{"username":"…","password":"…"}`. Success returns `204` and sets
`pathward_session`; it does not redirect. The gated API bootstrap is `GET /admin/v1/session`.
`POST /web/auth/logout` returns `204` and revokes the server-side session. An ordinary HTTPS `GET`
of `/web/login` returning the SPA document is not evidence of an authenticated admin session.
With the admin API disabled, its paths may also return the public HTML SPA shell. Check the
response content type and authenticated JSON payload, not an HTTP `200` alone.

The server's supported remediation cutover is coordinated: stop new admissions and old writers,
apply the durable migration, activate the session-generation fence with the expected prior
configuration fingerprint (`--replace-session-policy <fingerprint>` only when replacing a
different accepted policy), then start the new serving process. Generation activation is
idempotent: once the remediation generation exists, reapplying the same policy or restarting
does not invalidate already-modern sessions. Verify every pre-cutover browser cookie is denied
during the first migration activation, before accepting fresh login. A compatible restart that
preserves a browser session is not cutover evidence, and rollback must not re-enable the old
authority path.

Session revocation and security audit are separate from transcript recording. Logout, account
deletion, lockout, and remediation invalidation require authoritative session state and accepted
security audit evidence; recording may be best-effort unless strict recording is explicitly enabled.
Auth is served through the authenticated proxy transport; the former standalone Auth
listener override is rejected. App RBAC is mandatory and has no opt-out environment switch.

Session recording is a config section; enable it via the file:

```toml
[recording]
enabled = true
```

or its equivalent section-override environment variable. Recordings are persisted to the backend and
replayable from the web console.

## 2. Roles (RBAC)

A role is the `pw_rbac::Role` model: a `name`, `allow` and `deny` rule lists, an optional
`session_ttl`, and a `require_mfa` flag. Each rule pairs `resources` (e.g. `node`, `app`,
`kube_cluster`) and `actions` (`read`, `list`, `create`, `write`, `delete`, `ssh`, `exec`) with an
optional label selector. Access is **deny-by-default**: nothing is permitted unless an allow rule
grants it, and any matching deny rule wins.

For label selectors, explicit denies, MFA, or a role TTL, submit **one native JSON role**. The named shorthand is for allow-only rules and cannot be combined with `--file`.

```bash
pathwardctl --proxy-addr "$DEST_PROXY" --cert admin-cert.pem --key admin-key.pem \
  --trust trust.json role create --file "$ROLE_JSON"
```

`role create` sends `POST /auth/v1/roles`; it does not replace an existing role. Read back the accepted roles with `role ls`. Unknown fields on a role or rule are rejected, not treated as restrictions. See the [worked role pairs](wp6-roles.md) and [fresh client procedures](wp6-clients.md); the [legacy importer](migrating-from-teleport.md) is not part of this installation path.

## 3. Joining the cluster

Resources (relays), machine identities (bots), and leaf clusters authenticate once to obtain a
certificate. Two join families are configured on the server:

### Token join (static / dynamic)

A shared secret grants a fixed role set. Configure the default token and roles:

- `PATHWARD_JOIN_TOKEN` — the join secret (use a strong value; the dev default is well-known).
- `PATHWARD_JOIN_ROLES` — roles granted to a joiner (e.g. `node,app,proxy,bot`).
- `PATHWARD_JOIN_IMPERSONATE_ROLES` — roles a joining bot may impersonate (e.g. `app` for a connector
  that mints app certs). Empty by default; every grant widens blast radius.

Relays are provisioned (which mints a single-use token) with `pathwardctl relay create`.

### Kubernetes ServiceAccount join (secretless)

A pod presents its projected ServiceAccount JWT, which the server verifies **offline** against a
static JWKS — no API-server call at join time. Configure:

- `PATHWARD_JOIN_K8S_JWKS` — the cluster's published JWKS (inline JSON, or a file path). Setting this
  enables the method; leaving it unset means the method is simply not offered.
- `PATHWARD_JOIN_K8S_ISSUER` — expected token issuer (default `https://kubernetes.default.svc`).
- `PATHWARD_JOIN_K8S_AUDIENCES` — accepted audiences.
- `PATHWARD_JOIN_K8S_SUBJECTS` — the allowlist of `namespace:serviceaccount` subjects; **empty denies
  all** (fail-closed).
- `PATHWARD_JOIN_K8S_ROLES` — roles granted on a successful join.

All join requests hit `POST /auth/v1/join`. See
[PathWarden vs Teleport](./pathwarden-vs-teleport.md) for how this compares to Teleport's delegated
joins.

## 4. SSO

SSO login uses versioned connector resources for generic OIDC, Okta OIDC, GitHub OAuth, and SAML.
Every upstream group, organization, team, or attribute must map explicitly to an existing Pathwarden
role; an empty mapping fails closed. WebAuthn/MFA registration and verification run through
`POST /auth/v1/webauthn/verify`. Provider configuration, secret-reference handling, delegated MFA,
logout policy, diagnostics, and troubleshooting are documented in [SSO providers](./saml.md).

## 5. Session controls

### Per-role session TTL

Each role may set `session_ttl` (seconds). The TTL actually applied to an issued certificate is the
**minimum** across the caller's roles, falling back to the global cap when no role narrows it. This
lets a sensitive role shorten sessions without changing the global policy.

### Per-session MFA (MFA-gated issuance)

A role may set `require_mfa`. When set, reaching that resource requires a certificate carrying a fresh
MFA claim: the client performs a WebAuthn step-up and calls `POST /auth/v1/issue/mfa`, which stamps an
MFA-verified claim into the short-lived certificate. Ordinary issuance is `POST /auth/v1/issue/tls`
(and `POST /auth/v1/issue/ssh` for SSH); without the MFA claim, access to an `require_mfa` resource is
denied.

## 6. Revocation and account deactivation

A `lock` blocks new access and cancels live sessions. Manage locks via `pathwardctl lock`
(`POST /auth/v1/locks`). SCIM `active: false`, SCIM deletion, and console local-user deletion use
the same revocation lifecycle. The account change and subject epoch are published atomically;
browser sessions and existing certificates cannot regain authority by reactivating the username.

Administrative success requires accepted security audit evidence and acknowledgements after
serving streams and their owned resources stop. An incomplete acknowledgement or audit acceptance
returns an error; it does not roll back an already-published denial. Keep the original operation
identity when recovering an uncertain result.

Certificates carry signed account epochs, including ancestor accounts for derived credentials.
Account revocation therefore reaches descendants without waiting for certificate expiry. Reissue
credentials and authenticate again after reactivation. Legacy TLS certificates and join-operation
records without account-epoch authority are not eligible for admission or recovery; upgrade all
issuers and consumers before reopening ingress.

## 7. Backend and HA

The standalone cluster chart supports one writer. Keep `PATHWARD_ENCRYPTION_KEY` stable and back it up separately from the database. PostgreSQL supports cross-process state coordination, but an accepted write does not move a live relay connection or prove that a second server can safely recover recordings. See the [WP7 profile gates](../TELEPORT-MIGRATION-PLAN.md#wp7--qualify-ha-enrollment-and-recovery-profiles-independently) before changing the topology.

## See also

- [Quickstart](./quickstart.md)
- [Threat model](./threat-model.md)
- [PathWarden vs Teleport](./pathwarden-vs-teleport.md)
- [Migrating from Teleport](./migrating-from-teleport.md)

## Pathway admission and recovery

Pathway create and delete APIs require `Idempotency-Key`. Retry an uncertain request with
the same key and unchanged content; never assign a fresh key merely because a response was
lost. `pathward --operation-id <ID> pathway ...` resumes a persisted client operation.
The browser supplies a key for each mutation. A new intended operation needs a new key.

Admission atomically reserves owner, cluster and selected-host capacity before credential
release or provisioning. Quota and utilization are durable, not process-local counters.
Unavailable or malformed usage is an error, not zero utilization.

A failed or disconnected runtime can still consume capacity. Unknown provisioning outcomes
and incomplete destruction retain their operation identity, generation and reservation.
Only acknowledged cleanup releases the reservation; retrying completed deletion does not
release it twice. Do not delete KV metadata or reset counters to clear an uncertain runtime.
Legacy records lacking durable reservation/generation state require controlled migration.

The operator **Hide (cleanup pending)** action removes only the generation-specific listing.
Its confirmation explicitly retains cleanup responsibility and quota. Recovery keeps a durable
tombstone bound to the original owner, pathway, generation, provision operation, host binding,
and opaque physical resource. A host disconnect, failed status, or timeout is not absence.
An accepted absence proof names that exact ownership and the digest of its durable receipt.

Lifecycle, status, cleanup, and inventory recovery run independently. Cleanup claims use
conditional ownership, bounded attempts, and backoff; exhausted or conflicting ownership
remains quarantined rather than being forgotten. A host in recovery-only mode cannot place,
provision, start, or widen egress. Inventory, outcome queries, and restrictive cleanup remain
available. Unsupported recovery capability is explicit, never an empty inventory proving absence.
Keep the host state directory and its private `runtime` child together. A different immutable
profile requires a separately enrolled host; do not overwrite old identity/journal state to
bypass the binding check.

The Pathways page also lists exhausted cleanup work, including force-hidden generations.
**Retry cleanup** requires a current administrator admission, the exact cleanup revision,
and accepted audit in the same conditional transaction. It opens another bounded attempt
window; it does not unhide the pathway, restore guest authority, or release quota.
A stale page receives an access denial rather than resetting a successor's work.

Malformed or unverifiable legacy records are retained verbatim in audited **Unowned**
quarantine. The original record is not deleted or implicitly adopted. Unrelated cleanup scans
continue, while a durable admission blocker prevents uncertain legacy allocations from
appearing as zero capacity. The operator view exposes the source key/revision and reason,
not the retained raw payload. Do not clear this blocker merely to regain admission capacity;
authenticated ownership migration or explicit, evidenced cleanup remains required.

Mock and loopback development checks are not host-isolation qualification. Public ingress
remains closed until the full hardening qualification and T30 cutover gates pass.
