<!-- doc: reference -->
# Admin Guide

How to configure and operate a PathWarden cluster: server configuration, roles, join methods, SSO,
session recording, and session controls. This guide is drift-checked — every PATHWARD environment variable and
auth API route it names in code is verified to exist in the source.

## 1. Configuration model

PathWarden's effective configuration has three layers:

1. **A YAML file.** The [fresh-install examples and field reference](../../../examples/config/README.md)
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

### Native workload identity definitions

On a fresh cluster, Auth enables the native issuer by default and requires `auth_service.workload_trust_domain` (`auth.workload_trust_domain` in v1). Set the same canonical domain on every replica. To install without an issuer, set `workload_issuer_enabled: false` in that section; no domain is needed. A restart or reinstall on retained storage is not a new cluster and cannot repin the domain.

On the authenticated Auth transport, `pw_authclient::Client` exposes `create_workload_definition`,
`get_workload_definition`, `list_workload_definitions`, `replace_workload_definition` and
`delete_workload_definition`. Use the [v1 definition example](../../../canon/native-workload-issuer/design.md#resource-permission-and-recipient-req-002).
Save the opaque revision returned by Auth: replacement and deletion require it. On a conflict,
fetch again and review the current definition rather than retrying a stale edit. The resource
name and SPIFFE ID cannot be changed in place.

Creating a definition does **not** create a signer, issue a credential or provision a socket.
The connector TCP path does not use this registry. The [implementation plan](../../../specs/native-workload-issuer/tasks.md)
tracks issuance, local delivery and release qualification separately.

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

The complete operator procedure is maintained in [Okta operations](../../zero-trust-access/sso/okta.md): safe disabled enrollment, browser-tested publication and default cutover/rollback; workforce pull and scoped SCIM; reader/writer rotation; app/group governance and review; optional assignment write-back consent; and drain, recovery, and re-enrollment. It also distinguishes disposable fixture checks from Okta tenant qualification and documents SCIM-only detection limits.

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

`role create` sends `POST /auth/v1/roles`; it does not replace an existing role. Read back the accepted roles with `role ls`. Unknown fields on a role or rule are rejected, not treated as restrictions. See the [worked role pairs](../../zero-trust-access/access-controls/rbac.md) and [fresh client procedures](../../user-guides/log-in.md); the [legacy importer](../../get-started/migrate-from-teleport.md) is not part of this installation path.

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
[PathWarden vs Teleport](../../reference/teleport-compatibility/capability-comparison.md) for how this compares to Teleport's delegated
joins.

### Kubernetes workload projection profile

The pinned trust domain identifies the issuer to relying parties. On fresh bootstrap Auth creates separate X.509 and JWT signing keys, but authorizes no workload. Kubernetes enrollment is a separate operator choice.
Set `PATHWARD_WORKLOAD_K8S_ENABLED=true` to enroll workload bots. This profile never reuses
relay join configuration or audiences. Set `PATHWARD_WORKLOAD_K8S_ISSUER`, `PATHWARD_WORKLOAD_K8S_JWKS` (inline public JSON or a file), and `PATHWARD_WORKLOAD_K8S_PROFILES` (a JSON array with the same entries as the [Helm example](../../../deploy/helm/pathwarden-cluster/examples/workload-issuer.yaml)). Pin an independent, monotonically increasing numeric-string revision per binding. Alternatively, for one binding use the existing `PATHWARD_WORKLOAD_K8S_` scalar fields `PROFILE`, `REVISION`, `NAMESPACE`, `SERVICE_ACCOUNT`, `SERVICE_ACCOUNT_UID`, `BOT`, and `ROLE` **instead of** `PROFILES`. Optional
`PATHWARD_WORKLOAD_K8S_MAX_FRESHNESS_SECS` defaults to 300 seconds.

The first enabled startup creates the named `BotRecord` with that permitted role in one audited
transaction. The RBAC role itself must already exist before enrollment. A durable
bootstrap marker prevents restart or stale replicas from recreating a removed/revoked bot. If the
marker or bot record is absent after revocation, operator review must choose a new profile name (and
bot name) rather than deleting the marker to force resurrection.

Enrollment pins the pod UID from the signed projection, not from the connector configuration.
To drain, set `PATHWARD_WORKLOAD_K8S_ENABLED=false` with the current list of bindings and revisions (or the legacy single profile name and revision). This writes revision-checked disable tombstones. Re-enabling requires an operator-reviewed **higher** revision; a stale replica or
old revision cannot reactivate a disabled profile. Do not remove the variables to change authority:
absence leaves the durable profile untouched. Rotate JWKS or bindings by publishing a new reviewed
revision, then restart all Auth replicas.

Run `connector workload --config /etc/pathwarden/connector.yaml` with `proxy_addr`,
`ca_pem` (root CA file), and an agent-private `destination_dir`. Under `workload_enrollment`,
set `binding`, `join_token_file`, and `issue_token_file`. Mount distinct pod-bound projections in
the connector only: `pathwarden-workload-enroll-v1` for enrollment/renewal and
`pathwarden-workload-issue-v1` for issuance. Set `expirationSeconds` and the Auth freshness
limit together so the kubelet rotates the token before it becomes too old. Never share
the destination volume across pods or mount either token in the consuming application.
Verification is offline: pod deletion alone does not invalidate a signed token before expiry.
Revoking the instance or binding stops new admissions. Without `api`, this command only
maintains enrollment. To serve the Workload API in the application pod, add:

```yaml
workload_enrollment:
  binding: payments
  join_token_file: /run/pathwarden/proof/enroll
  issue_token_file: /run/pathwarden/proof/issue
  api:
    socket: /run/spiffe/workload.sock
    trust_domain: prod.example.org
    delegated_role: payments-issuer
    peers:
      - uid: 10001
        query: {name: payments-api}
        bundles: true
      - uid: 10002
        bundles: true
        validate_audiences: [ledger]
```

Pre-create `/run/spiffe` on a **pod-private** volume separate from `destination_dir`.
Give the connector ownership and the consumer group search access (for example `2750`,
with a shared GID). Do not give consumers directory write access. Mount only this
volume in the application and set `SPIFFE_ENDPOINT_SOCKET=unix:///run/spiffe/workload.sock`.
The socket is `0660`. Assign distinct nonroot UIDs: processes with the same UID and access
to the same socket are indistinguishable. There is no TCP workload endpoint.

The SDK supplies `workload.spiffe.io: true`. Auth verifies the current pod-bound
issuance projection; the connector uses the UID from the Unix connection, not request
metadata. `query` enables issuance only for identities allowed by the delegated role
and definitions. Omitting `query` makes the second peer validation-only; accepting its
token still requires the application's own subject and action authorization. Private
leaf keys are returned on the socket, not written to the enrollment directory.

### Workload credentials and public trust

An enrolled parent can renew or delegate; it cannot issue an SVID directly. With the
nonrenewable issuer child, use `pw_authclient::Client::issue_workload_svid`
(`POST /auth/v1/workload/issue`). Supply a unique operation ID, an absolute expiry, the
fresh issuance assertion, the trusted agent's kernel-observed nonroot peer UID, and either
`{"name":"payments-api"}` or `{"labels":{"team":"payments"}}` as `query`. For `profile`, use
`{"jwt":{"audiences":["ledger"]}}` (sorted unique audiences) or
`{"x509":{"csr_pem":"<ML-DSA-87 CSR PEM>"}}`. Keep the CSR private key at the recipient.
An exact retry while authorization is live returns the original result; do not reuse an
operation ID after changing the request or refreshing the proof. Selectors return at most
16 authorized identities, all or none. The JWT ceiling is five minutes; X.509 is fifteen.
Both can expire earlier with the proof, grant, definition or signer.

Export `GET /auth/v1/workload/bundles/{domain}` over authenticated Auth transport
(`Client::workload_bundle`); bind the returned public SPIFFE bundle to the **expected**
local domain through your verifier's trusted configuration. For mTLS verify the chain,
time and expected peer SPIFFE ID against the `x509-svid` authority. For a JWT select the
`jwt-svid` key by `kid`, pin ES256 and check the subject, time and receiver audience.
Do not add these authorities to the cluster TLS or app JWT trust stores. Disabling
enrollment does not revoke previously delivered SVIDs at offline verifiers.

### Managed signer rotation

Use a direct, unscoped local administrator certificate with CertAuthority privileges
on `POST /auth/v1/workload/control`; the delegated issuer cannot operate these controls.
Use an `idempotency-key` for the administrative request. Select `purpose: x509` or
`purpose: jwt`; a registration binds a real enrolled bot **instance ID**, not a pod name.

1. Register each managed observer against its exact enrollment binding: `{"action":"register","purpose":"jwt","binding":"payments","instance_id":"<instance-id>"}`.
2. Publish: `{"action":"publish","purpose":"jwt","rotation":"roll-1"}`. Poll
   `{"action":"status","purpose":"jwt"}`. Distribute the overlap bundle to external
   verifiers and confirm refresh; they are not covered by managed acknowledgements.
3. With all managed instances acknowledged, submit `switch` with the same purpose and
   rotation. `retire` removes the old public key only after `retire_after`.
4. For a compromise use `{"action":"distrust","purpose":"jwt"}` instead of ordinary
   overlap. Push the replacement bundle, remove the compromised key at every external
   verifier and terminate affected application sessions. Publish and switch a fresh key.

`GET /auth/v1/workload/readiness` reports workload issuer readiness separately from TCP.
It returns the public bundle revision, backend cursor, earliest active signer expiry and
freshness deadline. A planned overlap is ready; a drained or emergency-fenced issuer
is not. Managed clients close streams on observed authority loss and require a fresh
snapshot; an undetected partition has a 30-second lease. This does not erase credentials
or terminate TLS connections that a consumer already established.
`{"action":"drain"}` stops new signing while keeping public trust readable. Keep
bundle distribution running through the last credential expiry and verifier clock skew.

### Workload issuer restart and offline restore

An ordinary restart is not a restore: start the same binary against the same backend and
encryption key, with workload issuance still fenced only when the durable control state says so.
To recover an explicitly restored workload-enabled backend, keep a **separate retained drained
checkpoint** from before the backup. Set `PATHWARD_WORKLOAD_RESTORE_ENV_FILE` to an operator-owned
JSON file containing the checkpoint's `domain`, `drain_revision`, `drain_operation`, backend
`checkpoint` cursor (generation and high-water sequence), and `bundle_sha256`. The server performs
a pre-listen check: the configured domain must match the durable pin; the drain marker
must exist with the same revision and operation; the restored backend must be at or beyond the
checkpoint in the same generation; and the current public bundle digest must match. A missing,
malformed, or foreign checkpoint, marker, or digest fails startup. Restore never creates missing
keys and never implicitly resumes issuance; leave the drain marker in place and use the reviewed
workload control resume operation only after independent verification.
POST `{"action":"resume", "drain_operation":…, "drain_revision":…, "checkpoint":…, "bundle_sha256":…}`
with those four values from the independently retained file. After an authorized resume,
remove the explicit restore setting before the next ordinary restart. If the checkpoint
cannot be established, keep signing fenced, replace trust and re-enroll; never substitute
a freshly generated status response from the restored database.

The checkpoint is a separate authority from the restored database. No database can detect a
complete offline rollback on its own: retain the checkpoint outside the backup and protect it
against rollback with the deployment's independent custody process. The status evidence needed to
produce it is `domain`, `drain_revision`, `drain_operation`, `checkpoint` (the backend cursor with
generation/high-water sequence), and `bundle_sha256`; do not substitute a current database row for
the retained checkpoint.

During mixed-version rollout, upgrade every serving replica before enabling workload issuance.
The rotation-aware manifest is not readable by the pre-rotation issuer. This
implementation also rejects an existing legacy signer manifest rather than replacing
its keys. Do not delete signer rows to force startup or run old and new issuers against
the same trust domain. Keep a legacy deployment fenced until its trust is migrated.
Before downgrading, disable issuance, drain it, remove relying-party trust, and keep it fenced;
never restore an old issuer/generation snapshot and resume signing. External verifiers must refresh
the public bundle within their documented cache lifetime (and reject credentials after that
freshness window); Auth cannot force disconnected verifiers to refresh.

## 4. SSO

SSO login uses versioned connector resources for generic OIDC, Okta OIDC, GitHub OAuth, and SAML.
Every upstream group, organization, team, or attribute must map explicitly to an existing Pathwarden
role; an empty mapping fails closed. WebAuthn/MFA registration and verification run through
`POST /auth/v1/webauthn/verify`. Provider configuration, secret-reference handling, delegated MFA,
logout policy, diagnostics, and troubleshooting are documented in [SSO providers](../../zero-trust-access/sso/saml.md).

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

The standalone cluster chart supports one writer. Keep `PATHWARD_ENCRYPTION_KEY` stable and back it up separately from the database. PostgreSQL supports cross-process state coordination, but an accepted write does not move a live relay connection or prove that a second server can safely recover recordings. See [availability and restore](../operations/availability.md) before changing the topology.

## See also

- [Quickstart](../../get-started/1-deploy-a-cluster.md)
- [Threat model](../../identity-governance-and-security/security/threat-model.md)
- [PathWarden vs Teleport](../../reference/teleport-compatibility/capability-comparison.md)
- [Migrating from Teleport](../../get-started/migrate-from-teleport.md)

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

## Native workload issuer migration

**Release status: opt-in qualification passed for the pinned Linux/amd64 WI11 candidate; this is not a blanket production, federation or tbot-parity claim.** That result does not qualify the new fresh-install default. A fresh issuer starts without any enrollment bindings or workload grants. Give each application a separate reviewed entry under `workloadIssuer.kubernetes.profiles`, a dedicated ServiceAccount and a narrowly scoped bot role. Install the same binding list on every Auth replica; never share a ServiceAccount to satisfy a two-recipient test. See the [WI11 deployment results](../../../test/native-workload-issuer/evidence.md#wi11-release-candidate-qualification) for the tested candidate and explicit boundaries.

Workload enrollment is separate from connector TCP forwarding, browser SSO and relay enrollment. Use a matching server, CLI and connector build, and pin the image built for the chart version; an older release image cannot implement a new chart option. Qualify your SDK, verifier and deployment before enabling a production cohort. WI11 does not qualify federated trust, arbitrary registries, external verifier revocation, tbot compatibility, or untested architectures.

A fresh opt-out is durable. Setting `workload_issuer_enabled: true` on a retained opt-out is not activation. After reviewing the domain, stop Auth replicas, configure that explicit `true` and domain, then run `pathward-server --config /path/to/server.yaml --activate-workload-issuer` once against the same backend with the installation's sealing key. Restart the replicas with matching settings. To suspend an active issuer, retain the pinned domain and set the option to `false`; this stops new signing but preserves the public bundle. For a drained backup use the checkpoint-bound restore and authenticated resume procedure, not the activation command.

1. **Inventory relying parties before changing trust.** Record the exact SPIFFE IDs each verifier permits, JWT audiences, trust domain, SDK/TLS provider, maximum credential/session lifetime, bundle owner and refresh interval. Prefer a new domain. With a shared domain, *either issuer can assert every ID in that domain*. A label selector does not restrict what an external verifier trusts. Do not merge roots unless both issuers and all verifiers are controlled and the overlap has a deadline.
2. **Translate offline.** Copy the [migration workbook](../../../bins/pathwardctl/examples/workload-preflight.yaml). `source` takes public, unscoped `workload_identity/v1` and `role/v7` or `role/v8` resources. `destinations` supplies native profiles, non-root UID, TTL and audiences. One exact conjunction is supported; disjunctions, expressions, role predicates/options, multi-value selectors, wildcard verbs/labels and unknown fields block the entire plan. Never paste source tokens, CA material or bot state. An imported reader stays read-only. `new_issuers` is a **new grant**, not a translation: it requires a distinct name, the imported label/deny scope and explicit positive and negative probes. Leave it empty for inventory/read-only migration.

   ```sh
   pathwardctl workload preflight --file payments.yaml > reviewed.json
   jq -e '.blockers == [] and .plan != null' reviewed.json
   jq '.simulations, .plan.roles, .plan.definitions' reviewed.json
   ```

3. **Apply one reviewed resource at a time.** Authenticate directly as a dedicated human security administrator. The built-in `admin` role alone intentionally has no workload-definition scope. Assign that administrator a separate role with `workload_identity` actions `create,read,list,write,delete` limited to the reviewed labels (for example `team: payments`), in addition to `admin`; sign in again to acquire the new roles. Never give the issuer these management permissions. `role create` and definition creation must not replace existing objects. For an existing definition, inspect it, compare the proposed change and use its **observed registry revision**; do not refresh-and-retry a stale write without review. Recreate credentials and trust independently of the source.

   ```sh
   jq '.plan.roles["payments-issuer"]' reviewed.json > issuer-role.json
   pathwardctl role create --file issuer-role.json
   jq '.plan.definitions[] | select(.metadata.name=="payments-api")' reviewed.json > identity.json
   pathwardctl workload identity apply --file identity.json
   pathwardctl workload identity inspect --name payments-api
   # Replacement only: pathwardctl workload identity apply --file identity.json --revision "$REVIEWED_REV"
   ```

4. **Canary both decisions.** Configure the [cluster profile](../../../deploy/helm/pathwarden-cluster/README.md#native-workload-issuer) and [consumer-owned sidecar](../../../deploy/helm/pathwarden-connector/README.md#native-workload-api-sidecar-opt-in). Enroll a fresh pod, not a restored identity directory. Export the public workload bundle through authenticated administration and distribute it over an independent pinned channel; the Kubernetes JWKS and proxy TLS CA are **not** verifier bundles. Verify the expected ID at each TLS peer and exact caller and audience for JWT. Reject an unlisted caller, a wrong audience and an unmounted sibling before moving traffic. Start with one cohort and retain the previous cohort's trust until its bounded overlap expires.
5. **Cut over and retire.** Move one cohort; observe renewals, issuer readiness and bundle revision on every verifier. Stop old issuance. Wait the maximum old credential lifetime plus skew and verifier refresh delay, remove the old root/JWT signer explicitly, then prove an old credential is rejected. If a signer is compromised, remove it immediately and distribute replacement trust; do not wait the normal overlap. Locks and revocation prevent new delivery, not use of already released keys at an offline verifier. Bound or close existing application sessions independently. Do not restore an old generation counter or issuer database to roll back. For an actual restore, keep issuance drained, use the retained external checkpoint and the reviewed resume operation; a fresh status response from the restored database is not a checkpoint.

For a lost or suspect workload pod, inspect the enrolled instance before deleting the pod:

```sh
pathwardctl workload bot provision --name payments --binding payments --role payments-issuer
pathwardctl workload bot inspect --name payments
pathwardctl workload bot reenroll --name payments --binding payments --instance-id "$OLD_INSTANCE"
kubectl -n payments delete pod "$OLD_POD"
pathwardctl workload bot inspect --name payments
```

Provisioning verifies the configured bot and role; it cannot broaden the role or resurrect a deleted bot. `reenroll` (also available as `revoke`) permanently retires that instance. The replacement pod needs a fresh UID, matching service account and empty private state. Its instance starts at generation one; the retired instance and its last generation remain visible. To stop **all** instances, use `pathwardctl workload bot lock --name payments --reason incident`; remove the subject lock with `pathwardctl lock delete --user payments` only after investigation. Unlocking does not remove an instance's retirement.

For a canary, export `pathwardctl workload bundle --domain "$DOMAIN"` over the pinned administration connection. `workload diagnostics signer --domain "$DOMAIN"` and `workload diagnostics expiry --domain "$DOMAIN"` describe the authority, not the lifetime of a specific application's open session. `workload diagnostics freshness` checks whether Auth can currently serve the issuer. An old successful result is not a readiness signal after a partition.

Use `pathwardctl workload diagnostics audit --correlation "$OPERATION_ID"` for a bot claim, or supply `--kind` for another exact workload audit event type. The lookup matches event ID, operation ID or committed revision within the latest 256 events **of that kind**. An empty result is not proof that an operation never occurred; consult retained audit history for older events. Output excludes credential material and free-text fields.

For an independent JWT receiver, successful signature and audience validation is not sufficient. With `go-spiffe/v2` v2.10.0, WI11 observed that `jwtsvid.ParseAndValidate` still accepted a validly signed JWT just after `exp`. After successful validation, require `time.Now().Before(svid.Expiry)` **and** the exact allowed `svid.ID` before serving the request. Check on each new authorization decision; neither an expired SVID nor a locked bot automatically closes an already established application session.
