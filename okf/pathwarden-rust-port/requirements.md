---
type: "Concept"
title: "Requirements Document — Pathwarden (Rust Port of Pathward)"
description: "[[file:architecture.md]] Pathwarden is a fromscratch Rust implementation of pathward, an infrastructure identity platform that issues shortlived cryptographic credentials (SSH cert"
resource: "pathwarden-rust-port/requirements.md"
tags:
  - "pathwarden"
  - "rust"
  - "port"
  - "requirements"
  - "document"
  - "pathward"
timestamp: "2026-06-30T22:30:32Z"
---
# Requirements Document — Pathwarden (Rust Port of Pathward)

> [!summary]
> User Story: As a cluster operator, I want all external traffic to enter through one TLS port demultiplexed by ALPN, so that I open exactly one inbound firewall rule and never expose the auth service...

#[[file:architecture.md]]

## Introduction

Pathwarden is a from-scratch Rust implementation of **pathward**, an infrastructure identity
platform that issues short-lived cryptographic credentials (SSH certificates, TLS certificates,
JWTs) to human users and machine workloads and enforces role-based access control (RBAC) at every
protocol boundary. All external traffic enters through a single Proxy port (443), demultiplexed by
TLS ALPN; the Auth Service (3025) is reachable only by the Proxy. The full architecture, data
models, protocols, and rationale are captured in `architecture.md` (referenced above); this document
states the testable requirements the Rust port must satisfy to reach behavioral parity with
pathward's **final** state.

The implementation targets a high-concurrency `tokio` runtime and a fixed crypto/library stack:
`ring` (certified crypto), `tokio` (async), `russh` (SSH protocol), `rustls` (TLS/base proxy),
`jsonwebtoken` (JWT), `reqwest` (OIDC discovery & JWKS), `openidconnect` (OIDC), and `serde` (config,
RBAC, OIDC, and state structures). Two non-negotiable build constraints apply throughout: **no
`.unwrap()` or `.expect()`** — all errors are handled explicitly via `Result` — and `cargo clippy`
must be run (and pass) after every file modification.

### Scope
**Full behavioral parity is the target** — every requirement below (R1–R23) is in scope for the
deliverable; R24 tracks capabilities pathward itself defers. The priority tags are **sequencing hints
for implementation order, not scope cuts**: (M) items form the core that other features depend on and
are built first; (S) and (N) items follow but are still required for parity.

### Priority legend
- **(M)** — foundational; build first (other requirements depend on it).
- **(S)** — build after the core; required for parity.
- **(N)** — build last; required for parity except where it overlaps pathward's own deferred set (R24).

---

## Requirements

### Requirement 1 — Single-Port 443 ALPN Ingress (M)

**User Story:** As a cluster operator, I want all external traffic to enter through one TLS port
demultiplexed by ALPN, so that I open exactly one inbound firewall rule and never expose the auth
service address to non-proxy components.

#### Acceptance Criteria
1. WHEN the Proxy accepts a TLS connection THEN the system SHALL select the per-connection TLS policy
   based on the ALPN list in the ClientHello before completing the handshake.
2. IF the negotiated ALPN is `pathward-tunnel` or `pathward-tunnel-tls` THEN the system SHALL require
   and verify a client certificate against the cluster CA pool (mTLS).
3. IF the negotiated ALPN is any other value THEN the system SHALL request but not require a client
   certificate (browser-compatible).
4. WHEN the handshake completes THEN the system SHALL route the connection to the handler registered
   for the negotiated ALPN (`pathward-auth`, `pathward-tunnel(-tls)`, `pathward-proxy-ssh`,
   `pathward-proxy-kube`, `pathward-proxy-app`, `h2`, `http/1.1`).
5. WHEN a connection arrives with ALPN `pathward-auth` THEN the Proxy SHALL TCP-proxy it to the Auth
   Service at `auth_addr`.
6. IF the Proxy is configured for tunnel ingress but the cluster CA pool is empty THEN the system
   SHALL return a startup error and SHALL NOT serve tunnel connections with unverified mTLS.
7. WHEN the Proxy starts without a configured TLS cert file but with a `join_token` THEN the system
   SHALL self-provision its TLS server certificate by joining the cluster as role `proxy`, persist it
   to `data_dir`, and auto-renew it before expiry.
8. The system SHALL NOT expose a dedicated tunnel listener port (no 3024) and SHALL NOT accept an
   `auth_addr` field in any non-proxy service config.

### Requirement 2 — Shared Auth API Client & CA Bootstrap (M)

**User Story:** As a non-proxy service (ssh/kube/app/connector), I want to reach the Auth API only via
`proxy_addr`, so that I never need direct auth access and a single dial pattern is reused everywhere.

#### Acceptance Criteria
1. WHEN a non-proxy service calls the Auth API THEN the system SHALL dial `proxy_addr` with ALPN
   `pathward-auth` and send plain HTTP over the resulting TLS connection.
2. WHEN a service starts without a cluster CA PEM THEN the system SHALL perform its first CA-fetch call
   with certificate verification disabled and no custom peer verifier (unauthenticated bootstrap only).
3. WHEN the first CA fetch succeeds THEN the system SHALL upgrade the client to verify the proxy
   certificate against the fetched cluster CA for all subsequent calls.
4. IF a service has obtained its own identity certificate (e.g. the app service after join) THEN the
   system SHALL re-initialize its auth client with that certificate plus the cluster CA for mTLS.
5. The SSH and Kube services SHALL fetch the cluster CA before issuing any authenticated call and SHALL
   NOT leave the proxy certificate unverified after bootstrap.

### Requirement 3 — Certificate Authority & Cryptographic Primitives (M)

**User Story:** As a security engineer, I want all credentials signed by cluster-owned CAs using the
specified algorithms with keys encrypted at rest, so that the trust model matches the reference.

#### Acceptance Criteria
1. The system SHALL operate three CA types — `ssh`, `tls`, and `jwt` — and SHALL store CA private keys
   encrypted at rest with AES-256-GCM using a key derived from `PATHWARD_ENCRYPTION_KEY`.
2. IF `PATHWARD_ENCRYPTION_KEY` is not set THEN the system SHALL generate an ephemeral key and emit a
   warning that cluster state will be unreadable after restart.
3. The system SHALL sign TLS CA and client certs with ECDSA P-256, JWTs with ECDSA P-256 (ES256), and
   SSH host/user certs with Ed25519.
4. WHEN a CA rotation is in progress THEN the system SHALL trust both the old and new CA keys during the
   grace period and SHALL return all active keys from `GET /auth/v1/ca/certs`.
5. WHEN issuing a TLS certificate THEN the system SHALL encode roles in `Subject.Organization`, the
   cluster name in `Subject.StreetAddress`, the username in CN, and traits in the designated custom OID
   extension; bot certs SHALL carry a `Renewable` extension.
6. WHEN issuing an app-routed certificate THEN the system SHALL include a `RouteToApp` extension
   carrying `{Name, SessionID, TargetPort, ClusterName}`.
7. The system SHALL hash local-user passwords with bcrypt at cost 12 and SHALL generate session IDs and
   challenges from a 128-bit cryptographically secure RNG.

### Requirement 4 — RBAC Enforcement (M)

**User Story:** As an operator, I want access decisions evaluated at every protocol boundary with
deny-by-default semantics, so that a missing or incomplete policy never grants access.

#### Acceptance Criteria
1. WHEN evaluating access THEN the system SHALL deny by default and SHALL give deny rules precedence
   over allow rules.
2. WHEN a rule contains a label selector THEN the system SHALL match resources by kind and labels and
   SHALL interpolate identity traits (e.g. `{{internal.logins}}`, `{{external.*}}`).
3. The system SHALL recognize the resource kinds `node`, `app`, `kube_cluster`, `role`, `user`,
   `token`, `lock`, `access_request`, and `cert_authority` (the latter constant without the
   `ResourceKind` prefix).
4. WHEN deriving identity for an authorization decision THEN the system SHALL read the username and
   roles from the client certificate and SHALL ignore any username/roles supplied in the request body.
5. IF a required RBAC dependency is unavailable THEN the system SHALL return 503, and IF access is
   denied THEN the system SHALL return 403 and emit an `access.denied` audit event.
6. The built-in `bot` role SHALL allow only `cert_authority/read`; the `app`, `proxy`, and `node` roles
   SHALL allow nothing by default; operator-defined roles SHALL be appended to these defaults.

### Requirement 5 — Join, Tokens, Rate-Limiting & Locks (M)

**User Story:** As an operator, I want join tokens with expiry, single-use, name allowlists, and rate
limiting, plus locks that take effect immediately, so that enrollment and revocation are safe.

#### Acceptance Criteria
1. WHEN validating a join token THEN the system SHALL check expiry first, then always run the bcrypt
   comparison (no short-circuit), then enforce node-name and bot-name allowlists.
2. IF a token is single-use THEN the system SHALL record consumption at
   `/join_tokens/used/<hex(sha256(value))>` via an atomic backend `Create` and SHALL reject reuse.
3. WHEN the service starts THEN the system SHALL scan `/join_tokens/used/*` and restore consumed state.
4. WHEN join attempts from one source IP exceed the configured limit within the window (default 10/60s)
   THEN the system SHALL return 429; IF the limit is configured as 0 THEN rate limiting SHALL be
   disabled.
5. WHEN a lock exists for a principal THEN every issuance endpoint SHALL return 403
   (`access.denied`, reason `locked`), and IF the lock store is unavailable THEN the system SHALL
   return 503.
6. WHEN a lock is created THEN the system SHALL synchronously revoke all of that user's web sessions and
   SHALL check the lock before password validation (no timing oracle).
7. WHEN any join attempt fails THEN the system SHALL emit a `bot.join.failure` audit event with the
   reason.

### Requirement 6 — Per-Endpoint TTL Caps & Authenticated Issuance (M)

**User Story:** As a security engineer, I want every issuance endpoint authenticated and every
caller-supplied TTL bounded, so that credentials cannot be minted anonymously or with excessive
lifetimes.

#### Acceptance Criteria
1. WHEN any TLS/JWT/SSH issuance endpoint is called THEN the system SHALL require a valid client
   certificate in `Authorization: Bearer <base64(DER)>`; IF the certificate is missing THEN the system
   SHALL return 401 and emit `auth.failure`; IF it is expired THEN the system SHALL return 403 and emit
   `auth.failure`.
2. WHEN a caller supplies a TTL THEN the system SHALL cap it at the per-endpoint maximum and SHALL
   apply the cap transparently (return 200 with the capped value, not an error).
3. The system SHALL apply these default caps: impersonated cert 1h, app cert 1h, app JWT 1h, SSH host
   cert 24h, SSH user cert 12h, renewal cert 12h.
4. WHEN issuing a certificate THEN the system SHALL emit a `cert.issued` audit event including the cert
   type and effective TTL.

### Requirement 7 — Connector (Machine Identity) Lifecycle (M)

**User Story:** As a workload operator, I want the connector to join, obtain renewable credentials,
renew them continuously, and write them to disk, so that workloads receive fresh short-lived identities
without manual rotation.

#### Acceptance Criteria
1. WHEN the connector starts THEN it SHALL join via `POST /auth/v1/join`, receive a renewable TLS cert,
   cluster CA, and token hash, and re-initialize its auth client for mTLS.
2. WHEN the connector writes credentials THEN it SHALL write `tls-cert.pem`, `tls-key.pem`,
   `tls-ca-cert.pem`, and `token-hash` to the destination directory atomically (temp file then rename)
   with mode 0600.
3. WHEN credentials exist on startup AND the token hash matches AND the cert is unexpired THEN the
   connector SHALL renew immediately; otherwise it SHALL re-join.
4. WHEN the renewal interval elapses (default 30m) THEN the connector SHALL renew its cert via
   `POST /auth/v1/issue/tls` with `renew:true` and then re-issue impersonated and app certs in that
   order.
5. IF renewal fails THEN the connector SHALL retry with exponential backoff (base 1s, max 60s) up to 7
   attempts and SHALL exit fatally thereafter.
6. IF the auth service rejects renewal because the certificate is not renewable THEN the connector
   SHALL exit fatally.

### Requirement 8 — Hardened Impersonation Model (M)

**User Story:** As a security engineer, I want bot privilege to be governed by a server-side record and
a strict two-step impersonation flow, so that a forged or reused certificate cannot escalate or recurse.

#### Acceptance Criteria
1. WHEN a bot joins THEN the system SHALL persist a bot record at `/bots/<name>` containing the
   permitted impersonation roles, and the bot certificate SHALL carry only `Organization=["bot"]`.
2. WHEN `POST /auth/v1/issue/tls/impersonate` is called THEN the system SHALL require a renewable
   certificate containing `bot`, SHALL require an existing bot record, and SHALL verify the requested
   roles are a subset of the record's permitted roles.
3. WHEN an impersonated certificate is issued THEN it SHALL be non-renewable, SHALL carry only the
   requested roles, and SHALL NOT carry a `bot_name` extension.
4. WHEN `POST /auth/v1/issue/tls/app` is called THEN the system SHALL reject any certificate that
   contains `bot` or is renewable, and SHALL issue an app cert carrying only the impersonated roles.
5. WHEN `GET /auth/v1/bots/<name>` is called THEN the system SHALL require a `bot` certificate whose
   `bot_name` extension matches `<name>` and SHALL reject a mismatch with 403.
6. WHEN a bot's permitted roles change on the server THEN the change SHALL take effect on the
   connector's next renewal without requiring a restart.

### Requirement 9 — Multi-App Connector Output (S)

**User Story:** As a workload operator, I want one connector to serve credentials for several apps with
optional per-app failure isolation, so that I can co-locate multiple app identities.

#### Acceptance Criteria
1. WHEN the connector is configured with multiple `services` entries THEN it SHALL issue and
   independently refresh a separate impersonated and app certificate per entry, refreshing within 30s of
   expiry.
2. IF `resilient_app_sessions` is true THEN a single app's credential failure SHALL be retried with
   backoff (2s→5m) while other apps continue; IF it is false THEN any app failure SHALL exit the
   connector.
3. The connector SHALL share rotating bot credentials with all per-app tasks such that each task always
   uses the latest bot certificate after renewal.

### Requirement 10 — Reverse SSH Tunnel (over TLS) & Relay Pool (M)

**User Story:** As a relay on a NAT'd host, I want to register an outbound reverse SSH tunnel to the
Proxy and serve multiplexed channels, so that users reach my local services without inbound connectivity.

#### Acceptance Criteria
1. WHEN a relay establishes a tunnel THEN it SHALL dial `proxy_addr`, complete a TLS handshake with ALPN
   `pathward-tunnel-tls` presenting its relay certificate (mTLS), and THEN run an SSH transport (`russh`)
   over that TLS byte stream; the Proxy SHALL pin the relay identity from the verified TLS peer
   certificate and register the tunnel in the RelayPool keyed by `cluster/node`.
2. WHEN the tunnel is established THEN the relay SHALL advertise its served node/app resources to the
   Proxy over the tunnel's SSH control path (global request or control channel).
3. WHEN a user/connector connection targets a relay resource THEN the Proxy SHALL open a new **SSH
   channel** over that relay's tunnel and SHALL carry the caller's app certificate DER (≤4096 bytes,
   `RouteToApp` extension) as the channel-open request payload before bridging bytes.
4. WHEN a relay receives a channel-open THEN it SHALL re-verify the carried certificate against the
   cluster CA before dialing the upstream and SHALL reject a channel with a missing or invalid
   certificate (`access.denied`).
5. WHEN multiple requests are in flight THEN the system SHALL carry each as an independent SSH channel
   with per-channel flow control such that no channel head-of-line-blocks another.
6. IF a relay's tunnel drops THEN it SHALL reconnect with exponential backoff (base 1s, max 60s, ±10%
   jitter) indefinitely and SHALL emit `tunnel.reconnect`.
7. WHEN a relay registers THEN it SHALL register its resource in inventory with a TTL (default 10m) and
   SHALL heartbeat at half the TTL; on disconnect the resource SHALL expire gracefully.
8. The reverse-tunnel SSH transport SHALL be a distinct component from the SSH **access** service
   (Requirement 11); both MAY use `russh` but SHALL NOT share connection-handling state.

### Requirement 11 — SSH Service (M)

**User Story:** As an end user, I want to SSH to enrolled nodes using a short-lived certificate, so that
access is auditable and bounded without static keys.

#### Acceptance Criteria
1. WHEN the SSH service starts THEN it SHALL fetch the SSH CA via the proxy (with backoff), refuse
   inbound connections until the CA is loaded, and provision an SSH host certificate via
   `POST /auth/v1/issue/ssh/host` (host key stored mode 0600, auto-renewed).
2. WHEN a user presents an SSH certificate THEN the system SHALL verify its signature against the cached
   CA key(s), check expiry, and verify the requested login is in the certificate's `ValidPrincipals`;
   failures SHALL emit `access.denied` with a specific reason.
3. IF the certificate carries an IP-pinning extension AND the source IP differs THEN the system SHALL
   reject the connection before accepting any channel (`access.denied`, reason `ip_pinning_mismatch`).
4. WHEN a session opens THEN the system SHALL enforce RBAC login checks, support `exec`, `shell`,
   `pty-req`/`window-change`, `subsystem` (sftp), and agent forwarding, and SHALL record the session and
   emit `session.start`/`session.end`.
5. WHEN a lock is applied to the session user or the session context is cancelled THEN the system SHALL
   terminate the underlying process immediately.

### Requirement 12 — Kubernetes Service (S)

**User Story:** As an end user, I want `kubectl` access to enrolled clusters with my identity
impersonated, so that Kubernetes RBAC applies to my pathward roles.

#### Acceptance Criteria
1. WHEN a request arrives THEN the Kube service SHALL derive identity from the verified client
   certificate (not a header) and SHALL enforce RBAC kube access checks.
2. WHEN forwarding to the upstream API server THEN the system SHALL inject `Impersonate-User` and the
   union of `Impersonate-Group` headers derived from the caller's roles via the configured role→groups
   map.
3. WHEN `POST /kube/v1/kubeconfig` is called THEN the system SHALL return a kubeconfig embedding a
   short-lived client certificate (`client-certificate-data`/`client-key-data`).
4. WHEN exec/portforward operations occur THEN the system SHALL emit `kube.exec`, `kube.exec.end`, and
   `kube.portforward` audit events.

### Requirement 13 — Application Service (HTTP & TCP) (M)

**User Story:** As an end user, I want to reach enrolled HTTP and TCP applications through the proxy
with my identity asserted, so that app access is gated by RBAC and audited.

#### Acceptance Criteria
1. WHEN a connection for an app arrives THEN the system SHALL enforce `CheckAppAccess` before any
   upstream dial and SHALL emit `access.denied` on denial.
2. IF the app URI scheme is `tcp://` THEN the system SHALL bidirectionally pipe the stream to the
   upstream with context-aware cancellation and SHALL resolve multi-port apps using `tcp_ports`
   ranges; an out-of-range `target_port` SHALL return a bad-parameter error, not access-denied.
3. IF the app URI scheme is `http(s)://` THEN the system SHALL reverse-proxy to the upstream, inject a
   short-lived app JWT (cached with ~30s pre-expiry refresh), set `X-Forwarded-*`, and apply configured
   header and `Location` rewrites.
4. WHEN a session is established THEN the system SHALL create a `SessionTracker`, emit
   `app.session.start`/`app.session.end`, and run a per-session lock watcher that cancels the stream on
   lock-in-force.
5. WHEN connections arrive THEN the system SHALL apply a pre-auth per-IP connection limit and a
   post-auth per-username limit.
6. WHEN app registrations change THEN the system SHALL update its serving set via the inventory watcher
   and SHALL clean up orphaned registrations on startup.

### Requirement 14 — Browser Web Sessions (M)

**User Story:** As an end user, I want a browser session that can be revoked instantly, so that logout
and locks take effect before the token would otherwise expire.

#### Acceptance Criteria
1. WHEN a web session is issued THEN the system SHALL return a signed ES256 JWT (cluster JWT CA) and
   SHALL persist a backend record at `/web_sessions/<id>` with TTL equal to its expiry.
2. WHEN validating a session THEN the system SHALL first verify the JWT signature locally, then
   re-validate the backend record via `GET /auth/v1/web_sessions/<id>`; IF the record is absent THEN the
   session SHALL be treated as invalid.
3. WHEN a session enters the last 25% of its TTL on validation THEN the system SHALL auto-renew it and
   issue a fresh cookie.
4. WHEN setting the session cookie THEN the system SHALL name it `pathward_session` with attributes
   `HttpOnly; Secure; SameSite=Lax; Domain=.<cluster-root-domain>; Path=/`.
5. WHEN a session is revoked (logout, lock, or `RevokeAll`) THEN the backend record SHALL be deleted and
   subsequent validation SHALL fail.

### Requirement 15 — WebAuthn Second Factor (S)

**User Story:** As an administrator, I want to register hardware keys for users and verify assertions,
so that a second factor protects browser logins.

#### Acceptance Criteria
1. WHEN an administrator registers a credential THEN the system SHALL store it at
   `/webauthn/credentials/<user>/<cred_id>` (no TTL) and SHALL require an `admin` certificate.
2. WHEN issuing a challenge THEN the system SHALL store it at `/webauthn/challenges/<id>` with a 2-minute
   TTL.
3. WHEN verifying an assertion THEN the system SHALL validate that `rpIdHash` equals SHA-256 of the bare
   cluster hostname (port stripped), validate `origin` equals `https://<hostname>`, match the stored
   challenge, verify the signature with the credential's COSE key, require a strictly increasing sign
   count, and delete the challenge on success.
4. WHEN the proxy needs `allowCredentials` THEN it SHALL use the proxy-role `credential_ids` endpoint
   that returns IDs and names only, never public keys.

### Requirement 16 — OIDC Browser SSO (S)

**User Story:** As an end user, I want to log in via an OIDC identity provider with my groups mapped to
roles, so that I authenticate with corporate SSO.

#### Acceptance Criteria
1. WHEN initiating OIDC THEN the system SHALL store a single-use state token via `POST /auth/v1/sso/state`
   and use the returned `state_id` as the OAuth2 `state` parameter.
2. WHEN handling the callback THEN the system SHALL consume the state via `GET /auth/v1/sso/state/<id>`
   (rejecting replays), exchange the code, and verify the ID token signature against the IdP JWKS
   discovered at `<issuer>/.well-known/openid-configuration` (authorization-code flow only).
3. WHEN mapping claims THEN the system SHALL evaluate `claims_to_roles` rules in order, union matched
   roles, treat `value:"*"` as any non-empty value, and fall back to raw `groups` values as role names
   when no rule matches; IF no roles result THEN login SHALL be denied with 403.
4. WHEN processing the ID token THEN the system SHALL populate all string claims into identity traits.
5. The system SHALL cache JWKS with periodic background refresh and SHALL retry discovery with
   exponential backoff when the IdP is unreachable.

### Requirement 17 — CLI Browser Login (S)

**User Story:** As an end user, I want `pathward login --browser` to obtain a CLI certificate via a
browser flow, so that I can use SSO from the command line.

#### Acceptance Criteria
1. WHEN the CLI starts a browser login THEN it SHALL create a login token via `POST /auth/v1/login_tokens`
   (5-minute TTL) and open `/web/login?login_token=<id>`.
2. WHEN the browser login completes THEN the proxy SHALL fulfill the token via
   `POST /auth/v1/login_tokens/<id>/fulfill` with the issued cert/key/CA.
3. WHEN the CLI polls `GET /auth/v1/login_tokens/<id>` every 2s and the status is `fulfilled` THEN the
   system SHALL return the credentials and SHALL delete the token on that first fulfilled read.
4. WHEN writing credentials THEN the CLI SHALL store them under `~/.pathward/keys/<cluster>/`.
5. WHEN a post-login redirect target is provided THEN the system SHALL accept only relative paths
   (open-redirect protection).

### Requirement 18 — Storage Backends & Watchers (M)

**User Story:** As an operator, I want pluggable storage with real-time change notifications, so that I
can run on memory, SQLite, PostgreSQL, or DynamoDB without service-code changes.

#### Acceptance Criteria
1. The system SHALL expose a `Backend` trait providing `Create`, `Put`, `Get`, `Delete`, `DeleteRange`,
   `GetRange` (with limit), `CompareAndSwap`, `NewWatcher`, and `Close`, with slash-separated keys and
   an opaque per-item revision for optimistic concurrency.
2. WHEN `Create` is called for an existing key THEN the system SHALL fail atomically (no overwrite).
3. The system SHALL provide memory, SQLite, PostgreSQL, and DynamoDB adapters, and every adapter SHALL
   pass one shared conformance test suite.
4. WHEN a watcher is established THEN it SHALL deliver `EventPut` and `EventDelete` for a key prefix; the
   PostgreSQL adapter SHALL use `LISTEN/NOTIFY` and the DynamoDB adapter SHALL use Streams
   (`NEW_AND_OLD_IMAGES`), falling back to in-memory fanout with a warning if streams are disabled.
5. WHEN a key is written with a TTL THEN the system SHALL expire it automatically.
6. The inventory store SHALL establish its backend watcher synchronously at construction to avoid
   missing a registration that races the watcher setup.

### Requirement 19 — SCIM User & Group Provisioning (N)

**User Story:** As an IdP administrator, I want SCIM 2.0 endpoints for users and groups, so that
provisioning is automated and group membership maps to roles.

#### Acceptance Criteria
1. The system SHALL implement SCIM CRUD for `/scim/v2/Users` and `/scim/v2/Groups`, storing groups at
   `/usergroups/default/<name>`.
2. WHEN a group changes THEN the system SHALL emit `usergroup.updated`/`usergroup.deleted` audit events.
3. WHEN issuing a certificate THEN the system SHALL merge roles granted via the user's group memberships
   into the certificate's role set.

### Requirement 20 — Services, Supervisor & Config (M)

**User Story:** As an operator, I want a single binary that runs selected services under a supervisor
with strict config, so that deployment and lifecycle are predictable.

#### Acceptance Criteria
1. WHEN the process starts THEN the supervisor SHALL start all configured services concurrently and
   SHALL block until the shared context is cancelled or a service returns an error.
2. WHEN SIGINT/SIGTERM is received or any service errors THEN the supervisor SHALL cancel the shared
   context and wait up to `ShutdownTimeout` (default 30s) for all services to stop.
3. WHEN loading config THEN the system SHALL parse strict YAML, reject unknown fields, apply
   `PATHWARD_<SECTION>_<KEY>` environment overrides, and validate required fields.
4. Non-proxy service configs SHALL accept `proxy_addr` and SHALL reject `auth_addr`; only the proxy
   config SHALL accept `auth_addr`.
5. WHEN `auth` and `proxy` roles run in one binary THEN the system SHALL route the proxy's own auth
   calls through a direct client (not through its own tunnel).

### Requirement 21 — Audit & Observability (M)

**User Story:** As an operator, I want structured audit events, metrics, health, and runtime log control,
so that I can monitor and investigate the cluster.

#### Acceptance Criteria
1. WHEN a significant operation occurs THEN the system SHALL emit a structured JSON audit event of the
   appropriate type (`session.start/end`, `app.session.start/end`, `cert.issued`, `access.denied`,
   `auth.failure`, `bot.join.failure`, `ca.rotation`, `lock.created/deleted`,
   `access_request.created/reviewed`, `tunnel.reconnect`, `kube.*`, `usergroup.*`).
2. IF the audit backend is unavailable THEN the system SHALL buffer events in a ring buffer and SHALL
   emit `audit.buffer_overflow` when events are dropped.
3. The debug service SHALL expose `/metrics` (Prometheus), `/healthz` (200 or 503 with reasons), and
   `PUT /log-level` on a localhost-bound port (default 3434).
4. The system SHALL use structured logging with a runtime-adjustable level.

### Requirement 22 — CLIs (S)

**User Story:** As an operator and end user, I want command-line tools, so that I can administer the
cluster and access resources.

#### Acceptance Criteria
1. The system SHALL provide `pathward-server` (run services), `pathwardctl` (get/create/delete/apply,
   lock, audit, `webauthn add|ls|rm`, `ca rotate`), `pathward` (login, ssh, kube, app, ls), and
   `connector` (machine identity agent).
2. WHEN `pathwardctl lock create --user <u>` runs THEN the system SHALL block new logins and invalidate
   all active sessions for that user.
3. WHEN `pathward ssh <user>@<node>` runs THEN the CLI SHALL obtain an SSH certificate (RBAC-checked) and
   connect via `pathward-proxy-ssh`.

### Requirement 23 — Build & Error-Handling Contract (M)

**User Story:** As a maintainer, I want a strict error-handling and lint contract, so that the codebase
is panic-free and consistently verified.

#### Acceptance Criteria
1. The codebase SHALL NOT contain `.unwrap()` or `.expect()`; all fallible operations SHALL return
   `Result` and propagate errors explicitly, with `clippy::unwrap_used` and `clippy::expect_used`
   denied at the crate root.
2. WHEN any source file is modified THEN `cargo clippy` SHALL be run and SHALL pass with no warnings.
3. The system SHALL map typed errors to HTTP/RPC statuses consistently (`NotFound`→404,
   `AccessDenied`→403, `BadParameter`→400, `AlreadyExists`→409, `Unavailable`→503,
   `Unauthenticated`→401) and SHALL fail closed (dependency errors → 503/403, never a permissive
   default).
4. The implementation SHALL use the mandated crates for their stated purposes: `ring`, `tokio`,
   `russh`, `rustls`, `jsonwebtoken`, `reqwest`, `openidconnect`, and `serde`.

### Requirement 24 — Deferred / Future Capabilities (N)

**User Story:** As a product owner, I want known-deferred features explicitly tracked, so that scope is
clear and they can be phased in later.

#### Acceptance Criteria
1. The design SHALL flag the following as out of MVP scope: the SPIFFE Workload API, SAML and GitHub SSO
   connectors, BPF-enhanced session recording, trusted clusters, access lists, and WebAuthn attestation
   verification.
2. WHEN any deferred capability is later implemented THEN it SHALL conform to the interfaces and key
   layouts described in `architecture.md`.

---

## Cross-Cutting Non-Functional Requirements

- **NFR-1 (Concurrency):** The system SHALL handle thousands of concurrent tunnels, streams, and
  sessions using one `tokio` task per connection/stream/session with no shared mutable state between
  services.
- **NFR-2 (Fail-closed security):** Every authorization, lock, and certificate check SHALL deny on error
  or missing dependency.
- **NFR-3 (Least privilege):** Machine identities SHALL hold only the `bot` role on their own cert;
  elevated access SHALL flow exclusively through impersonation roles validated per request.
- **NFR-4 (Reproducible verification):** Every backend adapter SHALL pass the shared conformance suite;
  CI SHALL run `cargo clippy` and the test suite.