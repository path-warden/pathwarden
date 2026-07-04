---
schema_version: 1
id: OKF-NSD3GGT2AGZN
type: design
---

# Design Document — Pathwarden (Rust Port of Pathward)

## Context

Pathwarden is a Rust workspace implementing the pathward identity platform at full behavioral parity
with pathward's final state. Pathward is an infrastructure identity platform that issues short-lived
cryptographic credentials (SSH certs, TLS certs, JWTs) to human users and machine workloads and enforces
RBAC at every protocol boundary; all cluster state lives in a pluggable key-value backend, and no
component holds durable in-process state beyond a single request. The platform is a small set of
long-running services (auth, proxy, ssh, kube, app, debug) managed by a supervisor, a set of deep
internal modules implementing the domain logic, and CLI tools (`pathwardctl` for admins, `pathward` for
end users) plus `connector` for machine identity.

Pathwarden is a high-concurrency `tokio` application: one task per connection/channel/session, no shared
mutable state between services, all state in a pluggable key-value backend. The design preserves
pathward's **deep-module** discipline — every subsystem is a crate exposing a narrow trait, and callers
depend only on that trait. The single hardest constraint carried into the port is that *all* external
traffic — relays, connectors, end users, browsers, CLI — enters through the Proxy on **one TCP port
(443)**, demultiplexed by TLS ALPN; the Auth Service (port 3025) is reachable only by the Proxy.

**Mandated stack:** `tokio`, `rustls`/`tokio-rustls`, `russh`, `ring`, `jsonwebtoken`, `reqwest`,
`openidconnect`, `serde`. **Contract:** no `.unwrap()`/`.expect()`; `cargo clippy` clean after every
edit; deny `clippy::unwrap_used`, `clippy::expect_used`, `clippy::panic` at every crate root.

## User Need

Operators need a single, memory-safe Rust port of pathward that reaches full behavioral parity with
pathward's final state — preserving its single-port-443 ingress, CA-issued short-lived credentials, RBAC
enforcement, reverse-tunnel relay model, and web/CLI authentication flows — so that clusters can run on a
high-concurrency, panic-free `tokio` implementation without opening additional firewall rules, leaking
the auth service address, or weakening any of pathward's fail-closed security guarantees.

## Design

### Workspace topology

A Cargo workspace mirrors pathward's `internal/` + `service/` + `cmd/` split. Library crates are deep
modules; binary crates are thin wiring.

```
pathwarden/
├── Cargo.toml                      # [workspace]
├── crates/
│   ├── errs/                       # error taxonomy + HTTP/RPC status mapping (R23)
│   ├── config/                     # strict YAML loader + env overrides (R20)
│   ├── backend/                    # Backend + Watcher traits (R18)
│   │   ├── memory, sqlite, pg, dynamo  # adapters (feature-gated)
│   │   └── backendtest/            # shared conformance suite
│   ├── ca/                         # Issuer trait: SSH/TLS/JWT CAs, rotation (R3)
│   ├── identity/                   # Identity, cert encode/decode, custom OIDs (R3, R4)
│   ├── rbac/                       # Checker trait (R4)
│   ├── audit/                      # Log trait + ring buffer (R21)
│   ├── inventory/                  # Registry trait, TTL, watch (R10, R13)
│   ├── join/                       # token validation, rate-limit, single-use (R5)
│   ├── locks/                      # lock store + checkLock (R5)
│   ├── authclient/                 # ALPN pathward-auth client + CA bootstrap (R2)
│   ├── mux/                        # ALPN ids + LazyConfigAcceptor policy switch (R1)
│   ├── tunnel/                     # reverse SSH-over-TLS tunnel: Server/Client (R10)
│   ├── sshproto/                   # SSH access service primitives (russh) (R11)
│   ├── session/                    # session recording trait (R11, R13)
│   ├── websession/                 # Manager: web session JWT + record (R14)
│   ├── webauthn/                   # Manager: assertion verify (R15)
│   ├── sso/                        # OIDC connector + claims_to_roles (R16)
│   ├── scim/                       # SCIM 2.0 users + groups (R19)
│   └── webui/                      # embedded login/portal HTML (R13, R14)
├── services/
│   ├── auth/                       # Auth Service: HTTP/JSON API (R3,R5,R6,R8,R14-17,R19)
│   ├── proxy/                      # Proxy: ALPN ingress, RelayPool, web handlers (R1,R10,R13,R14)
│   ├── ssh/                        # SSH relay (R11)
│   ├── kube/                       # Kube relay (R12)
│   ├── app/                        # App relay HTTP+TCP (R13)
│   ├── debug/                      # metrics/health/log-level (R21)
│   └── supervisor/                 # lifecycle (R20)
└── bins/
    ├── pathward-server/            # runs selected services (R20, R22)
    ├── pathwardctl/                # admin CLI (R22)
    ├── pathward/                   # end-user CLI (R17, R22)
    └── connector/                  # machine identity agent (R7, R8, R9)
```

**Dependency rule (enforced by review + `cargo-deny`/clippy):** `services/*` and `bins/*` depend on
`crates/*` traits only; `crates/*` never depend on `services/*`; no crate imports another crate's private
submodules. Backend adapters depend only on the `backend` trait crate.

### System topology

```mermaid
flowchart TB
    subgraph ext[External]
        U[CLI / browser users]
        R[Relays - ssh/kube/app]
        C[Connectors]
    end
    subgraph proxy[Proxy Service :443]
        ACC[LazyConfigAcceptor - per-conn ALPN TLS policy]
        MUX[ALPN router]
        POOL[RelayPool - reverse SSH tunnels]
        WEB[Web UI handlers h2/http1]
        DAC[DirectAuthClient]
    end
    AUTH[Auth Service :3025\nCA, join, RBAC, sessions, webauthn, sso]
    BK[(Backend\nmemory/sqlite/pg/dynamo)]
    U -->|TLS+ALPN| ACC
    R -->|pathward-tunnel-tls mTLS| ACC
    C -->|pathward-auth / proxy-app| ACC
    ACC --> MUX
    MUX -->|pathward-auth| AUTH
    MUX -->|proxy-ssh/kube/app| POOL
    MUX -->|h2/http1| WEB
    WEB --> DAC --> AUTH
    POOL <-->|SSH channels over TLS| R
    AUTH --> BK
```

### Single-port ALPN ingress — the linchpin

`rustls` has no `GetConfigForClient`, but `rustls::server::Acceptor` (via
`tokio_rustls::LazyConfigAcceptor`) surfaces the `ClientHello` — including `alpn_iter()` — and lets us
choose the `ServerConfig` per connection. Two `Arc<ServerConfig>` are built once at startup:

- `tunnel_cfg`: `ClientCertVerifier` = require-and-verify against the cluster CA pool; ALPN protocols =
  `[pathward-tunnel, pathward-tunnel-tls]`.
- `open_cfg`: `ClientCertVerifier` = *optional* (a custom verifier that allows no cert and captures one
  if presented); ALPN protocols = the remaining set (`pathward-auth`, `pathward-proxy-*`, `h2`,
  `http/1.1`).

```mermaid
sequenceDiagram
    participant Cli as Client
    participant P as Proxy LazyConfigAcceptor
    Cli->>P: TCP connect + TLS ClientHello (ALPN list)
    P->>P: peek ClientHello.alpn_iter()
    alt ALPN ∈ {pathward-tunnel, pathward-tunnel-tls}
        P->>P: select tunnel_cfg (RequireAndVerifyClientCert)
    else
        P->>P: select open_cfg (optional client cert)
    end
    P->>Cli: finish handshake with chosen ServerConfig
    P->>P: route by negotiated ALPN to handler
```

Startup guard: if `tunnel_cfg`'s CA pool would be empty, `Proxy::start` returns
`Err(ConfigError::EmptyClusterCA)` — never serve unverified mTLS. Proxy self-provisions its server cert
by joining as role `proxy` when no cert file is configured, persisting to `data_dir`, with a renewal task
checking `<1h` to expiry. Only port 443 is open on the Proxy; the dedicated 3024 tunnel listener and
`auth_addr` on non-proxy configs are removed entirely (final-state target, not the intermediate
3024-listener design).

### Reverse SSH tunnel over TLS

```mermaid
sequenceDiagram
    participant Relay
    participant Proxy
    participant Up as Upstream svc
    Relay->>Proxy: TLS handshake ALPN=pathward-tunnel-tls (mTLS, relay cert)
    Proxy->>Proxy: pin RelayID from verified peer cert
    Note over Relay,Proxy: russh transport runs INSIDE the TlsStream
    Relay->>Proxy: SSH global request: advertise node/app resources
    Proxy->>Proxy: RelayPool.insert(RelayID, tunnel)
    Note over Proxy: later — a user wants app "web"
    Proxy->>Relay: channel_open (payload = app-cert DER, RouteToApp)
    Relay->>Relay: verify cert vs cluster CA
    Relay->>Up: dial upstream URI
    Relay-->>Proxy: bridge SSH channel <-> upstream
```

The TLS layer authenticates (mTLS, cluster CA); the inner SSH layer is the **mux**. Inner SSH auth is
`none` (the trust boundary is the verified TLS cert) — documented and deliberately so. Relay is the SSH
**client** (connection initiator); Proxy is the SSH **server** that opens channels toward the relay using
`russh`'s server-initiated `channel_open_session`/direct-tcpip. Each channel → one `tokio` task bridging
channel data ↔ upstream socket with `tokio::select!` on a `CancellationToken`. This `russh` usage (tunnel
transport/mux) is a separate component from the SSH access service, which is a `russh` server doing real
exec/shell/pty/sftp — they share the crate, not state. This is chosen over a hand-rolled binary mux or
`yamux` because SSH gives mature multiplexing, flow control, and keepalive for free, layered over TLS to
keep the single-port-443 ALPN ingress and mTLS peer authentication intact; the trade-off is a second
handshake (TLS then SSH) and an extra protocol layer per tunnel.

### Auth API transport boundary

Non-proxy callers use `authclient::Client` → dial `proxy_addr` ALPN `pathward-auth` → plain HTTP over
TLS → Proxy `handle_auth_conn` TCP-proxies to Auth `:3025`. The Auth Service is a plain `axum`/`hyper`
HTTP/JSON server (no TLS of its own). For a combined `auth,proxy` binary, the Proxy's own calls use
`DirectAuthClient` straight to `auth_addr` with a Bearer proxy-cert (it cannot tunnel through itself);
optionally short-circuit to an in-process `Arc<AuthHandler>` when co-located (design keeps the HTTP
interface as the contract so both deploy modes behave identically).

CA bootstrap pattern (security-critical): on first start a service has no CA PEM to verify the proxy
cert, so its first call (CA fetch) is genuinely unauthenticated (no peer verifier) — intentional, and
isolated to that one call. After the first successful fetch, `set_ca` upgrades the client to verify the
proxy certificate against the fetched cluster CA for all subsequent calls. The SSH and Kube services must
fetch the cluster CA before any authenticated call and never leave the proxy cert unverified after
bootstrap; the app service re-initializes its client with `(relay_cert, ca)` after join.

### Components and interfaces

All traits are `#[async_trait]` and `Send + Sync`. `Result<T>` = `Result<T, errs::Error>` unless noted.

**`errs`** — typed error enum (`NotFound`, `AccessDenied`, `BadParameter`, `AlreadyExists`,
`Unavailable`, `Unauthenticated`, `Internal`) with `http_status()` mapping (404/403/400/409/503/401/500).
Fail-closed rule: backend/lock/RBAC failures map to `Unavailable`(503) or `AccessDenied`(403), never a
permissive default; no `From<_>` impl silently downgrades a security check.

**`backend`** — `Item { key, value, revision, expires }`, `Event::{Put,Delete}`. `Backend` trait:
`create` (atomic; `AlreadyExists` if key present), `put`, `get` (`NotFound` if absent), `delete`,
`delete_range`, `get_range`, `compare_and_swap`, `watch`, `close`. `Watcher::next() -> Option<Event>`.
Adapters: `memory` (`BTreeMap` + `tokio::sync::broadcast`), `sqlite`/`pg` (`sqlx`; pg watcher =
`LISTEN/NOTIFY`→broadcast), `dynamo` (`aws-sdk-dynamodb` + `dynamodbstreams`, fallback fanout + warn).
TTL: native where available, else a sweep task. All adapters run `backendtest::run_conformance(backend)`.

**`ca` + `identity`** — `CaType::{Ssh,Tls,Jwt}`; `Issuer` trait: `issue_tls`, `issue_ssh_user`,
`issue_ssh_host`, `issue_jwt_app`, `ca_certs` (all active, for rotation), `rotate`. TLS via `rcgen`
(issue) / `x509-parser` (parse); custom OIDs `1.3.9999.1.1` traits (JSON), `.1.2` pinned_ip, `.1.3`
bot_name, `.1.4` renewable; roles in `Subject.Organization`, cluster in `Subject.StreetAddress`, username
in CN; `RouteToApp{name, session_id, target_port, cluster}` in its own extension. Signing keys via
`ring`: TLS/JWT = ECDSA P-256, SSH = Ed25519. CA private keys sealed with `ring::aead` AES-256-GCM under a
key derived from `PATHWARD_ENCRYPTION_KEY` (HKDF); ephemeral + warn if unset. Rotation: CA records hold
`{active: [key…], next_expiry}`; `ca_certs` returns all; verifiers accept any. `identity` crate owns
`Identity{username, roles, traits}`, `cap_ttl(requested, max, default)`, and
`extract_client_cert(headers) -> Result<ParsedCert>` from `Authorization: Bearer <base64(DER)>` — identity
always from cert, never body.

**`rbac`** — `ResourceKind::{Node,App,KubeCluster,Role,User,Token,Lock,AccessRequest,CertAuthority}`
(the latter intentionally lacks the `ResourceKind` prefix — a deliberate, acknowledged inconsistency
preserved from pathward); `Action`; `Rule{resources, actions, labels}`; `Role{name, allow, deny}`.
`Checker` trait: `check_access`, `check_login`, `check_kube_access`, `check_app_access`,
`filter_resources`. Deny precedence; label selectors interpolate traits (`{{internal.logins}}`,
`{{external.*}}`). Default built-in roles assembled in `pathward-server`: `bot` → `cert_authority/read`
only; `app|proxy|node` → none; operator roles appended. Denials emit `access.denied` via the injected
`audit::Log`.

**`join` + `locks`** — `AllowedToken{value_hash (bcrypt), roles, impersonate_roles, single_use,
expires_at, allowed_node_names, allowed_bot_names}`; `Validator::validate(ctx) -> Result<Granted>`.
Validation order: expiry → always-run bcrypt → node-name allowlist → bot-name allowlist → single-use
check at `/join_tokens/used/<hex(sha256(value))>` → atomic `create` consume → mark in-memory. Startup
scan restores consumed set. `RateLimiter` is per-IP, window=60s, max=10, 0=disabled; checked before
validate, 429 on exceed, failure→`record_failure`, success→reset. `LockStore` trait: `check` (Ok if
unlocked; `AccessDenied` if locked; `Unavailable`→503), `create` (then `websession.revoke_all(user)`),
`delete`, `watch` (for live session kill). `check` is called on every issuance endpoint and before
password validation.

**`authclient`** — `Client{proxy_addr, tls_cert, ca: ArcSwap<...>}`; `new`, `do_req`,
`do_with_headers`, `set_ca` (`ArcSwap` upgrade after bootstrap). Each call dials ALPN `pathward-auth` via
`tokio-rustls`.

**`tunnel` + `sshproto`** — `RelayPool{tunnels: DashMap<RelayId, TunnelHandle>}` with `register` and
`open(id, route, cert_der) -> TunnelChannel`; `TunnelServer::serve`, `TunnelClient::{connect,
serve_channels}`. Proxy = `russh::server` over the `TlsStream`; opens channels carrying `cert_der` as
channel-open payload. Relay = `russh::client`; `ChannelHandler` verifies the cert vs cluster CA, dials
upstream, bridges. Reconnect loop: backoff 1s→60s ±10% jitter, emits `tunnel.reconnect`. Inventory
presence + heartbeat at TTL/2. `sshproto` is the **access** SSH server (node `:3022` + proxy
`pathward-proxy-ssh` handler) using `russh::server::Handler`: `auth_publickey` verifies the user SSH cert
against cached CA keys (signature, expiry, `ValidPrincipals` contains login, optional IP-pin vs source
addr → reject pre-channel on mismatch); channels handle `exec`/`shell`/`pty-req`/`window-change`/
`subsystem(sftp)`/agent-fwd via `pty-process`; `CancellationToken` from lock-watch/expiry kills the
child; host cert from `issue_ssh_host`, auto-renewed; CA fetched before serving, refused until loaded.

**`inventory` + `session`** — `Resource{kind, name, labels, addr, app_spec, expires}`; `Registry`
trait: `register`, `deregister`, `list`, `watch` (sync-created at construction to avoid a Register/watch
race). `Recorder` trait: `write`, `close`.

**`websession`, `webauthn`, `sso`** — `SessionManager`: `issue`, `validate` (JWT verify; auto-renew
last 25% TTL), `renew`, `revoke`, `revoke_all`, `get_by_id`. JWT = `jsonwebtoken` ES256 (cluster JWT CA);
claims `sub,jti,iss,aud="web",iat,exp,roles,traits`; record `/web_sessions/<id>` TTL=exp; `validate` =
local verify **then** backend re-check. Cookie `pathward_session; HttpOnly; Secure; SameSite=Lax;
Domain=.<root>; Path=/` (Lax, not Strict, so the cookie survives the cross-site IdP redirect-back).
`WebauthnManager`: `store`/`list` (admin), `credential_ids` (proxy: ids+names only), `delete`,
`has_credentials`, `new_challenge` (2m TTL), `verify` (rpIdHash/origin/challenge/sig/signcount). `ring`
ECDSA/RSA verify, `ciborium` COSE decode; rpIdHash = SHA-256(bare hostname, port stripped), origin =
`https://<hostname>`, strict sign-count increase, delete challenge on success. Evaluate `webauthn-rs`; if
its self-enroll/attestation model doesn't fit the admin-registered assertion-only flow, use a focused
custom verifier. `sso`: `openidconnect` + `reqwest` for discovery/JWKS (cached, background refresh,
backoff); authorization-code only; state via auth backend `/sso/state/<id>` single-use; `claims_to_roles`
ordered rules, union, `"*"`=any-non-empty, fallback raw `groups`; all string claims → traits.

### Services

- **Auth** (`axum`): routes per the HTTP Auth API surface below; each handler extracts cert identity,
  checks role (`proxy`/`admin`/`bot`/none), `lock_store.check`, caps TTL, emits audit. Owns `Issuer`,
  `Validator`, `RateLimiter`, `LockStore`, `Registry`, `SessionManager`, `WebauthnManager`, sso, scim,
  `Backend`.
- **Proxy**: `LazyConfigAcceptor` ingress → `mux` router → {`handle_auth_conn` TCP-proxy, `RelayPool`
  for proxy-ssh/kube/app, `webui` for h2/http1}. Holds `DirectAuthClient` + `ProxyCertB64`.
- **SSH/Kube/App relays**: `authclient` at `proxy_addr`, CA-bootstrap, join (app), inventory
  register+heartbeat, `tunnel::Client` reverse SSH tunnel, per-protocol handlers. App service: RBAC
  before dial, TCP pipe (multi-port `tcp_ports`) vs HTTP reverse-proxy with JWT injection + rewrites,
  `SessionTracker`, per-session lock-watch, pre-auth per-IP + post-auth per-user limiters.
- **Debug**: `axum` on localhost — `/metrics` (`metrics-exporter-prometheus`), `/healthz`,
  `PUT /log-level` (`tracing` reload handle).
- **Supervisor**: `Service { fn name(&self)->&str; async fn start(self, ct: CancellationToken)->Result<()> }`;
  `join_all` start; SIGINT/SIGTERM or any error → cancel token, await ≤30s.

### Binaries

`pathward-server` wires config→services→supervisor (default roles incl. `bot`). `pathwardctl`
(get/create/delete/apply, lock, audit, `webauthn add|ls|rm`, `ca rotate`). `pathward` (login [--browser],
ssh, kube, app, ls; creds in `~/.pathward/keys/<cluster>/`). `connector`: join→bots/<name>→
impersonate→app certs→write→reverse tunnel; renewal loop 30m; multi-app per-task certs via
`tokio::sync::watch` for rotating bot creds; `resilient_app_sessions` toggles fail-fast vs per-app
backoff.

### Data models

All `#[derive(Serialize, Deserialize)]`; configs add `#[serde(deny_unknown_fields)]`. Backend values are
JSON; cert material PEM; Bearer header base64(DER). Key models include: `Session{id, username, roles,
traits, issued_at, expires_at, renewed_at, connector_id}`, `BotRecord{name, permitted_roles,
last_join_time}`, `Credential{id, public_key (COSE), aaguid, sign_count, name, created_at}`,
`Challenge{id, challenge, username, expires_at}`, `LoginToken{id, status, cert_pem, key_pem,
ca_cert_pem, expires_at}`, `SsoState{state_id, connector_id, login_token}`, `AppSpec{tcp_ports,
public_addr, insecure_skip_verify, rewrite}`, `TcpPort{port, end_port}` (end_port=0 → single),
`AuditEvent{kind, time, ...typed fields per event}`.

Config root: `version, cluster_name, auth{listen_addr, backend{type,…}, tokens[], roles[], audit_log{},
cert_ttl, max_join_attempts_per_ip, *_cert_ttl caps}, proxy{listen_addr, public_addr, auth_addr,
join_token, data_dir}, sso{oidc[]}, ssh{proxy_addr,labels}, kube{proxy_addr,role_kube_groups},
app{proxy_addr,join_token,data_dir,apps[]}, connector{proxy_addr,destination_dir,services[],
renew_interval, resilient_app_sessions}, debug{listen_addr}`. Only `proxy` has `auth_addr` — a
`#[serde(deny_unknown_fields)]` on non-proxy config structs rejects it.

**Backend key layout** (selected): `/users/default/<name>`, `/roles/default/<name>`,
`/nodes/default/<name>` and `/resources/<type>/default/<name>` (TTL ~10m, heartbeat), `/tokens/default/<name>`,
`/join_tokens/used/<hex(sha256(value))>`, `/bots/<name>`, `/web_sessions/<session_id>` (TTL=expires_at),
`/sso/state/<state_token>` (TTL 5m), `/webauthn/credentials/<user>/<cred_id>`,
`/webauthn/challenges/<id>` (TTL 2m), `/login_tokens/<token_id>` (TTL 5m), `/sessions/app/<session_id>`,
`/usergroups/default/<name>`, CA keys (encrypted, per CA type).

**HTTP Auth API surface** (selected): `POST /auth/v1/join`; `POST /auth/v1/issue/tls[/impersonate|/app]`;
`POST /auth/v1/issue/ssh[/host]`; `POST /auth/v1/issue/jwt/app`; `GET /auth/v1/ca/certs`;
`POST /auth/v1/ca/rotate`; `GET/PUT/DELETE /auth/v1/bots/<name>`;
`PUT|GET|DELETE /auth/v1/resources/<kind>/<ns>/<name>`; `POST|GET|DELETE /auth/v1/web_sessions[/<id>]`;
`POST /auth/v1/login_tokens`, `GET /auth/v1/login_tokens/<id>`, `POST .../fulfill`;
`POST /auth/v1/sso/state`, `GET /auth/v1/sso/state/<id>`; WebAuthn credentials/challenges/verify
endpoints (admin vs proxy role gated); `POST /kube/v1/kubeconfig`; `/scim/v2/Users`, `/scim/v2/Groups`.

### Error handling

No panics: `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]` at each crate root; CI
runs `cargo clippy --workspace --all-targets -- -D warnings`. Fallible ops return `errs::Result` and
propagate with `?`. Status mapping via `Error::http_status()`; gRPC/SPIFFE (future) reuse the same enum.
Fail closed: backend/lock/RBAC/CA errors → `Unavailable`(503) or `AccessDenied`(403); the single-port
guard, unverified-proxy-cert guard, connector app-cert hard-fail, and "lock store down → 503" all encode
fail-closed. Security events (401/403/join-fail/lock paths) emit `auth.failure`/`access.denied`/
`bot.join.failure` before returning. Typed `Backoff{base,max,jitter}` used by renewal/reconnect/JWKS
loops; connector is fatal after 7 renewal failures; audit ring buffer drops emit
`audit.buffer_overflow`. The bootstrap unauthenticated path is the only place verification is
intentionally skipped, gated to the first CA fetch and isolated in `authclient` (documented `//
SECURITY:` comment).

### Testing strategy

Unit tests per crate (`ca` round-trip incl. custom OIDs and rotation, `rbac` deny precedence, `join`
ordered checks and single-use atomicity, `identity` cert extraction, `websession`/`webauthn`/`sso`
verification, `errs` status mapping). Backend conformance: one `backendtest::run_conformance()`
exercised by every adapter (CRUD, CAS, atomic create collision, range, watch ordering, TTL expiry);
pg/dynamo gated behind `--features it` using `testcontainers`/DynamoDB-Local. Protocol/integration tests
(`tokio::test`): single-port ALPN selection, reverse SSH tunnel end-to-end, auth-client CA bootstrap
upgrade, connector lifecycle, impersonation guards, web-session two-step revoke, OIDC with a mock IdP,
lock kills live app session. E2E `testcluster` harness boots `auth,proxy` + an app relay + connector
in-process over loopback against a fake upstream, asserting browser-login→app-access and `pathward ssh`
paths. Security regression tests encode every rationale-as-test (TTL silently capped, WebAuthn RPID
port-strip, login-token deleted on first fulfilled read, SSO state single-use replay rejected,
`SameSite=Lax`, lock-before-password). Lints/CI gate: `cargo clippy -D warnings`, `cargo test --workspace`,
`cargo deny` (license + no cross-layer deps), and a grep gate failing on any `.unwrap(`/`.expect(` outside
`#[cfg(test)]`.

## Constraints

- No `.unwrap()`/`.expect()` anywhere in the codebase; `clippy::unwrap_used`, `clippy::expect_used`, and
  `clippy::panic` denied at every crate root; `cargo clippy` must be run and pass with no warnings after
  every file modification.
- Fail-closed security throughout (NFR-2): every authorization, lock, and certificate check denies on
  error or missing dependency; backend/lock/RBAC/CA failures map to 503/403, never a permissive default.
- Dependency rule enforced by review + `cargo-deny`/clippy: `services/*` and `bins/*` depend on
  `crates/*` traits only; `crates/*` never depend on `services/*`; backend adapters depend only on the
  `backend` trait crate.
- Single connection point for non-proxy components: relays, connectors, ssh/kube/app services dial only
  `proxy_addr`; only the Proxy holds `auth_addr`; non-proxy configs reject `auth_addr` via
  `#[serde(deny_unknown_fields)]`.
- No dedicated tunnel listener port (no 3024); all tunnel ingress goes through the single 443 ALPN
  listener.
- Mandated crates must be used for their stated purposes: `ring`, `tokio`, `russh`, `rustls`,
  `jsonwebtoken`, `reqwest`, `openidconnect`, `serde`.
- Concurrency model (NFR-1): one `tokio` task per connection/stream/session, no shared mutable state
  between services; design for thousands of concurrent tunnels/sessions, not a small worker-pool cap.
- Least privilege (NFR-3): machine identities hold only the `bot` role on their own cert; elevated access
  flows exclusively through impersonation roles validated per request, never through cert role fields
  after join.
- Reproducible verification (NFR-4): every backend adapter must pass the shared conformance suite; CI
  runs `cargo clippy` and the full test suite.
- `PATHWARD_ENCRYPTION_KEY` must be stable in production or CA keys (and thus cluster state) become
  unreadable after restart — an ephemeral key is generated with a loud warning if unset.
- Wildcard DNS (`*.cluster.example.com → proxy-ip`) is required for app subdomains; SCIM bearer tokens
  are long-lived and must be kept in a secret manager.
- Out of MVP scope (flagged, phased later): the SPIFFE Workload API, SAML and GitHub SSO connectors,
  BPF-enhanced session recording, trusted clusters, access lists, and WebAuthn attestation verification;
  any deferred capability implemented later must conform to the interfaces and key layouts described in
  `architecture.md`.
- Known limitations carried over from pathward: WebAuthn attestation is not verified; SSH/Kube are not
  browser-accessible (HTTP apps only).
- The `CertAuthority` resource kind intentionally lacks the `ResourceKind` prefix — a deliberate,
  acknowledged inconsistency preserved from the source platform, not a bug to fix.

## Rationale

- `LazyConfigAcceptor` for per-connection ALPN TLS policy is the idiomatic rustls equivalent of Go's
  `GetConfigForClient`: it inspects the ClientHello ALPN list before choosing a `ServerConfig`, avoiding
  a second listener and a second firewall rule. It is the single highest-risk mechanism and was
  prototyped first.
- The reverse tunnel is implemented as an SSH transport (`russh`) carried inside the relay's outbound TLS
  connection, with SSH channels as the multiplexing primitive, per user decision: TLS mTLS authenticates
  the relay's cluster identity while SSH supplies mature multiplexing, flow control, and keepalive for
  free. Inner SSH auth is `none` since the TLS cert is the trust boundary. This was chosen over a
  hand-rolled binary mux or `yamux` for robustness, accepting a second handshake (TLS then SSH) as the
  trade-off.
- The tunnel-mux `russh` component and the SSH access service are kept as two separate components sharing
  only the crate, not connection-handling state, because they are different concerns and coupling their
  lifecycles would be unsafe.
- `axum`/`hyper` is used for the Auth Service (plain HTTP, no TLS of its own — the Proxy fronts it) and
  for the Proxy's web UI, because axum gives ergonomic extractors for cert/role gating.
- `ArcSwap` is used for the auth-client CA (and JWKS cache) because it gives lock-free hot-path reads and
  the one-time CA upgrade after bootstrap is a single atomic swap.
- `rcgen` + `x509-parser` are used for custom-OID certs because the design needs to emit and read the
  `1.3.9999.1.x` extensions and the `RouteToApp` extension, and this was verified feasible.
- `tokio::sync::watch` is used to share the connector's rotating bot credentials across per-app tasks so
  each task always reads the latest cert post-renewal without locks.
- `sqlx` is used for the sqlite and pg backends so there is one query layer; pg `LISTEN/NOTIFY` and
  DynamoDB Streams give real watchers rather than polling.
- A custom WebAuthn verifier is used if `webauthn-rs` doesn't fit, because the pathward model is
  admin-registered, assertion-only, with sign-count + rpIdHash/origin checks — narrower than what most
  WebAuthn crates assume (self-enrollment + attestation).
- The Auth API speaks plain HTTP *inside* the proxy's `pathward-auth` ALPN tunnel (rather than its own
  TLS) so a combined `auth,proxy` single binary deployment and a split deployment behave identically; the
  HTTP interface is kept as the contract and only optionally short-circuited in-process when co-located.
- The `bot` role allows only `cert_authority/read` by design (least privilege); all elevated app access
  flows through per-token impersonation roles validated at issuance time, never a blanket `app/read`.
- `ImpersonateRoles` are server-side authority via the bot record (not the cert), so a forged or tampered
  cert can never exceed the record's `permitted_roles`, and impersonated certs are non-renewable with no
  `bot_name` extension to prevent recursive impersonation.
- TTL is silently capped (HTTP 200 with the capped value), not rejected with an error, so callers may
  always request more than the cap without their request failing — the server enforces the maximum
  transparently.
- Single-use join tokens are persisted (not just held in memory) and consumed via an atomic backend
  `create`, so consumption survives restarts and a double-spend race is structurally prevented.
- Web-session validation is two-step (local JWT verify, then backend record re-check) because a JWT alone
  cannot reflect server-side revocation; the backend lookup is authoritative and the JWT is only a cheap
  pre-filter.
- The session cookie uses `SameSite=Lax`, not `Strict`, because `Strict` would drop the cookie on the
  cross-site redirect back from an external IdP during OIDC login.
- The login token is deleted on the first fulfilled read (not just after its 5-minute TTL) to minimize
  the window during which the issued private key material is exposed; the TTL is only a backstop.

## Alternatives

For the per-connection ALPN TLS policy, two implementation options were weighed: peeking the raw
ClientHello TLS record and parsing the ALPN extension manually before constructing the `ServerConfig`
(buffering and re-feeding the bytes to the chosen acceptor), versus using `rustls::server::Acceptor`
(`LazyConfigAcceptor`), which surfaces the parsed `ClientHello` (including ALPN) and lets the caller
select the `ServerConfig` for that connection natively. `LazyConfigAcceptor` was adopted as the
idiomatic rustls equivalent of Go's `GetConfigForClient`, with manual ClientHello peek/buffered re-feed
reserved as a fallback if it proves insufficient.

For the reverse tunnel transport, a hand-rolled binary mux or a generic stream multiplexer (`yamux`) was
considered as an alternative to running an SSH transport (`russh`) inside the relay's TLS connection;
the SSH-over-TLS approach was chosen for its mature multiplexing, flow control, and keepalive, accepting
the cost of a second (SSH) handshake layered on top of TLS. A future, stronger alternative for carrying
the caller's app identity into a tunnel channel is a "TLS re-wrap" (rather than the chosen in-band
channel-open DER payload), noted as more complex and deferred.

For WebAuthn verification, `webauthn-rs` is the default option to evaluate first; a focused custom
verifier (`ring` + `ciborium` COSE decode) is the fallback alternative if the crate's self-enrollment and
attestation model does not fit pathward's narrower admin-registered, assertion-only flow.

## Accessibility

TODO

## Style Guidance

TODO

## Open Questions

The following are flagged in the source as high-risk areas to decide during design/implementation
(not yet finally resolved):

- **Per-connection ALPN TLS policy.** `LazyConfigAcceptor` is the chosen approach, but it is the
  highest-risk mechanism (rustls API differs from Go's `GetConfigForClient`) and needs a week-1 spike;
  fallback is a manual ClientHello peek + buffered re-feed if `LazyConfigAcceptor` proves insufficient.
- **Reverse SSH tunnel over TLS — exact wire details.** The high-level transport decision (SSH inside
  TLS, SSH channels as mux) is decided, but the design must still pin down which peer is the SSH server
  (relay is the connection initiator), how inner SSH auth binds to the already-verified TLS cert (likely
  `none`/echo), the channel-open type and route-payload framing (length-prefixed app-cert DER), and
  keepalive/reconnect tuning. No Go wire compatibility is required (clean-room Rust relay + proxy).
- **Custom X.509 OID extensions.** Need to confirm `rcgen` can emit and `x509-parser` can read all four
  custom OIDs (traits, pinned_ip, bot_name, renewable) plus the `RouteToApp` extension; mitigated by
  round-trip unit tests written first.
- **Backend watcher semantics.** Postgres `LISTEN/NOTIFY` reconnect behavior, DynamoDB Streams shard
  iteration, and TTL precision need to be pinned by the conformance suite; running pg/dynamo in CI has an
  operational cost to weigh.
- **WebAuthn library choice.** Whether `webauthn-rs` fits pathward's narrower admin-registered,
  assertion-only, sign-count-checked model, or whether a focused custom verifier is required — to be
  evaluated in design.
- **Combined `auth,proxy` binary in-process path.** Whether/how to short-circuit to an in-process
  `Arc<AuthHandler>` when co-located, while keeping the HTTP interface as the canonical contract for both
  deployment modes.
- **SPIFFE Workload API.** Noted as a future/optional capability (gRPC Workload API on a Unix socket:
  `FetchX509SVID`, `FetchJWTSVID`, `FetchX509Bundles`) — out of MVP scope, design only reserves the
  interfaces.

## Related Requirements

- OKF-WRJ7BBR19ECH
