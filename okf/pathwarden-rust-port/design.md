---
type: "Concept"
title: "Design Document — Pathwarden (Rust Port of Pathward)"
description: "[[file:architecture.md]] [[file:requirements.md]] Pathwarden is a Rust workspace implementing the pathward identity platform at full behavioral parity with pathward's final state. "
resource: "pathwarden-rust-port/design.md"
tags:
  - "pathwarden"
  - "rust"
  - "port"
  - "design"
  - "document"
  - "pathward"
timestamp: "2026-06-30T22:30:32Z"
---
# Design Document — Pathwarden (Rust Port of Pathward)

> [!summary]
> custom OIDs, rotation dual-trust, TTL caps), rbac (deny precedence, trait interpolation, default roles), join (ordered checks, single-use atomicity, restart restore, rate-limit window), identity...

#[[file:architecture.md]]
#[[file:requirements.md]]

## 1. Overview

Pathwarden is a Rust workspace implementing the pathward identity platform at full behavioral parity
with pathward's final state. It is a high-concurrency `tokio` application: one task per
connection/channel/session, no shared mutable state between services, all state in a pluggable
key-value backend. The design preserves pathward's **deep-module** discipline — every subsystem is a
crate exposing a narrow trait, and callers depend only on that trait.

This document specifies the crate topology, the trait surface of each module, the concrete data models
(`serde` structs), the wire/protocol mechanics (single-port ALPN ingress, reverse SSH tunnel over TLS),
the error taxonomy, and the testing strategy. It maps every requirement (R1–R24) to a component and
calls out the highest-risk areas with mitigations.

**Mandated stack:** `tokio`, `rustls`/`tokio-rustls`, `russh`, `ring`, `jsonwebtoken`, `reqwest`,
`openidconnect`, `serde`. **Contract:** no `.unwrap()`/`.expect()`; `cargo clippy` clean after every
edit; deny `clippy::unwrap_used`, `clippy::expect_used`, `clippy::panic` at every crate root.

---

## 2. Architecture

### 2.1 Workspace topology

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
`crates/*` traits only; `crates/*` never depend on `services/*`; no crate imports another crate's
private submodules. Backend adapters depend only on the `backend` trait crate.

### 2.2 System topology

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

### 2.3 Single-port ALPN ingress (R1) — the linchpin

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

Startup guard (R1.6): if `tunnel_cfg`'s CA pool would be empty, `Proxy::start` returns
`Err(ConfigError::EmptyClusterCA)` — never serve unverified mTLS. Proxy self-provisions its server cert
by joining as role `proxy` when no cert file is configured (R1.7), persisting to `data_dir`, with a
renewal task checking `<1h` to expiry.

### 2.4 Reverse SSH tunnel over TLS (R10)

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
**client** (connection initiator); Proxy is the SSH **server** that opens channels toward the relay
using `russh`'s server-initiated `channel_open_session`/direct-tcpip. Each channel → one `tokio` task
bridging channel data ↔ upstream socket with `tokio::select!` on a `CancellationToken`.

> This `russh` usage (tunnel transport/mux) is a **separate component** from the SSH **access** service
> (§3.7), which is a `russh` server doing real exec/shell/pty/sftp. They share the crate, not state.

### 2.5 Auth API transport boundary (R2, R20.5)

Non-proxy callers use `authclient::Client` → dial `proxy_addr` ALPN `pathward-auth` → plain HTTP over
TLS → Proxy `handle_auth_conn` TCP-proxies to Auth `:3025`. The Auth Service is a plain `axum`/`hyper`
HTTP/JSON server (no TLS of its own). For a combined `auth,proxy` binary, the Proxy's own calls use
`DirectAuthClient` straight to `auth_addr` with a Bearer proxy-cert (it cannot tunnel through itself);
optionally short-circuit to an in-process `Arc<AuthHandler>` when co-located (design keeps the HTTP
interface as the contract so both deploy modes behave identically).

---

## 3. Components and Interfaces

All traits are `#[async_trait]` and `Send + Sync`. Method signatures below are the contract; concrete
types live in each crate. `Result<T>` = `Result<T, errs::Error>` unless noted.

### 3.1 `errs` (R23)

```rust
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("not found: {0}")]            NotFound(String),
    #[error("access denied: {0}")]        AccessDenied(String),
    #[error("bad parameter: {0}")]        BadParameter(String),
    #[error("already exists: {0}")]       AlreadyExists(String),
    #[error("unavailable: {0}")]          Unavailable(String),
    #[error("unauthenticated: {0}")]      Unauthenticated(String),
    #[error("internal: {0}")]             Internal(String),
}
impl Error { pub fn http_status(&self) -> http::StatusCode { /* 404/403/400/409/503/401/500 */ } }
pub type Result<T> = std::result::Result<T, Error>;
```
Fail-closed rule: backend/lock/RBAC failures map to `Unavailable` (503) or `AccessDenied` (403), never a
permissive default. No `From<_>` impl silently downgrades a security check.

### 3.2 `backend` (R18)

```rust
pub struct Item { pub key: String, pub value: Vec<u8>, pub revision: String, pub expires: Option<SystemTime> }
pub enum Event { Put(Item), Delete { key: String } }

#[async_trait] pub trait Backend: Send + Sync {
    async fn create(&self, item: Item) -> Result<Item>;          // atomic; AlreadyExists if key present
    async fn put(&self, item: Item) -> Result<Item>;
    async fn get(&self, key: &str) -> Result<Item>;              // NotFound if absent
    async fn delete(&self, key: &str) -> Result<()>;
    async fn delete_range(&self, start: &str, end: &str) -> Result<()>;
    async fn get_range(&self, start: &str, end: &str, limit: usize) -> Result<Vec<Item>>;
    async fn compare_and_swap(&self, expected: Item, replace: Item) -> Result<Item>;
    async fn watch(&self, prefix: &str) -> Result<Box<dyn Watcher>>;
    async fn close(&self) -> Result<()>;
}
#[async_trait] pub trait Watcher: Send {
    async fn next(&mut self) -> Option<Event>;   // None when closed
}
```
Adapters: `memory` (`BTreeMap` + `tokio::sync::broadcast`), `sqlite`/`pg` (`sqlx`; pg watcher =
`LISTEN/NOTIFY`→broadcast), `dynamo` (`aws-sdk-dynamodb` + `dynamodbstreams`, fallback fanout + warn).
TTL: native where available, else a sweep task. All adapters run `backendtest::run_conformance(backend)`
(R18.3).

### 3.3 `ca` + `identity` (R3, R4, R6)

```rust
pub enum CaType { Ssh, Tls, Jwt }
pub struct TlsCertReq { pub username: String, pub roles: Vec<String>, pub traits: Traits,
    pub cluster: String, pub ttl: Duration, pub renewable: bool, pub bot_name: Option<String>,
    pub pinned_ip: Option<IpAddr>, pub route_to_app: Option<RouteToApp> }
pub struct RouteToApp { pub name: String, pub session_id: String, pub target_port: u16, pub cluster: String }

#[async_trait] pub trait Issuer: Send + Sync {
    async fn issue_tls(&self, req: TlsCertReq) -> Result<CertPair>;           // PEM cert+key
    async fn issue_ssh_user(&self, req: SshUserReq) -> Result<Vec<u8>>;       // Ed25519 cert
    async fn issue_ssh_host(&self, req: SshHostReq) -> Result<Vec<u8>>;
    async fn issue_jwt_app(&self, req: JwtAppReq) -> Result<(String, SystemTime)>; // (token, exp)
    async fn ca_certs(&self, t: CaType) -> Result<Vec<Vec<u8>>>;              // all active (rotation)
    async fn rotate(&self, t: CaType) -> Result<()>;
}
```
- TLS via `rcgen` (issue) / `x509-parser` (parse). Custom OIDs: `1.3.9999.1.1` traits (JSON),
  `.1.2` pinned_ip, `.1.3` bot_name, `.1.4` renewable; roles in `Subject.Organization`, cluster in
  `Subject.StreetAddress`, username in CN. RouteToApp in its own extension.
- Signing keys via `ring`: TLS/JWT = ECDSA P-256, SSH = Ed25519. CA private keys sealed with
  `ring::aead` AES-256-GCM under a key derived from `PATHWARD_ENCRYPTION_KEY` (HKDF); ephemeral + warn
  if unset (R3.2).
- Rotation: CA records hold `{active: [key…], next_expiry}`; `ca_certs` returns all; verifiers accept
  any (R3.4).
- `identity` crate owns `Identity { username, roles, traits }`, `cap_ttl(requested, max, default)`
  (R6.2–3), and `extract_client_cert(headers) -> Result<ParsedCert>` from `Authorization: Bearer
  <base64(DER)>` (R6.1) — identity always from cert, never body (R4.4).

### 3.4 `rbac` (R4)

```rust
pub enum ResourceKind { Node, App, KubeCluster, Role, User, Token, Lock, AccessRequest, CertAuthority }
pub enum Action { Read, Write, Ssh, Exec, /* … */ }
pub struct Rule { pub resources: Vec<ResourceKind>, pub actions: Vec<Action>, pub labels: LabelSelector }
pub struct Role { pub name: String, pub allow: Vec<Rule>, pub deny: Vec<Rule> }

pub trait Checker: Send + Sync {
    fn check_access(&self, id: &Identity, kind: ResourceKind, action: Action, labels: &Labels) -> Result<()>;
    fn check_login(&self, id: &Identity, node: &Node, login: &str) -> Result<()>;
    fn check_kube_access(&self, id: &Identity, c: &KubeCluster, groups: &[String]) -> Result<()>;
    fn check_app_access(&self, id: &Identity, app: &App) -> Result<()>;
    fn filter_resources<'a, T: Labeled>(&self, id: &Identity, rs: &'a [T]) -> Vec<&'a T>;
}
```
Deny precedence; label selectors interpolate traits (`{{internal.logins}}`, `{{external.*}}`). Default
built-in roles assembled in `pathward-server`: `bot` → `cert_authority/read`; `app|proxy|node` → none;
operator roles appended (R4.6). Denials emit `access.denied` via the injected `audit::Log` (R4.5).

### 3.5 `join` + `locks` (R5, R6)

```rust
pub struct AllowedToken { pub value_hash: String /*bcrypt*/, pub roles: Vec<String>,
    pub impersonate_roles: Vec<String>, pub single_use: bool, pub expires_at: Option<SystemTime>,
    pub allowed_node_names: Vec<String>, pub allowed_bot_names: Vec<String> }

#[async_trait] pub trait Validator: Send + Sync {
    async fn validate(&self, ctx: JoinCtx) -> Result<Granted>;   // ordered checks, see below
}
pub struct RateLimiter { /* per-IP, window=60s, max=10, 0=disabled */ }
```
Validation order (R5.1–2): expiry → **always-run bcrypt** → node-name allowlist → bot-name allowlist →
single-use check `/join_tokens/used/<hex(sha256(value))>` → atomic `create` consume → mark in-memory.
Startup scan restores consumed set (R5.3). `RateLimiter::check(ip)` before validate; 429 on exceed;
failure→`record_failure`, success→reset (R5.4).

```rust
#[async_trait] pub trait LockStore: Send + Sync {
    async fn check(&self, principal: &str) -> Result<()>;        // Ok if unlocked; AccessDenied if locked; Unavailable→503
    async fn create(&self, lock: Lock) -> Result<()>;            // then websession.revoke_all(user)
    async fn delete(&self, target: &str) -> Result<()>;
    async fn watch(&self, principal: &str) -> Result<Box<dyn Watcher>>;  // for live session kill (R13.4)
}
```
`check` is called on every issuance endpoint and before password validation (R5.5–6, R6).

### 3.6 `authclient` (R2)

```rust
pub struct Client { proxy_addr: String, tls_cert: Option<CertifiedKey>, ca: ArcSwap<Option<RootCertStore>> }
impl Client {
    pub fn new(proxy_addr: &str, cert: Option<CertifiedKey>, ca_pem: Option<&[u8]>) -> Result<Self>;
    pub async fn do_req(&self, method: Method, path: &str, body: &[u8]) -> Result<Response>;
    pub async fn do_with_headers(&self, m: Method, p: &str, b: &[u8], h: HeaderMap) -> Result<Response>;
    pub fn set_ca(&self, ca_pem: &[u8]) -> Result<()>;   // ArcSwap upgrade after bootstrap
}
```
Each call dials ALPN `pathward-auth` via `tokio-rustls`. Bootstrap (R2.2–3): `ca=None` →
`dangerous().with_custom_certificate_verifier(NoVerify)` for the *first* CA fetch only; `set_ca` swaps in
a real `RootCertStore` + cluster-CA verifier. SSH/Kube fetch CA before any authed call (R2.5). App
re-news the client with `(relay_cert, ca)` after join (R2.4).

### 3.7 `tunnel` + `sshproto` (R10, R11)

```rust
// Reverse SSH tunnel over TLS (R10) — proxy side
pub struct RelayPool { tunnels: DashMap<RelayId, TunnelHandle> }
impl RelayPool {
    pub fn register(&self, id: RelayId, h: TunnelHandle, resources: Vec<ResourceAdvert>);
    pub async fn open(&self, id: &RelayId, route: RouteToApp, cert_der: &[u8]) -> Result<TunnelChannel>;
}
#[async_trait] pub trait TunnelServer { async fn serve(&self, tls: TlsStream<TcpStream>, peer: PinnedRelay) -> Result<()>; }
#[async_trait] pub trait TunnelClient {   // relay side
    async fn connect(&self, proxy_addr: &str, relay_cert: &CertifiedKey, ca: &RootCertStore) -> Result<()>;
    async fn serve_channels(&self, handler: impl ChannelHandler) -> Result<()>;
}
```
Proxy = `russh::server` over the `TlsStream`; opens channels carrying `cert_der` as channel-open payload.
Relay = `russh::client`; `ChannelHandler` verifies the cert vs cluster CA (R10.4), dials upstream, bridges.
Reconnect loop: backoff 1s→60s ±10% jitter, emits `tunnel.reconnect` (R10.6). Inventory presence +
heartbeat at TTL/2 (R10.7).

`sshproto` (R11): the **access** SSH server (node `:3022` + proxy `pathward-proxy-ssh` handler). Uses
`russh::server::Handler`: `auth_publickey` verifies the user SSH cert against cached CA keys (signature,
expiry, `ValidPrincipals` contains login, optional IP-pin vs source addr → reject pre-channel on
mismatch R11.3); channels handle `exec`/`shell`/`pty-req`/`window-change`/`subsystem(sftp)`/agent-fwd
via `pty-process`; `CancellationToken` from lock-watch/expiry kills the child (R11.5); host cert from
`issue_ssh_host`, auto-renewed; CA fetched before serving, refused until loaded (R11.1).

### 3.8 `inventory` + `session` (R10, R11, R13)

```rust
pub struct Resource { pub kind: ResourceKind, pub name: String, pub labels: Labels, pub addr: String,
    pub app_spec: Option<AppSpec>, pub expires: SystemTime }
#[async_trait] pub trait Registry: Send + Sync {
    async fn register(&self, r: Resource, ttl: Duration) -> Result<()>;
    async fn deregister(&self, kind: ResourceKind, name: &str) -> Result<()>;
    async fn list(&self, kind: ResourceKind) -> Result<Vec<Resource>>;
    async fn watch(&self, filter: Filter) -> Result<Box<dyn Watcher>>;   // sync-created at construction
}
#[async_trait] pub trait Recorder: Send + Sync {
    async fn write(&self, session_id: &str, chunk: &[u8]) -> Result<()>;
    async fn close(&self, session_id: &str) -> Result<()>;
}
```

### 3.9 `websession`, `webauthn`, `sso` (R14, R15, R16)

```rust
#[async_trait] pub trait SessionManager: Send + Sync {     // R14
    async fn issue(&self, u: &str, roles: Vec<String>, tr: Traits, ttl: Duration, conn: &str) -> Result<(String, Session)>;
    async fn validate(&self, token: &str) -> Result<ValidateResult>;   // JWT verify; auto-renew last 25% TTL
    async fn renew(&self, id: &str) -> Result<(String, Session)>;
    async fn revoke(&self, id: &str) -> Result<()>;
    async fn revoke_all(&self, username: &str) -> Result<()>;
    async fn get_by_id(&self, id: &str) -> Result<Session>;
}
#[async_trait] pub trait WebauthnManager: Send + Sync {    // R15
    async fn store(&self, u: &str, c: Credential) -> Result<()>;        // admin
    async fn list(&self, u: &str) -> Result<Vec<Credential>>;          // admin
    async fn credential_ids(&self, u: &str) -> Result<Vec<CredId>>;    // proxy: ids+names only
    async fn delete(&self, u: &str, id: &str) -> Result<()>;
    async fn has_credentials(&self, u: &str) -> Result<bool>;
    async fn new_challenge(&self, u: &str) -> Result<Challenge>;       // 2m TTL
    async fn verify(&self, u: &str, resp: AssertionResponse) -> Result<()>; // rpIdHash/origin/challenge/sig/signcount
}
```
`websession`: JWT = `jsonwebtoken` ES256 (cluster JWT CA); claims `sub,jti,iss,aud="web",iat,exp,roles,traits`;
record `/web_sessions/<id>` TTL=exp; `validate` = local verify **then** backend re-check (R14.2). Cookie
`pathward_session; HttpOnly; Secure; SameSite=Lax; Domain=.<root>; Path=/` (R14.4).
`webauthn`: `ring` ECDSA/RSA verify, `ciborium` COSE decode; rpIdHash = SHA-256(bare hostname, port
stripped), origin = `https://<hostname>`, strict sign-count increase, delete challenge on success
(R15.3). Evaluate `webauthn-rs`; if its self-enroll/attestation model doesn't fit the admin-registered
assertion-only flow, use the focused custom verifier above.
`sso` (R16): `openidconnect` + `reqwest` for discovery/JWKS (cached, background refresh, backoff);
authorization-code only; state via auth backend `/sso/state/<id>` single-use; `claims_to_roles` ordered
rules, union, `"*"`=any-non-empty, fallback raw `groups`; all string claims → traits.

### 3.10 Services

- **Auth** (`axum`): routes per §architecture.md §16; each handler extracts cert identity, checks role
  (`proxy`/`admin`/`bot`/none), `lock_store.check`, caps TTL, emits audit. Owns `Issuer`, `Validator`,
  `RateLimiter`, `LockStore`, `Registry`, `SessionManager`, `WebauthnManager`, sso, scim, `Backend`.
- **Proxy**: `LazyConfigAcceptor` ingress (§2.3) → `mux` router → {`handle_auth_conn` TCP-proxy,
  `RelayPool` for proxy-ssh/kube/app, `webui` for h2/http1}. Holds `DirectAuthClient` + `ProxyCertB64`.
- **SSH/Kube/App relays**: `authclient` at `proxy_addr`, CA-bootstrap, join (app), inventory
  register+heartbeat, `tunnel::Client` reverse SSH tunnel, per-protocol handlers (R11/R12/R13). App
  service: RBAC before dial, TCP pipe (multi-port `tcp_ports`) vs HTTP reverse-proxy with JWT injection
  + rewrites, `SessionTracker`, per-session lock-watch, pre-auth per-IP + post-auth per-user limiters.
- **Debug**: `axum` on localhost — `/metrics` (`metrics-exporter-prometheus`), `/healthz`,
  `PUT /log-level` (`tracing` reload handle) (R21.3).
- **Supervisor** (R20): `Service { fn name(&self)->&str; async fn start(self, ct: CancellationToken)->Result<()> }`;
  `join_all` start; SIGINT/SIGTERM or any error → cancel token, await ≤30s.

### 3.11 Binaries

`pathward-server` wires config→services→supervisor (default roles incl. `bot`). `pathwardctl`
(get/create/delete/apply, lock, audit, `webauthn add|ls|rm`, `ca rotate`). `pathward` (login [--browser
R17], ssh, kube, app, ls; creds in `~/.pathward/keys/<cluster>/`). `connector` (R7–R9): join→bots/<name>
→impersonate→app certs→write→reverse tunnel; renewal loop 30m; multi-app per-task certs via
`tokio::sync::watch` for rotating bot creds; `resilient_app_sessions` toggles fail-fast vs per-app
backoff.

---

## 4. Data Models

All `#[derive(Serialize, Deserialize)]`; configs add `#[serde(deny_unknown_fields)]` (R20.3). Backend
values are JSON; cert material PEM; Bearer header base64(DER). Key layout per architecture.md §15.

```rust
struct Session { id:String, username:String, roles:Vec<String>, traits:Traits,
    issued_at:SystemTime, expires_at:SystemTime, renewed_at:Option<SystemTime>, connector_id:String }
struct BotRecord { name:String, permitted_roles:Vec<String>, last_join_time:SystemTime }
struct Credential { id:String /*b64url*/, public_key:Vec<u8> /*COSE*/, aaguid:Vec<u8>,
    sign_count:u32, name:String, created_at:SystemTime }
struct Challenge { id:String, challenge:Vec<u8>, username:String, expires_at:SystemTime }
struct LoginToken { id:String, status:LoginStatus, cert_pem:Option<String>, key_pem:Option<String>,
    ca_cert_pem:Option<String>, expires_at:SystemTime }
struct SsoState { state_id:String, connector_id:String, login_token:Option<String> }
struct AppSpec { tcp_ports:Vec<TcpPort>, public_addr:Option<String>, insecure_skip_verify:bool, rewrite:Rewrite }
struct TcpPort { port:u16, end_port:u16 }   // end_port=0 → single
struct AuditEvent { #[serde(rename="type")] kind:String, time:SystemTime, /* typed fields per event */ }
```

Config root (R20): `version, cluster_name, auth{listen_addr, backend{type,…}, tokens[], roles[],
audit_log{}, cert_ttl, max_join_attempts_per_ip, *_cert_ttl caps}, proxy{listen_addr, public_addr,
auth_addr, join_token, data_dir}, sso{oidc[]}, ssh{proxy_addr,labels}, kube{proxy_addr,role_kube_groups},
app{proxy_addr,join_token,data_dir,apps[]}, connector{proxy_addr,destination_dir,services[],renew_interval,
resilient_app_sessions}, debug{listen_addr}`. Only `proxy` has `auth_addr` (R20.4 — a `#[serde(deny_unknown_fields)]`
on non-proxy config structs rejects it).

---

## 5. Error Handling (R23)

- **No panics.** `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]` at each crate root;
  CI runs `cargo clippy --workspace --all-targets -- -D warnings`. Fallible ops return `errs::Result`
  and propagate with `?`. Lock poisoning handled via `parking_lot` (no poison) or explicit match.
- **Status mapping** (R23.3): `Error::http_status()` per §3.1; gRPC/SPIFFE (future) reuse the same enum.
- **Fail closed** (NFR-2): backend/lock/RBAC/CA errors → `Unavailable`(503) or `AccessDenied`(403). The
  single-port guard (R1.6), unverified-proxy-cert guard (R2.5), connector app-cert hard-fail (R7/R8),
  and "lock store down → 503" all encode fail-closed.
- **Audit on security events**: 401/403/join-fail/lock paths emit `auth.failure`/`access.denied`/
  `bot.join.failure` before returning (R5.7, R6.1, R21.1).
- **Backoff & supervision**: typed `Backoff{base,max,jitter}`; renewal/reconnect/JWKS use it. Connector
  fatal after 7 renewal failures (R7.5). Audit ring buffer drops → `audit.buffer_overflow` (R21.2).
- **Bootstrap unauthenticated path** is the *only* place verification is intentionally skipped, gated to
  the first CA fetch and isolated in `authclient` (documented `// SECURITY:` comment).

---

## 6. Testing Strategy

- **Unit tests** per crate: `ca` (encode→parse round-trip incl. custom OIDs, rotation dual-trust, TTL
  caps), `rbac` (deny precedence, trait interpolation, default roles), `join` (ordered checks,
  single-use atomicity, restart restore, rate-limit window), `identity` (cert extraction; body never
  trusted), `websession`/`webauthn`/`sso` (JWT verify, rpIdHash/origin/sign-count, claims_to_roles
  matrix), `errs` (status mapping).
- **Backend conformance** (R18.3): one `backendtest::run_conformance()` exercised by every adapter
  (CRUD, CAS, atomic `create` collision, range, watch ordering, TTL expiry). pg/dynamo gated behind
  `--features it` using `testcontainers` (Postgres) and DynamoDB-Local.
- **Protocol/integration** (`tokio::test`): single-port ALPN selection (tunnel→mTLS-required,
  others→optional; empty-CA startup error); reverse SSH tunnel end-to-end (relay dials, channel open
  with cert payload, relay rejects bad cert, multi-channel no HOL); auth-client CA bootstrap upgrade;
  connector lifecycle (join→impersonate→app→renew; non-renewable rejected; role change on renewal);
  impersonation guards (bot-only impersonate, app rejects bot/renewable); web-session two-step revoke;
  OIDC with a mock IdP (`wiremock`) JWKS; lock kills live app session.
- **E2E**: a `testcluster` harness boots `auth,proxy` + an app relay + connector in-process over
  loopback; a fake upstream HTTP/TCP server; asserts browser-login→app-access and `pathward ssh` paths.
  Port pathward's Kind/Docker scenarios later (parity check).
- **Security regression tests** encode every rationale-as-test: TTL silently capped (200, not error);
  WebAuthn RPID port-strip; login-token deleted on first fulfilled read; SSO state single-use replay
  rejected; `SameSite=Lax`; lock-before-password.
- **Lints/CI gate**: `cargo clippy -D warnings`, `cargo test --workspace`, `cargo deny` (license +
  no cross-layer deps), and a grep gate failing on any `.unwrap(`/`.expect(` outside `#[cfg(test)]`.

---

## 7. Key Design Decisions & Rationale (Rust-specific)

| Decision | Rationale |
|---|---|
| `LazyConfigAcceptor` for per-connection ALPN TLS policy | Idiomatic rustls equivalent of Go `GetConfigForClient`; inspects ClientHello ALPN before choosing `ServerConfig`. The one true linchpin — prototyped first. |
| Reverse **SSH-over-TLS** tunnel (`russh` inside `TlsStream`); SSH channels = mux | Per user decision; TLS mTLS authenticates the relay, SSH gives mature multiplexing/flow-control/keepalive. Inner SSH auth `none` since TLS cert is the trust boundary. |
| Two separate `russh` components (tunnel mux vs access service) | Different concerns; sharing connection state would couple unrelated lifecycles. |
| `axum`/`hyper` for Auth (plain HTTP) + Proxy web UI | Auth has no TLS of its own (proxy fronts it); axum gives ergonomic extractors for cert/role gating. |
| `ArcSwap` for the auth-client CA + JWKS cache | Lock-free hot-path reads; CA upgrade after bootstrap is a single swap. |
| `rcgen`+`x509-parser` for custom-OID certs | Need to emit and read `1.3.9999.1.x` and RouteToApp extensions; verified feasible in design. |
| `tokio::sync::watch` for connector rotating bot creds | Each per-app task always reads the latest cert post-renewal without locks. |
| `sqlx` for sqlite+pg, native streams for dynamo | One query layer; pg `LISTEN/NOTIFY` and dynamo Streams give real watchers (R18.4). |
| Custom WebAuthn verifier if `webauthn-rs` misfits | The model is admin-registered, assertion-only, sign-count + rpIdHash/origin — narrower than typical crates. |

---

## 8. Risks, Complexity & Operational Burden

- **🔴 Per-connection ALPN TLS policy.** Highest risk; rustls API differs from Go. *Mitigation:* spike
  `LazyConfigAcceptor` in week 1; fall back to manual ClientHello peek + buffered re-feed if needed.
- **🔴 Reverse SSH tunnel over TLS.** Nesting `russh` in `tokio-rustls` and using server-initiated
  channels for routing is non-trivial; `russh`'s server-opens-channel-to-client direction needs
  verification. *Mitigation:* isolated `tunnel` crate spike; define the channel-open type + payload
  framing early; keepalive tuning; document the `none`-auth trust model.
- **🟠 Custom X.509 OID extensions** with `rcgen`/`x509-parser` — confirm emit+parse of all four OIDs and
  RouteToApp; *mitigation:* round-trip unit tests first.
- **🟠 Backend watcher semantics** (pg LISTEN/NOTIFY reconnect, dynamo shard iteration, TTL precision) —
  conformance suite must pin ordering and expiry; operational cost of running pg/dynamo in CI.
- **🟠 WebAuthn COSE/sign-count correctness** — security-sensitive; custom verifier needs careful tests.
- **🟡 Combined `auth,proxy` binary** in-process vs HTTP path — keep HTTP as the contract; only optimize
  with an in-process short-circuit behind the same trait.
- **🟡 Scope/maintenance** — full parity is large (SCIM, OIDC, WebAuthn, 4 backends). Sequencing (M→S→N)
  keeps the dependency core landing first; deferred set (R24) is explicitly out until phased in.
- **Operational:** `PATHWARD_ENCRYPTION_KEY` must be stable (else state unreadable post-restart — warn
  loudly); wildcard DNS `*.cluster → proxy` required for app subdomains; SCIM bearer token long-lived
  (secret manager).

---

## 9. Requirements Coverage Map

| Req | Component(s) |
|---|---|
| R1 single-port ALPN | `mux`, `services/proxy` (§2.3) |
| R2 authclient + bootstrap | `authclient` (§3.6) |
| R3 CA + crypto | `ca`, `identity` (§3.3) |
| R4 RBAC | `rbac` (§3.4) |
| R5 join/tokens/locks | `join`, `locks` (§3.5) |
| R6 TTL caps + authed issuance | `ca`/`identity` + `services/auth` (§3.3, §3.10) |
| R7 connector lifecycle | `bins/connector` (§3.11) |
| R8 impersonation | `services/auth` + `BotRecord` (§3.10, §4) |
| R9 multi-app | `bins/connector` (§3.11) |
| R10 reverse SSH tunnel | `tunnel`, `services/proxy` RelayPool (§3.7, §2.4) |
| R11 SSH service | `sshproto`, `services/ssh` (§3.7) |
| R12 kube | `services/kube` (§3.10) |
| R13 app HTTP+TCP | `services/app`, `inventory`, `session` (§3.10) |
| R14 web sessions | `websession` (§3.9) |
| R15 webauthn | `webauthn` (§3.9) |
| R16 oidc | `sso` (§3.9) |
| R17 CLI browser login | `services/auth` login_tokens + `bins/pathward` (§3.10–11) |
| R18 backends | `backend` + adapters (§3.2) |
| R19 SCIM | `scim`, `services/auth` (§3.10) |
| R20 services/supervisor/config | `config`, `services/supervisor` (§3.10) |
| R21 audit/observability | `audit`, `services/debug` (§3.8, §3.10) |
| R22 CLIs | `bins/*` (§3.11) |
| R23 build/error contract | `errs` + workspace lints (§3.1, §5) |
| R24 deferred | flagged in §8; interfaces reserved |