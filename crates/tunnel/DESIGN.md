# pw-tunnel — Design

## Purpose

`pw-tunnel` implements pathwarden's reverse SSH tunnel carried inside an outer mTLS
byte stream. A relay (running inside a private network) opens one outbound mTLS
connection to the proxy; inside that single TLS stream both peers speak the SSH
transport (via `russh`). The relay is the SSH **server**, the proxy is the SSH
**client**, so the proxy opens channels *toward* the relay to deliver user and
connector requests into the private network. SSH channels are the
stream-multiplexing primitive: one tunnel carries many concurrent app/ssh/kube
connections. Inner SSH authentication is intentionally `none` — the outer TLS
mTLS handshake (terminated and verified in `services/proxy`) is the sole trust
boundary. The crate is deliberately ignorant of app protocols; it exposes trait
seams (`ChannelHandler`, and — for the app-relay case — `ChannelVerifier`,
`ChannelBridge`) so the relay binary plugs in per-channel handling, cert
verification, and upstream forwarding.

`ChannelHandler` is the generic per-channel seam: given a channel as a raw byte
stream, the consumer does whatever it needs (verify+bridge an app cert, serve an
in-VM SSH session, or speak a framed host-agent RPC). This lets the **one** tunnel
mechanism serve app relays, Pathways in-VM SSH access, and the host-agent control
plane. The original cert-routed app behavior is preserved verbatim as the provided
`CertRoutedHandler`, so `serve_relay` is now a thin, behavior-preserving wrapper
(all prior relay tests stay green) — these Pathways additions are strictly
additive and non-breaking.

## Public API

Re-exported from `lib.rs` (`pub use relay::{serve_relay, serve_relay_with,
CertRoutedHandler, ChannelBridge, ChannelHandler, ChannelVerifier, RelayConfig,
RwStream}`):

```rust
// lib.rs
pub fn generate_host_key() -> Result<russh::keys::PrivateKey>   // fresh Ed25519 inner SSH host key

pub struct ProxyHandler;                                        // proxy-side russh client handler
impl russh::client::Handler for ProxyHandler {                  // check_server_key -> Ok(true) (TLS already trusts)
    type Error = russh::Error;
}

pub async fn connect_proxy<R>(stream: R) -> Result<russh::client::Handle<ProxyHandler>>
where R: AsyncRead + AsyncWrite + Unpin + Send + 'static;       // run SSH client + authenticate_none("pathwarden")

/// How a registered relay was established, derived from its id's key prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]   // snake_case
pub enum RelayKind { ClusterNode, Pathway }
impl RelayKind {
    pub fn of(relay_id: &str) -> RelayKind;                      // "pathway/<id>" => Pathway, else ClusterNode
}

/// Read-only snapshot of one connected relay, for the admin console (no handle / no secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayInfo {
    pub id: String,
    pub kind: RelayKind,
    pub connected_at: std::time::SystemTime,
}

#[derive(Default)]
pub struct RelayPool { /* DashMap<String, RelayEntry { handle, connected_at }> */ }
impl RelayPool {
    pub fn new() -> Self;
    pub fn register(&self, relay_id: impl Into<String>, handle: Arc<russh::client::Handle<ProxyHandler>>);
    pub fn remove(&self, relay_id: &str);
    pub fn len(&self) -> usize;
    pub fn is_empty(&self) -> bool;
    pub fn any(&self) -> Option<String>;                         // some registered relay id (interim routing)
    pub fn list(&self) -> Vec<RelayInfo>;                        // sorted snapshot for the admin console (no handles)
    pub fn contains(&self, relay_id: &str) -> bool;              // is a tunnel registered under this key?
    pub async fn open(&self, relay_id: &str, cert_der: &[u8])    // open channel + write length-prefixed cert header
        -> Result<russh::Channel<russh::client::Msg>>;
    pub async fn open_raw(&self, relay_id: &str)                 // open channel with NO cert header (SSH-into-pathway / host RPC)
        -> Result<russh::Channel<russh::client::Msg>>;
}

// relay.rs
pub trait RwStream: AsyncRead + AsyncWrite + Send + Unpin {}    // blanket-impl'd for any such T
impl<T: AsyncRead + AsyncWrite + Send + Unpin> RwStream for T {}

#[async_trait]
pub trait ChannelVerifier: Send + Sync {
    async fn verify(&self, cert_der: &[u8]) -> Result<RouteToApp>;
}
#[async_trait]
pub trait ChannelBridge: Send + Sync {
    async fn bridge(&self, stream: Box<dyn RwStream>, route: RouteToApp) -> Result<()>;
}

// Generic per-channel handler seam: do anything with the channel's raw byte stream.
#[async_trait]
pub trait ChannelHandler: Send + Sync {
    async fn handle(&self, stream: Box<dyn RwStream>) -> Result<()>;
}

pub struct RelayConfig {
    pub verifier: Arc<dyn ChannelVerifier>,
    pub bridge:   Arc<dyn ChannelBridge>,
}

// Provided ChannelHandler that preserves the original app-relay behavior:
// read cert header -> verify -> bridge.
pub struct CertRoutedHandler { /* verifier: Arc<dyn ChannelVerifier>, bridge: Arc<dyn ChannelBridge> */ }
impl CertRoutedHandler {
    pub fn new(verifier: Arc<dyn ChannelVerifier>, bridge: Arc<dyn ChannelBridge>) -> Self;
}
impl ChannelHandler for CertRoutedHandler { /* read header, verify, bridge */ }

// Generic entry point: dispatch every channel to `handler`.
pub async fn serve_relay_with<R>(stream: R, host_key: russh::keys::PrivateKey, handler: Arc<dyn ChannelHandler>) -> Result<()>
where R: AsyncRead + AsyncWrite + Unpin + Send + 'static;

// Thin, behavior-preserving wrapper: builds a CertRoutedHandler over serve_relay_with.
pub async fn serve_relay<R>(stream: R, host_key: russh::keys::PrivateKey, cfg: Arc<RelayConfig>) -> Result<()>
where R: AsyncRead + AsyncWrite + Unpin + Send + 'static;
```

> The internal SSH server handler is now `StreamRelayHandler { handler: Arc<dyn
> ChannelHandler> }` (generic over the per-channel handler); the former
> `RelayHandler` is subsumed by `CertRoutedHandler` + `StreamRelayHandler`.

The shared forwarded-certificate limit is 16 KiB DER, including the leaf's signature.
Crate lints: `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]`
and `#![forbid(unsafe_code)]`.

## Architecture & Implementation

### Two halves of one SSH transport

The crate is split by role across the single TLS stream:

- **Proxy side (SSH client)** — `lib.rs`. `connect_proxy` builds a default
  `russh::client::Config`, calls `russh::client::connect_stream(config, stream,
  ProxyHandler)`, then `handle.authenticate_none("pathwarden")`. The username
  string is cosmetic; `none` auth always succeeds on the relay side. If
  `authenticate_none` returns `false` it maps to `Error::access_denied`. The
  returned `russh::client::Handle<ProxyHandler>` is what the proxy later uses to
  open channels. `ProxyHandler::check_server_key` returns `Ok(true)`
  unconditionally — the inner SSH host key is *not* pinned because the outer mTLS
  already authenticated the relay.

- **Relay side (SSH server)** — `relay.rs`. The generic entry point
  `serve_relay_with(stream, host_key, handler)` constructs a
  `russh::server::Config { keys: vec![host_key], ..Default::default() }`, calls
  `russh::server::run_stream(Arc::new(config), stream,
  StreamRelayHandler::new(handler))`, and then awaits the returned running session
  to completion. Errors at start and during the session map to
  `Error::unavailable`. `serve_relay(stream, host_key, cfg)` is now a **thin
  wrapper**: it builds `Arc::new(CertRoutedHandler::new(cfg.verifier.clone(),
  cfg.bridge.clone()))` and delegates to `serve_relay_with`. The original
  read-cert-header → verify → bridge logic moved verbatim into
  `CertRoutedHandler::handle`, so existing app relays behave identically (this is
  an additive, non-breaking refactor — all prior relay tests stay green).

### RelayPool (proxy-side tunnel registry)

`RelayPool` wraps a `dashmap::DashMap<String, RelayEntry>` keyed by `relay_id` —
for app relays the relay certificate's CN, conventionally `cluster/node` (set by
the proxy's `register_tunnel`, which parses the CN from the relay's mTLS client
cert). A `RelayEntry` holds the live `Arc<russh::client::Handle<ProxyHandler>>`
**plus a `connected_at: SystemTime`** stamped at `register` time. Pathways in-VM
tunnels are keyed alongside relay CNs under `pathway/<id>` (the proxy keys them
from the in-VM agent's delegated cert route; see `services/proxy`), so one pool
serves both relays and pathways without key collision. Concurrency notes:

- `register` / `remove` are direct map ops; `register` records `connected_at =
  SystemTime::now()`.
- `any()` returns *some* registered relay id (`self.relays.iter().next()`),
  cloning the key. This is interim single-relay routing; the doc comment notes
  real routing will map an app name to the relay advertising it.
- `list()` snapshots every connected relay as a `Vec<RelayInfo>` for the admin
  console (Requirement 3.1): each entry's id, `RelayKind::of(id)`, and
  `connected_at`, **sorted by id** for a stable listing. It exposes no handles or
  secrets. `RelayKind::of` classifies by key prefix — a `pathway/<id>` key is an
  in-VM Pathways tunnel (`Pathway`), anything else a cluster node's reverse tunnel
  (`ClusterNode`); a bare `pathway` without the slash is `ClusterNode`.
- `contains(relay_id)` is a direct `contains_key`. Pathways uses it to confirm an
  in-VM agent has registered its tunnel (e.g. before reporting a Pathway `Ready`,
  and in the proxy's pathway-routing path before attempting to open a channel).
- `open(relay_id, cert_der)` is the channel-opening hot path. It first
  range-checks `cert_der` (`!is_empty() && len <= MAX_CERT_LEN`) returning
  `Error::bad_parameter` otherwise. It then **clones the entry's `Arc` handle out
  of the DashMap guard before any `.await`** — the guard is `!Send`, so it must be
  dropped before crossing an await point. Missing relay → `Error::not_found`. It
  calls `handle.channel_open_session()` to get a fresh
  `russh::Channel<russh::client::Msg>`, builds the cert header (below), writes it
  via `channel.data(&header[..])`, and returns the channel for the caller to
  bridge.
- `open_raw(relay_id)` opens a channel with **no cert header** at all. It clones
  the handle out of the guard (same `!Send`-before-`.await` discipline; missing
  relay → `Error::not_found`) and returns the bare `channel_open_session()`
  channel. The host-agent control RPC still uses this low-level seam. User-facing
  app, Kubernetes, and pathway SSH sessions instead use certificate-header channels
  authenticated by `pw_identity::forwarded`, with `pw_session::forwarded` providing
  source admission, continuity, and joined stopped acknowledgements.

### Channel multiplexing

Each user/connector request becomes one SSH **channel** (session channel) on the
shared transport. Many channels coexist on one tunnel; `russh` handles framing
and flow-control. On the relay, every `channel_open_session` is handled
independently and its bridging runs in its own `tokio::spawn`, so channels are
fully concurrent and isolated (verified by the `two_channels_bridge_independently`
test).

### Cert-header framing

The first bytes on every channel are a length-prefixed DER blob identifying the
caller (the user's or connector's app-scoped certificate, supplied by the proxy):

```
[ u32 big-endian length ][ length bytes of certificate DER ]
```

- **Write** (`RelayPool::open`): `header.extend_from_slice(&(cert_der.len() as
  u32).to_be_bytes()); header.extend_from_slice(cert_der);` then
  `channel.data(&header[..])`.
- **Read** (`relay.rs::read_cert_header`): `read_exact` 4 bytes →
  `u32::from_be_bytes`; reject `len == 0 || len > MAX_CERT_LEN` with
  `Error::bad_parameter`; `read_exact` the DER. Both sides enforce
  the same 16 KiB limit, bounding allocation against a hostile length prefix.

### Relay channel lifecycle (the channel-stream model)

`StreamRelayHandler::auth_none` returns `Auth::Accept` (the documented `none`
trust decision). `StreamRelayHandler::channel_open_session`:

1. clones `self.handler` (an `Arc<dyn ChannelHandler>`),
2. `tokio::spawn`s a task and returns `Ok(true)` immediately (the SSH event loop
   is never blocked on upstream I/O),
3. inside the task: `let stream = channel.into_stream();` converts the
   `russh::Channel` into an `AsyncRead + AsyncWrite` (`RwStream`) handle,
4. `handler.handle(Box::new(stream))` — forward until the handler ends; any error
   logged at debug and the channel dropped.

The handler decides what the channel bytes *mean*. For the app-relay case the
handler is `CertRoutedHandler::handle`, which preserves the original steps
verbatim: `read_cert_header(&mut stream)` (on error, drop the channel) →
`verifier.verify(&cert)` → `RouteToApp` (on `Err`, drop — no anonymous fallback:
an unverifiable channel gets nothing) → `bridge.bridge(stream, route)`. A
raw-bytes handler installed via `serve_relay_with` for host RPC skips the header.
This legacy low-level seam is not the guarded user-session authentication boundary.

### Relay identity and endpoint lifecycle

`RelaySupervisor` owns identity renewal, per-endpoint connection workers, and
inventory heartbeat readiness. Bootstrap is permitted only when no stored
identity exists. A rejected stored identity or fatal renewal failure becomes
terminal; it never implicitly reuses the join token.

`RelayIdentitySupervisor` arms the source certificate's `not_after` across the
scheduled renewal wait, in-flight Auth renewal, and backoff. Renewal margin is
only a replacement opportunity. If the next retry delay crosses expiry, the
old identity remains usable until its actual deadline instead of expiring early.

The same owner refreshes finite trust at half the earlier source/view lifetime,
capped at 60 seconds. Recovery acknowledgement and live-view validation precede
publication. Typed identity/protocol rejection terminates the owner; dependency
failures use the relay jitter schedule and withdraw authority readiness.
`RelayHealthSnapshot::authority_current` checks the held view and source expiry
on every snapshot, independently of heartbeat freshness. A restored tunnel is
not counted as authenticated until its new inventory heartbeat succeeds.
Stopping or terminal ownership clears authority before child cancellation.

Each endpoint has an independent full-jitter exponential schedule capped at
60 seconds and re-resolves DNS on each reconnect. DNS, TCP, TLS, and SSH have
separate deadlines. Cancellation wins retry waits. Expired identities cannot
dial; authentication, heartbeat publication, and established sessions are also
bounded by their captured source expiry. Expiry withdraws readiness and closes
the session before another attempt. Reconnect creates a fresh authenticated
tunnel and channels; no application bytes are retained for replay.

### Trait seams

The crate forwards bytes but knows nothing about app protocols. The seams keep
protocol/policy logic in the relay binary:

- **`ChannelHandler`** — the outermost, generic seam: `async fn handle(&self,
  stream: Box<dyn RwStream>) -> Result<()>`. Given a channel as a raw byte stream,
  the consumer interprets its protocol. Host-agent control RPC uses this low-level
  framed-RPC interface. Production user-facing app, Kubernetes, and pathway SSH
  handlers use the authenticated `pw_identity::forwarded::ForwardedHandler` boundary
  plus `pw_session::forwarded`, rather than treating raw bytes or parsed DER as admission.
- **`CertRoutedHandler`** — the provided `ChannelHandler` for app relays; it
  composes the two seams below (read cert header → `ChannelVerifier::verify` →
  `ChannelBridge::bridge`). `serve_relay` builds one of these, so the app-relay
  path is unchanged.
- **`ChannelVerifier`** — turns the channel's cert DER into a `RouteToApp`
  (`pw_identity`), or rejects it. Production verifies against the cluster CA and
  resolves the route encoded in the cert; the tests stub it.
- **`ChannelBridge`** — given the verified stream + route, forwards to the
  upstream. The relay decides *how*: a raw TCP copy for `tcp://` apps, or an HTTP
  reverse-proxy with JWT injection for `http://` apps. `RwStream` is the boxed,
  object-safe stream type (`Box<dyn RwStream>`) that crosses this seam, blanket
  impl'd for any `AsyncRead + AsyncWrite + Send + Unpin`.

## Data / Control Flow

```
RELAY                          PROXY (SSH client)              UPSTREAM
  |  outbound mTLS (TLS)          |                              |
  |  + ALPN pathward-tunnel-tls   |                              |
  |------------------------------>|  (proxy verifies relay cert) |
  |   inner SSH server  <-------- inner SSH client (connect_proxy,
  |   serve_relay()                authenticate_none)            |
  |                               | pool.register(CN, handle)    |
  |                               |                              |
  |        ... later, a user reaches an app through the proxy ...|
  |                               | pool.open(relay_id, cert_der)|
  |   channel_open_session  <---- channel_open_session()         |
  |   read cert header     <----- write [len][DER] header        |
  |   verifier.verify -> route    |                              |
  |   bridge.bridge(stream,route) ----- copy_bidirectional ----> | dial + forward
  |<============ user bytes <==> channel <==> proxy <==> user ==============>|
```

1. **Registration.** Relay dials proxy over mTLS (ALPN `pathward-tunnel-tls`).
   Proxy verifies the relay client cert, runs `connect_proxy` (SSH client +
   `none` auth), and `RelayPool::register`s the handle under the cert CN.
2. **Request.** A user connection arrives at the proxy on an app/ssh/kube ALPN
   carrying an app-scoped client cert. Proxy calls `RelayPool::open(relay_id,
   cert_der)`, which opens an SSH channel and writes the length-prefixed cert
   header.
3. **Verify + bridge.** Relay reads the header, `ChannelVerifier::verify`s it to
   a `RouteToApp`, and `ChannelBridge::bridge`s the channel stream to the
   resolved upstream. The proxy `copy_bidirectional`s the user stream to the
   channel; bytes flow end-to-end.

## Key Design Decisions & Rationale

- **Reverse SSH over TLS.** The relay dials *out* to the proxy, so private
  networks need no inbound firewall rules. SSH gives mature, well-tested channel
  multiplexing and flow control over the single TLS byte stream, avoiding a
  bespoke framing protocol.
- **Inner SSH auth = `none`; mTLS is the trust boundary.** Authenticating twice
  is redundant and complicates key management. The outer mTLS (verified in
  `services/proxy` against the cluster CA) already proves the relay's identity,
  so `auth_none` accepts and `check_server_key` trusts the host key.
- **Channel-stream bridge seam.** Converting each channel to an `RwStream` and
  bridging via `Box<dyn RwStream>` keeps the tunnel crate protocol-agnostic and
  lets channels run concurrently in isolated tasks. `ChannelVerifier` /
  `ChannelBridge` let the relay binary own all policy and upstream knowledge.
- **Per-channel cert header.** Carrying the caller's cert DER per channel (not
  per connection) means one tunnel serves many distinct callers, each
  independently verified; a rejected header drops only its own channel.
- **Generic `ChannelHandler` over a header-free `open_raw`.** Pathways added
  use cases where the channel payload is self-authenticating (in-VM SSH cert, host
  RPC), so forcing the app-relay cert header would be wrong. Generalizing the relay
  to dispatch every channel through a `ChannelHandler` — with the app behavior kept
  intact as `CertRoutedHandler` and `serve_relay` as a thin wrapper — keeps the one
  tunnel mechanism reusable while leaving existing relays byte-for-byte unchanged.
  This is the deliberate additive, non-breaking seam.
- **`MAX_CERT_LEN` on both ends + early range check.** Bounds memory against a
  hostile or corrupt length prefix before any allocation.
- **Secret-free observability snapshot.** The admin console needs to enumerate
  live tunnels, but the pool's value is a live SSH `Handle` (a credential-bearing
  capability). Rather than expose that, `list()` projects each entry into a plain
  `RelayInfo` (id, `RelayKind`, `connected_at`) — no handle, no secrets
  (Requirement 16.2) — and storing `connected_at` in the `RelayEntry` lets the
  console show tunnel age without changing the hot routing path. `RelayKind` is
  derived purely from the existing key convention (`pathway/` prefix), so the
  console can distinguish cluster-node tunnels from Pathways tunnels with no new
  registration metadata.

## Dependencies

- **Internal:** `pw-errs` (`Error`/`Result`), `pw-identity` (`RouteToApp`).
  (The CN parsing that produces a `relay_id` lives in `services/proxy`, which
  pairs `pw-identity::parse_cert_der` with this crate.)
- **External:** `russh` (SSH client/server: `client::{Config, Handle, Handler,
  connect_stream, Msg}`, `server::{Config, Handler, run_stream, Auth, Session,
  Msg}`, `Channel`, `keys::{PrivateKey, PublicKey, Algorithm}`,
  `ChannelMsg`); `dashmap` (lock-free relay map); `async-trait`; `tokio`
  (`io::{AsyncRead, AsyncWrite, AsyncReadExt, copy_bidirectional}`, `spawn`);
  `rand_core` (`OsRng` for host-key generation); `tracing`; `serde` (derive on
  `RelayKind`/`RelayInfo` so the console snapshot serializes). Dev: `serde_json`
  (the `RelayKind` serialization test).

## Testing

The low-level transport tests in `lib.rs` exercise the relay path
in-process over a `tokio::io::duplex` pipe: an `echo_server`, a `StubVerifier`
that accepts only DER `b"approved"`, and an `EchoBridge` that raw-copies the
channel to the echo server. `start_relay_and_pool` spawns `serve_relay` on one
end, runs `connect_proxy` on the other, and registers the handle as
`"test/relay-1"`.

- `approved_cert_bridges_to_upstream` — capstone: approved header → bytes echo
  end-to-end through channel → bridge → upstream.
- `rejected_cert_closes_channel_without_upstream` — unapproved header → relay
  drops the channel, no upstream data returns.
- `open_on_unknown_relay_is_not_found` — `open` on a missing relay id →
  `Error::NotFound`.
- `two_channels_bridge_independently` — two concurrent channels carry distinct
  payloads without crosstalk (channel multiplexing).
- `pool_registration_tracks_relays` — `len()`/`remove()`/`is_empty()` semantics.

The admin-console snapshot additions:

- `relay_kind_classifies_by_prefix` — `RelayKind::of` maps `pathway/<id>` →
  `Pathway`, other prefixes → `ClusterNode`, and a bare `pathway` (no slash) →
  `ClusterNode`.
- `relay_kind_serializes_snake_case` — `ClusterNode`/`Pathway` serialize to
  `"cluster_node"`/`"pathway"`.
- `list_snapshots_connected_relays` — `list()` reports the registered relay's id,
  `ClusterNode` kind, and a real `connected_at` (stamped at registration, not the
  epoch default), exposing no handle.
- `list_drops_removed_relays_and_is_sorted` — registering a `pathway/vm-1` relay
  alongside `test/relay-1` yields a list sorted by id (pathway first, classified
  `Pathway`), and `remove` drops it from the next snapshot.

The generic-handler additions have their own tests (a `RawEcho` `ChannelHandler`
that echoes raw channel bytes with no cert header):

- `serve_relay_with_dispatches_raw_channels` — `serve_relay_with(RawEcho)` +
  `pool.open_raw` round-trips raw bytes (no header written or read), exercising the
  generic seam end-to-end.
- `open_raw_unknown_relay_is_not_found` — `open_raw` on a missing relay id →
  `Error::NotFound`.

Because `serve_relay` is just a `CertRoutedHandler` over `serve_relay_with`, the
five original relay-path tests above are unchanged and remain the proof that the
app-relay behavior is preserved.

No `#[ignore]`d tests in this crate. The cross-component capstone (real mTLS +
ALPN + this tunnel) is `full_relay_path_user_through_proxy_to_upstream` in
`services/proxy`.

Controlled-time tests in `identity.rs` and `connection.rs` cover Auth outage,
stalled renewal at source expiry, cancellation, full-jitter quantiles, and a
held-open session becoming unready and closing without redialing an expired
identity. Persisted-identity rejection is checked against a real loopback
bootstrap listener: the token path receives no connection.

The server's real recovery-TLS fixture exercises two-second relay trust views
past their original deadline, then locks the recovery principal and requires a
terminal exit rather than retry. Health tests cover authority expiry despite a
fresh heartbeat and prevent an old heartbeat from acknowledging a restored tunnel.
