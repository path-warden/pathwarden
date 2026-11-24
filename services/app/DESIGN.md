# pw-app — Design

## Purpose
The app relay (`pw-app`) is the runnable reverse-tunnel relay for enrolled applications. It dials the
proxy over a `pathward-tunnel-tls` mTLS connection, runs the inner reverse-tunnel SSH transport, and
for each forwarded channel verifies the app certificate against the cluster CA and bridges the
channel to the configured upstream. TCP apps get a raw bidirectional byte copy; HTTP apps get an
HTTP/1.1 reverse proxy that injects a short-lived app JWT on every request. It also enforces
connection caps (pre-auth per-IP, post-auth per-user), tracks live sessions in the backend, and tears
sessions down the moment the session user is locked.

## Public API

### `lib.rs`
- `pub struct TcpPort { pub port: u16, pub end_port: u16 }` — a port or inclusive range; `end_port == 0` means single port. `fn contains(&self, port: u16) -> bool` (private).
- `AppSpec { uri, tcp_ports, tls_ca_pems }` — enrolled routing and explicit HTTPS upstream trust; `tcp_ports` retains allowed port/range routing.
- `pub fn pick_dial_target(app: &AppSpec, target_port: u16) -> Result<String>` — resolve the upstream address to dial.
- `pub struct ConnLimiter { /* max, counts */ }` with:
  - `pub fn new(max: usize) -> Self`
  - `pub fn acquire(&self, key: &str) -> bool`
  - `pub fn release(&self, key: &str)`
  - `pub fn in_use(&self, key: &str) -> usize`

### `relay.rs`
- `AppBridge::new(apps) -> Result<Self>` compiles upstream trust before serving, without signing
  keys or a static JWT. It implements `ForwardedHandler` and owns a forwarded `SessionRuntime`.
- `pub struct AppRelayDialer` — implements `pw_tunnel::RelayEndpointDialer`; each dial uses the
  supplied immutable relay identity to build TLS trust and the app channel handler.

### `http_proxy.rs`
- `HttpProxy::new(upstream, assertions, connector)` composes verified per-request assertion
  issuance with an owned upstream transport; `serve(runtime, guard, downstream)` owns the
  HTTP connection, body tasks and cancellation. `single_request()` bounds each relay channel.
- `UpstreamConnector::new(uri, ca_pems)` requires explicit valid roots for HTTPS and verifies
  the certificate chain and URI hostname/SNI. `with_uri` reuses compiled trust for a port
  rewrite but rejects scheme/host changes. Explicit HTTP remains plaintext.
- `AppRelayDialer::new` is fallible and caches compiled application connectors across tunnel
  generations; each generation retains its own joined session runtime.

## Architecture & Implementation

### Routing — `pick_dial_target`
`target_port` comes from the verified app cert's `RouteToApp`. The URI is parsed by the private
`parse_uri` into `(scheme_prefix, host, Option<port>)` (the scheme prefix keeps the trailing `://`).
- **Single-port app** (`tcp_ports` empty): `target_port == 0` returns the URI as-is. A non-zero
  target must equal the URI's own port, otherwise `Error::BadParameter`.
- **Multi-port app** (`tcp_ports` non-empty): the target must fall inside a declared `TcpPort` range
  (`contains` treats `end_port == 0` as a single port; boundaries inclusive); the dial target is
  rebuilt as `{scheme}{host}:{target_port}`. Out of range → `Error::BadParameter`.

An out-of-range port is deliberately a **routing** error (`BadParameter`), not an authorization
error — authorization already happened at the proxy when the cert was issued.

### Connection limiting — `ConnLimiter`
A `parking_lot::Mutex<HashMap<String, usize>>` keyed by an arbitrary string. `max == 0` disables
limiting entirely (`acquire` always returns `true`, `release` is a no-op, counts stay empty).
Otherwise `acquire` rejects when the key is already at `max`; `release` decrements with
`saturating_sub` and removes the entry at zero. The same type is instantiated twice in the relay
front-end: keyed by **client IP** pre-auth, and keyed by **username** post-auth.

### Authenticated channel identity
`pw_identity::forwarded::establish` consumes the verified proxy TLS connection and cluster
CA roots. It verifies forwarded user certificates before exposing an opaque channel and
its `AuthContext`. `AppBridge` requires an application route in that authenticated context.
The former standalone `AppCertVerifier` is not an authentication entry point.

### Bridging — `AppBridge`
The bridge looks up `AppSpec` using the authenticated application route and resolves its
configured target with `pick_dial_target`. Its I/O and cleanup run under `SessionGuard`.
- **HTTP app:** requires an assertion in the authenticated forwarding envelope, consumes it
  once, validates its user/route/source/expiry binding, and serves one request. There is no
  default token or relay-side signing authority. HTTPS verifies the configured upstream roots
  and server name; failure never retries plaintext.
- **TCP app:** rejects HTTP assertion metadata and performs a guarded bidirectional TCP copy.

### HTTP reverse proxy — `HttpProxy`
The public proxy terminates authenticated HTTP/1 and obtains one fresh ES256 assertion from
Auth for each request. Proxy-to-Auth mTLS uses the pinned proxy certificate. Auth verifies the
attested user certificate against current cluster roots and applies the existing scoped
credential authority before durable signing. The assertion travels to the app relay in the
authenticated forwarding envelope, not in client-controlled HTTP headers.

Hyper owns parsing, decoded Content-Length/chunked streaming and backpressure. A narrowly
scoped vendored strict-parser option rejects raw TE+CL and duplicate Content-Length before
normalization; Hyper's default behavior elsewhere is unchanged. Each request uses a fresh
upstream connection and relay channel; downstream keep-alive requests receive distinct JWTs.

All client JWT assertion, `Forwarded`, and `X-Forwarded-*` fields are removed before installing
trusted `Pathward-Jwt-Assertion` and forwarding identity values. Hop-by-hop fields are removed.
Limits are 64 KiB heads/buffers and 64 MiB decoded bodies, with 10-second request-head/connect,
30-second response-head, 60-second idle, and 15-minute total request deadlines. Session and
assertion expiry can only shorten these lifetimes.

Ambiguous framing, excessive declared lengths, HTTP/2 prefaces, CONNECT, upgrades, and announced
trailers are rejected before upstream headers. Close-delimited upstream bodies are unsupported.
Late malformed chunks, body limit violations, trailers, timeouts and incomplete bodies cancel
both sides and prevent reuse. Owned drivers and forwarding channels are joined during cleanup.

### Transport and serving ownership — `AppRelayDialer`
The dialer uses an immutable `RelayIdentity` to configure mTLS trust and client credentials,
with separate bounded TCP, TLS, and inner SSH stages. Every dial constructs a fresh
`AppBridge` and establishes authenticated forwarding. The returned `RelaySession` owns the
connection and handler shutdown; reconnects do not reuse a previously shut-down runtime.

Each channel installs `pw_session::forwarded::serve` before upstream work. The source's
freshness lease and expiry govern the bridge, and `STOPPED` follows joined application I/O.

### Shared session ownership and lock enforcement
The unused `AppSessionTracker` inventory API was removed. It had no production caller and did
not establish admission or physical-stop proof. Durable ownership belongs to the shared
`pw_session::guard::SessionGuard` and the lock revocation ledger.

Live enforcement uses the shared guard rather than a detached `monitor_lock` watcher.
The source proxy enrolls current lock/resource authority, and the authenticated relay
follows bounded freshness challenges. Revocation closes both bridge directions; the
source cannot acknowledge its durable enrollment until remote stopped proof arrives.
Monitor setup failures after enrollment retain an owned acknowledgement reaper, including if
the admitting future is cancelled. Explicit monitor loss cancels immediately; the 1-second
heartbeat and 3-second continuity deadline detect dead peers, not authority-cache validity.
Access lasts until effective source/session expiry, not a blanket 30-second refresh cutoff.

T09 qualification uses real TLS sockets for trusted roots, unknown roots, hostname mismatch,
expired certificates, plaintext-peer rejection, and stalled handshake shutdown by deadline
or another lock-store replica. A replay-fault regression fails without rejected-admission
cleanup because a subsequent audited lock cannot obtain stopped proof.

## Key Design Decisions & Rationale
- **Identity and bytes share one authenticated boundary.** A forwarded channel is minted
  only on a verified proxy transport after user-certificate verification. Parsing a
  route from arbitrary DER is not admission.
- **Out-of-range port is `BadParameter`, not `AccessDenied`.** Port selection is routing; authorization
  was decided when the proxy issued the cert. Keeping these distinct yields precise errors/audit.
- **Two-tier connection limiting.** Per-IP caps pre-auth blunt unauthenticated floods; per-username
  caps post-auth bound an authenticated principal's concurrency. `0 = unlimited` lets either tier be
  disabled independently.
- **Per-request JWT injection.** Injecting on every request (not per connection) keeps keep-alive
  HTTP requests authenticated and matches Teleport's `Teleport-Jwt-Assertion` contract.
- **Locks stop owned work before success.** Guard cleanup and remote acknowledgements,
  not session-tracker persistence alone, establish completed live revocation.
- **Reconnect with bounded backoff.** A relay is a long-lived dialer to the proxy; bounded exponential
  backoff (cap 60s) survives proxy restarts without hammering it, and a clean close reconnects fast.

## Dependencies
- **Internal:** `pw-errs`, `pw-identity` (authenticated forwarding and route facts),
  `pw-session` (guarded ownership protocol), `pw-tunnel` (relay dialer/session contracts),
  `pw-backend` and `pw-locks` (session metadata and authority dependencies).
  Dev: `pw-ca`.
- **External:** `tokio` / `tokio-util` (`CancellationToken`) / `tokio-rustls`, `rustls` +
  `rustls-pemfile`, `x509-parser` (with `verify`), `parking_lot`, `async-trait`, `serde` /
  `serde_json`, `tracing`.

## Testing
- `lib.rs`: `pick_dial_target` for single-port zero/matching/mismatched targets, multi-port in-range
  rewrite with inclusive boundaries, out-of-range `BadParameter`, single-entry range, HTTP URI parse;
  `ConnLimiter` per-key cap, `0 = unlimited`, and release/cleanup (including release-below-zero safety).
- `relay.rs`: TCP upstream bridging and unknown-target refusal; `authority_of` target parsing.
  Identity's wire tests cover trusted/foreign-CA forwarded channels. Proxy integration
  uses the actual `AppBridge` and proves cross-replica locking waits for upstream closure.
- `http_proxy/tests.rs`: a controlled upstream verifies ES256 signature, audience, user, app,
  session, expiry, distinct per-request assertions and removal of forged duplicate headers.
  Incremental chunked echo proves streaming without whole-body buffering. Raw-wire cases cover
  conflicting/duplicate framing, oversized heads/bodies, HTTP/2/CONNECT/upgrades, late malformed
  chunks, unusable response framing, and stalled request/response heads.
- Auth router tests reject unpinned proxy peers, wrong routes and forged source signatures,
  then verify fresh, expiry-bounded app assertions from the pinned peer.
- `session.rs`: tracker lifecycle. Shared guard tests cover revocation and incomplete cleanup.
- No `#[ignore]`d tests in this service.
