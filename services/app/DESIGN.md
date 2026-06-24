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
- `pub struct AppSpec { pub uri: String, pub tcp_ports: Vec<TcpPort> }` — an enrolled app's routing spec (`tcp://…`, `http://…`, or multi-port `tcp://host` + `tcp_ports`).
- `pub fn pick_dial_target(app: &AppSpec, target_port: u16) -> Result<String>` — resolve the upstream address to dial.
- `pub struct ConnLimiter { /* max, counts */ }` with:
  - `pub fn new(max: usize) -> Self`
  - `pub fn acquire(&self, key: &str) -> bool`
  - `pub fn release(&self, key: &str)`
  - `pub fn in_use(&self, key: &str) -> usize`

### `relay.rs`
- `pub struct AppCertVerifier { /* ca_der */ }` — `pub fn from_pem(ca_pems: &[String]) -> Result<Self>`; implements `pw_tunnel::ChannelVerifier`: `async fn verify(&self, cert_der: &[u8]) -> Result<RouteToApp>`.
- `pub struct AppBridge { /* apps, app_jwt */ }` — `pub fn new(apps: BTreeMap<String, AppSpec>) -> Self`, `pub fn with_jwt(self, jwt: impl Into<String>) -> Self`; implements `pw_tunnel::ChannelBridge`: `async fn bridge(&self, stream: Box<dyn RwStream>, route: RouteToApp) -> Result<()>`.
- `pub async fn connect_and_serve(proxy_addr, proxy_sni, relay_cert_pem, relay_key_pem, ca_pems: &[String], apps: BTreeMap<String, AppSpec>) -> Result<()>`.
- `pub async fn run_relay(proxy_addr: String, proxy_sni: String, relay_cert_pem: String, relay_key_pem: String, ca_pems: Vec<String>, apps: BTreeMap<String, AppSpec>, shutdown: CancellationToken) -> Result<()>`.

### `http_proxy.rs`
- `pub async fn serve_http<D>(downstream: D, upstream_addr: &str, jwt: &str, host: &str) -> Result<()> where D: AsyncRead + AsyncWrite + Unpin`.

### `session.rs`
- `pub struct AppSession { pub id, pub username, pub app_name, pub started_at: SystemTime }`.
- `pub struct AppSessionTracker { /* backend */ }` with `pub fn new(backend: Arc<dyn Backend>)`, `pub async fn start(&self, &AppSession) -> Result<()>`, `pub async fn end(&self, id: &str) -> Result<()>`, `pub async fn list(&self) -> Result<Vec<AppSession>>`.
- `pub async fn monitor_lock(lock_store: Arc<dyn LockStore>, principal: String, cancel: CancellationToken)`.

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

### Certificate verification — `AppCertVerifier`
Implements `pw_tunnel::ChannelVerifier`. Even though the cert already traveled inside the proxy's
verified mTLS tunnel, the relay re-verifies (defense in depth) using `x509-parser`:
1. Parse the leaf DER (`X509Certificate::from_der`); parse failure → `BadParameter`.
2. The leaf must be signed by one of the cluster CAs — for each CA DER, `leaf.verify_signature(Some(ca_cert.public_key()))`. None match → `AccessDenied("app cert not signed by cluster CA")`.
3. `leaf.validity().is_valid()` → else `AccessDenied("app cert expired")`.
4. Extract the route via `pw_identity::parse_cert_der(cert_der)?.route_to_app`; missing → `BadParameter`.

### Bridging — `AppBridge`
Implements `pw_tunnel::ChannelBridge`. Looks up the `AppSpec` by `route.name` (`NotFound` if unknown),
resolves the dial target with `pick_dial_target`, and strips it to `host:port` with the private
`authority_of` (drops `scheme://` and any path).
- **HTTP app** (`uri` starts with `http://` or `https://`): hands off to `serve_http`, terminating
  HTTP/1.1 and injecting the app JWT.
- **TCP app** (everything else): `TcpStream::connect` to the upstream, then
  `tokio::io::copy_bidirectional` between the channel and the upstream (dial failures and copy
  failures surface as `Error::unavailable`).

### HTTP reverse proxy — `serve_http`
A focused HTTP/1.1 implementation handling Content-Length-framed bodies (the common app case).
`serve_http` loops calling `proxy_once` until the downstream closes:
- `read_message` reads byte-by-byte until the `\r\n\r\n` header terminator (capped at 64 KiB →
  `BadParameter` if exceeded), then reads exactly `Content-Length` body bytes. A clean EOF before any
  bytes returns `None` (connection closed between requests).
- `content_length` parses the header case-insensitively (0 if absent/unparseable).
- `inject_headers` rewrites the head, dropping the trailing `\r\n` and appending
  `Teleport-Jwt-Assertion: <jwt>`, `X-Forwarded-Host: <host>`, `X-Forwarded-Proto: https` before the
  blank line. JWT injection happens **per request**, not once per connection, so keep-alive requests
  stay authenticated.
- The rewritten head + body is written to a freshly dialed upstream `TcpStream`; the response (head +
  Content-Length body) is streamed back downstream and flushed.

(Note: the JWT header constant is `Teleport-Jwt-Assertion`. `AppBridge` carries `app_jwt`, set via
`with_jwt`; in production a per-session token is fetched from auth — the field defaults to empty.)

### Transport & reconnect — `connect_and_serve` / `run_relay`
`tunnel_client_config` builds an mTLS `ClientConfig` (ring provider, safe default protocol versions)
from the relay cert chain + key + CA roots, and sets ALPN to `pathward-tunnel-tls`. `connect_and_serve`
dials `proxy_addr` over TCP, performs the TLS handshake using `proxy_sni` as the server name, builds a
`RelayConfig { verifier: AppCertVerifier, bridge: AppBridge }`, generates a host key
(`pw_tunnel::generate_host_key`), and runs `pw_tunnel::serve_relay` until the tunnel closes.
`run_relay` wraps it in a reconnect loop with exponential backoff (1s → doubling → capped at 60s; reset
to 1s on a clean close), honoring the `shutdown` `CancellationToken` both at the top of the loop and in
the backoff `select!`.

### Session tracking & lock enforcement — `session.rs`
`AppSessionTracker` persists each session at `/sessions/app/<id>` via `pw_backend::Backend` so sessions
are cluster-wide visible and terminable. `start` JSON-encodes and `put`s the `AppSession`; `end`
deletes (treating `NotFound` as success/idempotent); `list` does a `get_range("/sessions/app/",
"/sessions/app0", 0)` and filters to decodable items.

`monitor_lock` runs per session as a background task. If `lock_store.check(principal)` already errors
(already locked), it cancels the token immediately. Otherwise it `watch`es the principal and
`select!`s between the session's own cancellation and watcher events: a `Event::Put` (a lock for this
principal appeared) cancels the token and returns; a closed watcher stream returns. This makes an
operator's `pathwardctl lock create` immediately tear down active app sessions.

## Key Design Decisions & Rationale
- **Cert re-verification at the relay (defense in depth).** The cert already passed through the
  proxy's mTLS tunnel, yet `AppCertVerifier` re-checks CA signature + validity. The verified cert's
  `RouteToApp` is the routing decision — the relay trusts the cert, not the wire.
- **Out-of-range port is `BadParameter`, not `AccessDenied`.** Port selection is routing; authorization
  was decided when the proxy issued the cert. Keeping these distinct yields precise errors/audit.
- **Two-tier connection limiting.** Per-IP caps pre-auth blunt unauthenticated floods; per-username
  caps post-auth bound an authenticated principal's concurrency. `0 = unlimited` lets either tier be
  disabled independently.
- **Per-request JWT injection.** Injecting on every request (not per connection) keeps keep-alive
  HTTP requests authenticated and matches Teleport's `Teleport-Jwt-Assertion` contract.
- **Locks kill live sessions.** Persisting sessions in the backend plus a per-session lock watcher
  means revocation is immediate cluster-wide, not deferred to cert expiry.
- **Reconnect with bounded backoff.** A relay is a long-lived dialer to the proxy; bounded exponential
  backoff (cap 60s) survives proxy restarts without hammering it, and a clean close reconnects fast.

## Dependencies
- **Internal:** `pw-errs` (`Error`/`Result`), `pw-identity` (`RouteToApp`, `parse_cert_der`),
  `pw-tunnel` (`ChannelBridge`, `ChannelVerifier`, `RelayConfig`, `RwStream`, `serve_relay`,
  `generate_host_key`), `pw-backend` (`Backend`, `Item`, `Event`), `pw-locks` (`LockStore`).
  Dev: `pw-ca`.
- **External:** `tokio` / `tokio-util` (`CancellationToken`) / `tokio-rustls`, `rustls` +
  `rustls-pemfile`, `x509-parser` (with `verify`), `parking_lot`, `async-trait`, `serde` /
  `serde_json`, `tracing`.

## Testing
- `lib.rs`: `pick_dial_target` for single-port zero/matching/mismatched targets, multi-port in-range
  rewrite with inclusive boundaries, out-of-range `BadParameter`, single-entry range, HTTP URI parse;
  `ConnLimiter` per-key cap, `0 = unlimited`, and release/cleanup (including release-below-zero safety).
- `relay.rs`: `AppCertVerifier` accepts a CA-signed cert and extracts the route, and rejects a cert
  from a different CA (`AccessDenied`); `AppBridge` bridges a TCP echo upstream and rejects an unknown
  app (`NotFound`); `authority_of` strips scheme and path.
- `http_proxy.rs`: JWT + `X-Forwarded-Host` injected on each of two keep-alive requests;
  `content_length` parsing (case-insensitive, absent); `inject_headers` preserves structure.
- `session.rs`: tracker start/list/end round-trip; a lock created mid-session cancels the token; an
  already-locked user is cancelled immediately.
- No `#[ignore]`d tests in this service.
