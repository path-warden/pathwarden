# proxy (pw-proxy) — Design

## Purpose

The proxy is pathwarden's single public ingress: it listens on one port (443 in
production) and routes every inbound TLS connection by its negotiated **ALPN** to
the right handler, applying a **per-connection** client-certificate policy. Tunnel
connections from relays get strict mutual TLS (require + verify a relay client
cert against the cluster CA); browsers and app/ssh/kube clients get an
optional-client-cert config. From there it dispatches: `pathward-auth` →
TCP-forward to the auth service; `pathward-tunnel(-tls)` → register the relay's
reverse tunnel in a `RelayPool`; `pathward-proxy-{app,ssh,kube}` → open an SSH
channel through a relay and bridge the user stream to it; `h2`/`http/1.1` → the
browser web UI + OIDC SSO flow. It terminates TLS for everything and owns no app
protocol logic beyond routing — the relay's verifier resolves upstream targets.

## Public API

```rust
// lib.rs
pub struct Accepted {
    pub stream: tokio_rustls::server::TlsStream<TcpStream>,
    pub alpn:   Option<Vec<u8>>,
}
impl Accepted {
    pub fn alpn(&self) -> Option<&[u8]>;
    pub fn client_cert_present(&self) -> bool;
    pub fn peer_cert_der(&self) -> Option<Vec<u8>>;   // DER of peer leaf cert, if presented
}

pub struct Ingress { /* tunnel_cfg: Arc<ServerConfig>, open_cfg: Arc<ServerConfig> */ }
impl Ingress {
    pub fn new(
        server_chain: Vec<CertificateDer<'static>>,
        server_key:   PrivateKeyDer<'static>,
        cluster_ca:   Option<RootCertStore>,          // None => error (refuse unverified mTLS)
    ) -> Result<Self>;
    pub fn from_pem(cert_pem: &str, key_pem: &str, ca_pems: &[String]) -> Result<Self>;
    pub async fn accept(&self, tcp: TcpStream) -> Result<Accepted>;
}

pub async fn serve(
    ingress: Arc<Ingress>,
    listen_addr: &str,
    auth_addr: String,
    pool: Arc<pw_tunnel::RelayPool>,
    shutdown: tokio_util::sync::CancellationToken,
) -> Result<()>;

// auth_proxy.rs
pub async fn handle_auth_conn<S>(client: S, auth_addr: &str) -> Result<()>
where S: AsyncRead + AsyncWrite + Unpin;

// web.rs
pub struct OidcConnector {
    pub name, issuer, client_id, client_secret, redirect_uri, scopes: String,
    pub endpoints: pw_sso::oidc::OidcEndpoints,
    pub username_claim: String,                       // claim naming the user (e.g. sub/email)
    pub claim_key: String,                            // claim whose values map to roles (e.g. groups)
    pub claim_mappings: Vec<pw_sso::ClaimMapping>,
}
impl OidcConnector {
    pub fn login_redirect(&self, state: &str, nonce: &str) -> String;
    pub async fn handle_callback(&self, code: &str) -> Result<(String, Vec<String>)>; // (username, roles)
}
pub async fn serve_web<S>(stream: S, connectors: &[OidcConnector]) -> Result<()>
where S: AsyncRead + AsyncWrite + Unpin;
```

Internal (`lib.rs`): `dispatch`, `register_relay`, `route_relay`, `bind_listener`.
Lints: `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]`,
`#![forbid(unsafe_code)]`.

## Architecture & Implementation

### Per-connection TLS policy via `LazyConfigAcceptor`

`rustls` has no Go-style `GetConfigForClient` callback that lets you choose a
`ServerConfig` after seeing the `ClientHello`. The proxy needs exactly that,
because the client-cert requirement differs by purpose (tunnel = mandatory mTLS;
browser = no cert) and the purpose is only known from the offered ALPN. The
solution is `tokio_rustls::LazyConfigAcceptor`:

1. `Ingress::accept` wraps the TCP socket in `LazyConfigAcceptor::new(Acceptor::
   default(), tcp)` and awaits it to get a `StartHandshake` *before* a
   `ServerConfig` is chosen.
2. It inspects `start.client_hello().alpn()` and tests `it.any(pw_mux::is_tunnel)`
   to decide `offers_tunnel`.
3. It picks `self.tunnel_cfg` or `self.open_cfg` accordingly and calls
   `start.into_stream(cfg).await` to finish the handshake.
4. The negotiated ALPN is read back from the completed stream
   (`stream.get_ref().1.alpn_protocol()`) and stored on `Accepted`.

### Two prebuilt `ServerConfig`s (`Ingress::new`)

Both share the proxy's server cert chain/key and the cluster `RootCertStore`,
built once with the `rustls` ring provider:

- **`tunnel_cfg`** — `WebPkiClientVerifier::builder_with_provider(roots, provider)
  .build()` (require **and** verify a client cert), `.with_single_cert(...)`,
  then `alpn_protocols = pw_mux::tunnel_alpns()` (`pathward-tunnel-tls`,
  `pathward-tunnel`). A certless tunnel client is rejected at handshake.
- **`open_cfg`** — same verifier builder but `.allow_unauthenticated().build()`
  (client cert **optional**, browser-compatible), `alpn_protocols =
  pw_mux::open_alpns()` (auth, proxy-ssh/kube/app, h2, http/1.1).

`Ingress::new` requires `cluster_ca: Some(_)`; a `None` returns
`Error::bad_parameter` ("cluster CA certs required for tunnel mTLS; refusing to
serve unverified") — the proxy must never run tunnel mTLS unverified.
`from_pem` parses the server chain, private key, and CA PEM(s) (via
`rustls_pemfile`), erroring on an empty chain or missing key, then delegates to
`new`.

### `serve` + `dispatch` routing

`serve` binds the listener, then loops on `tokio::select!` over
`shutdown.cancelled()` and `listener.accept()`. Each accepted TCP socket is moved
into a `tokio::spawn` that runs `ingress.accept(tcp)` and then `dispatch`. Accept
errors are logged and skipped; the loop exits cleanly on cancellation.

`dispatch` maps `accepted.alpn()` through `pw_mux::route_for` to a `Route`:

- `Route::Auth` → `auth_proxy::handle_auth_conn(stream, auth_addr)`.
- `Route::Tunnel` → `register_relay(accepted, pool)`.
- `Route::ProxyApp | ProxySsh | ProxyKube` → `route_relay(accepted, pool)`
  (all three bridge through a relay channel; the relay's verifier resolves the
  target — app upstream, node SSH service, or kube API — from the cert).
- `Route::Web` → `web::serve_web(stream, &[])` (the combined server loads no OIDC
  connectors by default).
- `None` → log "unrecognized ALPN".

### `register_relay` — relay tunnel registration

Requires a client cert (`peer_cert_der()` else `Error::access_denied`). It parses
the cert via `pw_identity::parse_cert_der(&der)?.identity.username` to get the
`relay_id` (the cert CN, conventionally `cluster/node`); an empty CN is rejected.
It then runs `pw_tunnel::connect_proxy(accepted.stream)` (the proxy-side inner SSH
client over the mTLS stream) and `pool.register(relay_id, Arc::new(handle))`.

### `route_relay` — user → SSH channel → relay → upstream

Requires the caller's client cert (`peer_cert_der()`). It picks a relay via
`pool.any()` (interim single-relay routing; `Error::unavailable` if none),
`pool.open(&relay_id, &der)` to open a channel carrying the caller's cert DER as
the length-prefixed header, converts the channel to a stream
(`channel.into_stream()`), and `tokio::io::copy_bidirectional(&mut accepted.stream,
&mut chan_stream)` to splice the user's TLS stream to the SSH channel. The relay
verifies the cert header and bridges to the real upstream.

### `auth_proxy.rs` — plaintext forward to the auth service

The auth service runs no TLS of its own. `handle_auth_conn` dials `auth_addr`
(`TcpStream::connect`, `Error::unavailable` on failure) and
`copy_bidirectional`s the already-terminated TLS stream to it until either side
closes. The proxy is a pure L4 splice here; HTTP semantics live in the auth
service.

### `web.rs` — browser UI + OIDC SSO

`serve_web` is a minimal HTTP/1.1 responder over the terminated TLS stream. It
reads the request head byte-by-byte until `\r\n\r\n` (capped at 16 KiB),
extracts the request-line path, calls `handle(path, connectors)`, and writes a
`Response` (`Connection: close`, optional `Location` / `Set-Cookie`).

`handle` routes:
- `/web/sso/oidc/<name>/login` → find connector by `name` → 302 to
  `conn.login_redirect("state","nonce")` (state/nonce are placeholders here;
  production generates+stores them for CSRF). Unknown name → 404.
- `/web/sso/oidc/<name>/callback?code=…` → `conn.handle_callback(code)`; on
  success 302 to `/web/` with a placeholder `pathward_session=<user>` cookie
  (`HttpOnly; Path=/; SameSite=Lax`); on failure 403. Unknown name → 404.
- `/`, `/web`, `/web/login` → embedded `LOGIN_HTML`; `/web/` → `PORTAL_HTML`;
  `/web/healthz` → `ok`; else 404.

`OidcConnector::login_redirect` delegates to `pw_sso::oidc::authorization_url`.
`handle_callback` drives the full authorization-code flow via `pw_sso::oidc`:
`exchange_code` → `fetch_jwks` → `verify_id_token` (issuer + client_id audience),
reads `username_claim`, then `claims_to_traits` + `pw_sso::map_roles(claim_mappings,
traits, claim_key)` to produce `(username, roles)`. `query_param` does minimal
parsing (`+`→space only). Doc comments note production replaces the placeholder
state/nonce and cookie with backend-stored CSRF tokens and a signed web-session
token from the auth `DirectAuthClient`.

## Data / Control Flow

```
                     ┌── ClientHello (ALPN) ──┐
 TCP :443 ──> LazyConfigAcceptor ──> offers tunnel ALPN?
                                       │yes → tunnel_cfg (require+verify mTLS)
                                       │no  → open_cfg  (optional client cert)
                                       ▼
                            handshake → Accepted{stream, alpn}
                                       ▼  route_for(alpn)
   ┌───────────────┬───────────────────┬──────────────────────┬───────────────┐
 Auth            Tunnel        ProxyApp/Ssh/Kube              Web            None
   │               │                   │                       │             │
 dial auth   parse CN, connect_proxy,  pool.any() → pool.open  serve_web   log
 + copy      pool.register(CN,handle)  (cert DER header) →     (OIDC /     drop
 bi-dir                                copy_bidirectional       portal)
                                       user.stream <-> channel
```

End-to-end (the join, then a user reaching an app):

1. **Relay join (single port via ALPN).** Relay dials proxy:443 with ALPN
   `pathward-tunnel-tls`. `LazyConfigAcceptor` sees the tunnel ALPN → picks
   `tunnel_cfg` → mTLS requires+verifies the relay cert against the cluster CA.
   `dispatch` → `register_relay`: parse CN → `connect_proxy` (inner SSH client) →
   `pool.register(CN, handle)`.
2. **User reaches an app.** User connects with ALPN `pathward-proxy-app` and an
   app-scoped client cert → `open_cfg` accepts → `dispatch` → `route_relay`:
   `pool.any()` selects the relay, `pool.open` opens an SSH channel and writes the
   cert-DER header, then `copy_bidirectional` splices the user's TLS stream to the
   channel. The relay verifies and bridges to the upstream; bytes flow both ways.
3. **Auth requests** ride the same port on ALPN `pathward-auth` and are L4-spliced
   to the auth service.

## Key Design Decisions & Rationale

- **Single port 443.** One public listener for relays, users (app/ssh/kube),
  auth API, and browser SSO simplifies firewalling and matches HTTPS egress
  policies everywhere. ALPN, not host/path, is the demux key.
- **`LazyConfigAcceptor` for per-connection cert policy.** Without a
  `GetConfigForClient` equivalent, peeking the `ClientHello` ALPN and *then*
  choosing `tunnel_cfg` vs `open_cfg` is the only way to require mTLS for relays
  while keeping browsers cert-free on the same port.
- **mTLS is the trust boundary for tunnels.** Relays must present a CA-verified
  client cert; `Ingress::new` refuses to start without a cluster CA. The inner
  SSH transport then uses `none` auth (see `pw-tunnel`), avoiding redundant auth.
- **Channel-stream bridge seam.** The proxy only `copy_bidirectional`s user ↔ SSH
  channel and stays ignorant of app protocols; the relay's `ChannelVerifier`
  resolves the target from the cert and `ChannelBridge` forwards. App/ssh/kube
  share one code path because they differ only in what the relay does downstream.
- **ALPN routing table in `pw_mux`.** Centralizing ALPN constants, `route_for`,
  `is_tunnel`, and the tunnel/open ALPN lists keeps ingress policy and dispatch in
  sync and testable in isolation.

## Dependencies

- **Internal:** `pw-errs` (`Error`/`Result`), `pw-mux` (ALPN constants, `Route`,
  `route_for`, `is_tunnel`, `tunnel_alpns`/`open_alpns`), `pw-tunnel`
  (`RelayPool`, `connect_proxy`, and the `ChannelVerifier`/`ChannelBridge`/
  `RwStream` seams used by tests), `pw-identity` (`parse_cert_der`, `RouteToApp`),
  `pw-sso` (`oidc` flow, `ClaimMapping`, `map_roles`).
- **External:** `rustls` (`ServerConfig`, `RootCertStore`, `WebPkiClientVerifier`,
  `Acceptor`, ring crypto provider, `pki_types`), `tokio-rustls`
  (`LazyConfigAcceptor`, `server::TlsStream`), `tokio` (TCP, `copy_bidirectional`,
  `select!`, `spawn`), `tokio-util` (`CancellationToken`), `rustls-pemfile`
  (PEM parsing), `tracing`, `async-trait`. Tests use `rcgen` to mint a CA + server
  + client certs.

## Testing

`auth_proxy.rs`:
- `forwards_bytes_to_upstream_and_back` — request forwarded, canned response
  returned (with the EOF/`shutdown` note explaining `copy_bidirectional`).
- `unreachable_auth_is_unavailable` — dialing a dead port → `Error::Unavailable`.

`web.rs`: `serves_login_page`, `oidc_login_redirects_to_idp` (302 +
`Location: …/authorize?response_type=code`), `unknown_connector_404`,
`login_redirect_builds_authorization_url`, `query_param_extracts_code`.

`lib.rs` ingress/routing (using a `make_pki` CA→server+client cert helper, with a
sentinel-byte success signal robust to TLS 1.2 vs 1.3 timing):
- `empty_cluster_ca_is_rejected` — `Ingress::new(..., None)` → `BadParameter`.
- `tunnel_alpn_without_client_cert_is_rejected` — tunnel ALPN, no cert → rejected.
- `tunnel_alpn_with_valid_client_cert_succeeds` — tunnel ALPN + valid cert → ok.
- `open_alpn_without_client_cert_succeeds` — browser h2, no cert → ok.
- `serve_routes_pathward_auth_to_upstream` — end-to-end ALPN `pathward-auth`
  forwarded to a stub auth upstream and the 200 returned.
- **`full_relay_path_user_through_proxy_to_upstream` (capstone).** Spins up the
  real `serve`, has a relay dial in over `pathward-tunnel-tls` (mTLS) running
  `pw_tunnel::serve_relay` with an `AcceptAny` verifier + `EchoBridge`, waits for
  pool registration, then a user connects over `pathward-proxy-app` and exchanges
  `"hello through relay"` end-to-end through proxy → SSH channel → relay → echo
  upstream and back. This is the cross-component integration of `pw-proxy` +
  `pw-mux` + `pw-tunnel`.

No `#[ignore]`d tests in this service.
