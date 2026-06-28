# proxy (pw-proxy) — Design

## Purpose

The proxy is pathwarden's single public ingress: it listens on one port (443 in
production) and routes every inbound TLS connection by its negotiated **ALPN** to
the right handler, applying a **per-connection** client-certificate policy. Tunnel
connections from relays get strict mutual TLS (require + verify a relay client
cert against the cluster CA); browsers and app/ssh/kube clients get an
optional-client-cert config. From there it dispatches: `pathward-auth` →
TCP-forward to the auth service; `pathward-tunnel(-tls)` → register the inbound
reverse tunnel — and, **driven by the verified peer cert**, route it to the host
registry, a pathway pool key, or the relay pool (see `register_tunnel`);
`pathward-proxy-{app,ssh,kube}` → open a channel through a relay *or* a specific
pathway tunnel and bridge the user stream to it; `h2`/`http/1.1` → bridge the
whole browser connection into the unified Axum web app (login/SSO + admin console)
built in `pathward-server`. It terminates TLS for everything and owns no app protocol
logic beyond routing — the relay's verifier resolves upstream targets. The
Pathways dispatch/routing additions below are cert-driven and additive: when no
pathway route is present the original relay registration and single-relay routing
are used unchanged.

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
    hosts: Option<Arc<pw_pathways_remote::HostRegistry>>,   // Pathways host-agent registry (None disables host dispatch)
    web: Option<axum::Router>,                              // unified web app (login+console) from pathward-server (None => 503)
    shutdown: tokio_util::sync::CancellationToken,
) -> Result<()>;

// auth_proxy.rs
pub async fn handle_auth_conn<S>(client: S, auth_addr: &str) -> Result<()>
where S: AsyncRead + AsyncWrite + Unpin;

// web.rs — browser ingress bridge into the injected Axum web app.
pub async fn serve_web<S>(stream: S, web: Option<axum::Router>) -> Result<()>
where S: AsyncRead + AsyncWrite + Unpin;
```

Internal (`lib.rs`): `dispatch`, `register_tunnel`, `route_relay`, `bind_listener`.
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
errors are logged and skipped; the loop exits cleanly on cancellation. `serve`
also threads an optional `hosts: Option<Arc<pw_pathways_remote::HostRegistry>>`
through to `dispatch` for the Pathways host-agent path, and an optional
`web: Option<axum::Router>` — the unified web app (login+console) assembled in
`pathward-server` — which `dispatch` hands to the Web-ALPN branch (the prior
`console` parameter is renamed to `web`). Both are cloned per accepted connection.

`dispatch` maps `accepted.alpn()` through `pw_mux::route_for` to a `Route`:

- `Route::Auth` → `auth_proxy::handle_auth_conn(stream, auth_addr)`.
- `Route::Tunnel` → `register_tunnel(accepted, pool, hosts)` (cert-driven
  dispatch: host registry, pathway pool key, or relay pool — see below).
- `Route::ProxyApp | ProxySsh | ProxyKube` → `route_relay(accepted, pool, route)`
  (all three bridge through a relay *or* pathway channel; the relay's verifier
  resolves the target — app upstream, node SSH service, or kube API — from the
  cert, while a pathway-routed cert targets a specific pathway tunnel).
- `Route::Web` → `web::serve_web(stream, web)` — bridge the browser connection into
  the injected `axum::Router` (login/SSO + console); `None` yields a minimal 503.
- `None` → log "unrecognized ALPN".

### `register_tunnel` — cert-driven inbound-tunnel registration

Requires a client cert (`peer_cert_der()` else `Error::access_denied`). It parses
the cert via `pw_identity::parse_cert_der(&der)` and dispatches on the **verified
cert content** (not on any request body) into one of three destinations:

1. **`pathways-host` role → host registry.** If `cert.identity.roles` contains
   `"pathways-host"`, the connection is a host agent's control tunnel. The
   `hosts` registry must be configured (`Error::unavailable` otherwise) and the CN
   must be non-empty (`Error::access_denied`). It runs `pw_tunnel::connect_proxy`,
   wraps the handle in an `Arc`, and `pw_pathways_remote::register_host(registry,
   cn, handle, BTreeMap::new(), 0)` — handing the host agent's tunnel to the
   Pathways control plane for provisioning RPC. Returns early.
2. **`route_to_app` of `pathway/<id>` → pathway pool key.** Otherwise it computes
   `relay_id` from the cert: if `cert.route_to_app` is `Some(route)` whose
   `route.name` starts with `pathway/`, the key is that route name (the in-VM
   agent's delegated cert routes itself to its pathway); else it is the CN.
3. **Otherwise → relay pool (original behavior).** A plain relay cert yields its
   CN as the `relay_id`.

For cases 2 and 3 it rejects an empty `relay_id` (`Error::access_denied`), runs
`pw_tunnel::connect_proxy(accepted.stream)`, and `pool.register(relay_id,
Arc::new(handle))` — so pathway tunnels and relay tunnels share one pool, keyed by
`pathway/<id>` and `cluster/node` respectively. The non-pathway, non-host path is
exactly the prior `register_relay` logic, so existing relays register unchanged.

### `route_relay` — user → channel → relay/pathway → upstream

Requires the caller's client cert (`peer_cert_der()`). It parses the cert and
computes an optional `pathway_target = cert.route_to_app.name` filtered to names
starting with `pathway/`. Routing then forks:

- **Pathway-routed cert.** If `pathway_target` is `Some(name)`, the pool must hold
  a live tunnel for it (`pool.contains(name)` else `Error::unavailable("no live
  tunnel for {name}")`); `relay_id = name`. For **SSH into a pathway**
  (`route == Route::ProxySsh`) it opens a header-free channel via
  `pool.open_raw(&relay_id)` — the user's SSH client cert is the in-VM credential,
  validated in-guest, so no proxy cert header is written. For **app** access it
  keeps the cert-header path (`pool.open(&relay_id, &der)`) for relay-side
  re-verification.
- **No pathway route (plain app fallback, retained).** `relay_id = pool.any()`
  (interim single-relay routing; `Error::unavailable` if none) and `pool.open(
  &relay_id, &der)` carries the caller's cert DER as the length-prefixed header.

Either way it converts the channel to a stream (`channel.into_stream()`) and
`tokio::io::copy_bidirectional(&mut accepted.stream, &mut chan_stream)` to splice
the user's TLS stream to the channel. The relay/pathway side then bridges (or, for
pathway SSH, terminates the in-VM SSH session) to the real upstream.

### `auth_proxy.rs` — plaintext forward to the auth service

The auth service runs no TLS of its own. `handle_auth_conn` dials `auth_addr`
(`TcpStream::connect`, `Error::unavailable` on failure) and
`copy_bidirectional`s the already-terminated TLS stream to it until either side
closes. The proxy is a pure L4 splice here; HTTP semantics live in the auth
service.

### `web.rs` — browser ingress bridge into the Axum web app

The bespoke single-shot web responder (and the OIDC connector, login/portal HTML,
and SSO callback handling it carried) has been **retired** from the proxy and moved
into `pw-webadmin`, which builds the unified web app. `web.rs` is now purely a
*bridge*: it adapts one terminated-TLS browser connection into an injected
`axum::Router` via a `tower` oneshot.

`serve_web(stream, web: Option<axum::Router>)`:
1. Reads the request head byte-by-byte until `\r\n\r\n`, capped at 16 KiB.
2. Parses the request line (method + path) from the head.
3. If `web` is `None`, writes a minimal `503 Service Unavailable` and returns.
4. Otherwise reads the request body. The body length is bounded by the
   `MAX_BODY_BYTES` cap (1 MiB): if the client's `Content-Length` exceeds it the
   request is rejected with `413 Payload Too Large` **before any body allocation**,
   so an attacker-controlled `Content-Length` cannot drive an unbounded allocation
   (login forms and admin JSON are tiny). The declared length is then `read_exact`.
5. `bridge` rebuilds an `http::Request` (method, path, forwarded headers minus the
   framing `connection`/`content-length`, body), runs it through the router via
   `router.oneshot(req)`, and writes the response back over the stream with
   `Connection: close` and a recomputed `Content-Length` (response framing headers
   from the router are dropped and re-derived). The response body is bounded when
   collected (8 MiB cap).

All routing — login, SSO/OIDC, portal, the admin console — now lives behind that
router in `pw-webadmin`/`pathward-server`; the proxy no longer knows any of those
paths and carries no SSO or HTML logic.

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
 dial auth   parse cert, dispatch:     pathway route? →        serve_web   log
 + copy      host role→host registry   contains(key); ssh→     (bridge     drop
 bi-dir      pathway/<id>→pool key      open_raw, app→open;     into axum
             else CN→pool.register     else pool.any()→open;    web app)
                                       copy_bidirectional
                                       user.stream <-> channel
```

End-to-end (the join, then a user reaching an app):

1. **Relay / pathway / host join (single port via ALPN).** A tunnel dials
   proxy:443 with ALPN `pathward-tunnel-tls`. `LazyConfigAcceptor` sees the tunnel
   ALPN → picks `tunnel_cfg` → mTLS requires+verifies the client cert against the
   cluster CA. `dispatch` → `register_tunnel`, which inspects the verified cert: a
   `pathways-host` role goes to the `HostRegistry`; a `pathway/<id>` route registers
   in the pool under that key; a plain relay registers under its CN. Each non-host
   case runs `connect_proxy` (inner SSH client) → `pool.register(key, handle)`.
2. **User reaches an app or a pathway.** User connects with ALPN
   `pathward-proxy-{app,ssh,kube}` and a client cert → `open_cfg` accepts →
   `dispatch` → `route_relay`. If the cert carries a `pathway/<id>` route, the
   proxy routes to that pathway's pool key (SSH uses `open_raw`; app keeps the
   cert-header `open`); otherwise it falls back to `pool.any()` + `pool.open` with
   the cert-DER header. Either way `copy_bidirectional` splices the user's TLS
   stream to the channel; the relay/pathway bridges to the upstream both ways.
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
- **Browser ingress is a bridge, not a web server.** The proxy no longer hand-rolls
  HTML/SSO responses; it reads one HTTP/1.1 request off the terminated TLS stream and
  oneshots it into the unified `axum::Router` built in `pathward-server` (login +
  console), writing the response with `Connection: close`. This keeps all web/SSO
  logic in one place (`pw-webadmin`) and out of the ingress, and let the stale
  `pw-sso` dependency be dropped. A `None` router yields a minimal 503, and the body
  is capped at `MAX_BODY_BYTES` (1 MiB → 413) so a client `Content-Length` cannot
  force an unbounded allocation in the ingress.
- **ALPN routing table in `pw_mux`.** Centralizing ALPN constants, `route_for`,
  `is_tunnel`, and the tunnel/open ALPN lists keeps ingress policy and dispatch in
  sync and testable in isolation.
- **Cert-driven, not body-driven, tunnel dispatch.** `register_tunnel` decides
  host-agent vs. pathway vs. relay purely from the already-verified peer cert
  (role + `route_to_app`), never from a request body. The cert is authenticated by
  the cluster CA at the mTLS handshake, so trusting its claims needs no second
  channel and cannot be spoofed by payload. Pathway tunnels reuse the same
  `RelayPool`, keyed by `pathway/<id>`, so no parallel registry is introduced.
- **SSH-into-pathway uses `open_raw`; app keeps the cert header.** A pathway SSH
  session is authenticated *in the guest* by the user's SSH client cert, so the
  proxy must not prepend its app-cert header — it opens a raw channel and splices.
  App access still writes the cert header for relay-side re-verification. Both are
  additive on top of the unchanged plain-app `pool.any()` fallback.

## Dependencies

- **Internal:** `pw-errs` (`Error`/`Result`), `pw-mux` (ALPN constants, `Route`,
  `route_for`, `is_tunnel`, `tunnel_alpns`/`open_alpns`), `pw-tunnel`
  (`RelayPool`, `connect_proxy`, and the `ChannelVerifier`/`ChannelBridge`/
  `RwStream` seams used by tests, plus `ChannelHandler`/`serve_relay_with` and
  `RelayPool::{contains, open_raw}` for the pathway path), `pw-identity`
  (`parse_cert_der`, `RouteToApp`, `OID_ROUTE_TO_APP`), `pw-pathways-remote`
  (`HostRegistry`, `register_host` for the host-agent control tunnel). The stale
  `pw-sso` dependency was **dropped**: the OIDC/SSO flow now lives in `pw-webadmin`,
  reached through the injected web router, not in the proxy.
- **External:** `rustls` (`ServerConfig`, `RootCertStore`, `WebPkiClientVerifier`,
  `Acceptor`, ring crypto provider, `pki_types`), `tokio-rustls`
  (`LazyConfigAcceptor`, `server::TlsStream`), `tokio` (TCP, `copy_bidirectional`,
  `select!`, `spawn`), `tokio-util` (`CancellationToken`), `rustls-pemfile`
  (PEM parsing), `axum`/`http`/`tower` (the injected web `Router` and the oneshot
  bridge), `tracing`, `async-trait`. Tests use `rcgen` to mint a CA + server +
  client certs.

## Testing

`auth_proxy.rs`:
- `forwards_bytes_to_upstream_and_back` — request forwarded, canned response
  returned (with the EOF/`shutdown` note explaining `copy_bidirectional`).
- `unreachable_auth_is_unavailable` — dialing a dead port → `Error::Unavailable`.

`web.rs` (the bridge): `bridges_request_into_router` (a GET is routed to the
injected app and its HTML returned), `posts_body_through_to_router` (a POST body is
forwarded intact), `oversized_content_length_is_rejected_without_allocating` (a huge
`Content-Length` → 413 before any body read), `no_web_app_returns_503` (`None` web →
minimal 503).

`lib.rs` ingress/routing (using a `make_pki` CA→server+client cert helper, with a
sentinel-byte success signal robust to TLS 1.2 vs 1.3 timing). For the pathway
path, `Pki::cert_with_route(cn, route_name)` mints a CA-signed client cert carrying
`OID_ROUTE_TO_APP` = a `pathway/<id>` route (mirroring how `pw_ca` encodes the
extension as JSON under the custom OID), and a `RawEchoHandler` `ChannelHandler`
stands in for the in-VM `serve_ssh` server so the proxy's pathway routing +
`open_raw` path is exercised without the russh cert-auth round-trip (covered in
`services/ssh`). The `serve` calls in these tests pass `None` for the host registry
except where the host path is under test.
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
- **`proxy_ssh_routes_to_specific_pathway_tunnel` (pathway capstone).** Brings up
  the real `serve`, then registers **two** in-VM agents over `pathward-tunnel-tls`
  with certs routed to `pathway/pw-1` and `pathway/pw-2` (each running
  `serve_relay_with(RawEchoHandler)`); asserts the pool keys them as `pathway/pw-1`
  and `pathway/pw-2` via `pool.contains`. A user then connects over
  `pathward-proxy-ssh` with a cert routed to `pathway/pw-1` and echoes
  `"ssh-bytes-to-pw1"` end-to-end, proving the proxy routes to the *right* pathway
  tunnel (not the other live one) and uses the header-free `open_raw` path.

No `#[ignore]`d tests in this service.
