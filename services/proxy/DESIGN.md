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
built once with the shared hybrid crypto provider (`pw_tls::crypto_provider()`):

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

Requires a possession-derived `TransportContext` with a client-certificate `AuthContext`.
Pathway-scoped certificates select their exact `pathway/<id>` pool key. Other app targets
are resolved through the configured catalog and mapped to a serving relay; Kubernetes
access requires a Kubernetes relay and rejects app/pathway routing scope.

Admission combines current locks and the applicable resource/RBAC checks, commits the
admission audit against the same authority backend, and enrolls a `SessionGuard` before
opening the remote channel. Missing authority, audit, runtime, or required catalog state
fails closed.

Every user channel uses `pool.open(relay_id, cert_der)`, including pathway SSH. The relay
authenticates that header on its verified proxy transport before accepting guarded
`START`/freshness framing. `pw_session::forwarded::relay` owns the user's TLS stream and
the remote channel. Source cancellation sends `STOP`; cleanup requires remote `STOPPED`
before durable acknowledgement. Inner SSH authentication remains mandatory in the guest,
but does not replace source identity or revocation ownership.

### `auth_proxy.rs` — provenance-preserving Auth router bridge

`handle_auth_conn` takes the terminated stream, in-process Auth router, and verified
`TransportContext`. The HTTP bridge removes client-controlled forwarding identity
headers and supplies trusted provenance through request extensions. It does not dial
an unauthenticated plaintext Auth listener.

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

```text
TLS handshake → TransportContext → ALPN dispatch
  Auth                  → in-process Auth router with transport provenance
  Tunnel                → verified role/route → host registry or relay pool
  ProxyApp/ProxySsh/Kube → target + authority checks → audited admission
                        → SessionGuard → authenticated channel + guarded frames
                        → remote service and joined STOPPED acknowledgement
  Web                   → browser router bridge
```

End-to-end (the join, then a user reaching an app):

1. **Relay / pathway / host join (single port via ALPN).** A tunnel dials
   proxy:443 with ALPN `pathward-tunnel-tls`. `LazyConfigAcceptor` sees the tunnel
   ALPN → picks `tunnel_cfg` → mTLS requires+verifies the client cert against the
   cluster CA. `dispatch` → `register_tunnel`, which inspects the verified cert: a
   `pathways-host` role goes to the `HostRegistry`; a `pathway/<id>` route registers
   in the pool under that key; a plain relay registers under its CN. Each non-host
   case runs `connect_proxy` (inner SSH client) → `pool.register(key, handle)`.
2. **User reaches an app or a pathway.** The user presents a client certificate on
   the appropriate access ALPN. Target resolution and fresh authority checks precede
   guard enrollment. The selected channel carries the certificate header and guarded
   framing before application bytes. The guest additionally authenticates inner SSH.
3. **Auth requests** use ALPN `pathward-auth` and the in-process Auth router with the
   verified transport context, not an unauthenticated L4 forwarding hop.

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
- **Guarded channel bridge.** The proxy owns source authority and byte forwarding,
  while authenticated relay handlers own downstream protocols. Explicit remote stopped
  proof connects the two lifetimes; EOF or a detached copy task is not cleanup proof.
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
- **Pathway SSH retains source authority.** It uses the authenticated certificate-header
  and guarded framing path just like app/Kubernetes access. The inner SSH certificate
  proves additional key possession and narrows expiry; it does not bypass proxy revocation.

## Dependencies

- **Internal:** `pw-tls` (shared hybrid rustls crypto provider and client/server config
  primitives), `pw-errs` (`Error`/`Result`), `pw-mux` (ALPN constants, `Route`,
  `route_for`, `is_tunnel`, `tunnel_alpns`/`open_alpns`), `pw-tunnel`
  (`RelayPool`, `connect_proxy`, authenticated certificate-header channel opening),
  `pw-session` (`SessionGuard`, `SessionRuntime`, forwarded ownership protocol),
  `pw-identity` (`TransportContext`, `AuthContext`, authenticated forwarded channels),
  `pw-pathways-remote`
  (`HostRegistry`, `register_host` for the host-agent control tunnel). The stale
  `pw-sso` dependency was **dropped**: the OIDC/SSO flow now lives in `pw-webadmin`,
  reached through the injected web router, not in the proxy.
- **External:** `rustls` (`ServerConfig`, `RootCertStore`, `WebPkiClientVerifier`,
  `Acceptor`, `pki_types`), `tokio-rustls`
  (`LazyConfigAcceptor`, `server::TlsStream`), `tokio` (TCP, `copy_bidirectional`,
  `select!`, `spawn`), `tokio-util` (`CancellationToken`), `rustls-pemfile`
  (PEM parsing), `axum`/`http`/`tower` (the injected web `Router` and the oneshot
  bridge), `tracing`, `async-trait`. Tests use `rcgen` to mint a CA + server +
  client certs.

## Testing

`web.rs` (the bridge): `bridges_request_into_router` (a GET is routed to the
injected app and its HTML returned), `posts_body_through_to_router` (a POST body is
forwarded intact), `oversized_content_length_is_rejected_without_allocating` (a huge
`Content-Length` → 413 before any body read), `no_web_app_returns_503` (`None` web →
minimal 503).

`lib.rs` ingress/routing uses real CA-signed TLS connections. Pathway fixtures register
two separately routed relays using `pw_identity::forwarded::establish` and a guarded
handler. They exercise certificate-header authentication and source-authority framing,
not a raw-channel bypass. Actual inner SSH authentication and process cleanup are
qualified in `services/ssh`.
- `empty_cluster_ca_is_rejected` — `Ingress::new(..., None)` → `BadParameter`.
- `tunnel_alpn_without_client_cert_is_rejected` — tunnel ALPN, no cert → rejected.
- `tunnel_alpn_with_valid_client_cert_succeeds` — tunnel ALPN + valid cert → ok.
- `open_alpn_without_client_cert_succeeds` — browser HTTP/1.1, no cert → ok.
- `serve_routes_anonymous_pathward_auth_in_process` exercises Auth ALPN dispatch through the
  injected router over the ingress connection.
- **`full_relay_path_user_through_proxy_to_upstream`.** Runs the real proxy, authenticated
  forwarded relay, and `AppBridge`; application bytes reach the upstream. A second backend
  replica locks the user, and successful lock completion requires upstream closure.
- **`kube_upgrade_through_proxy_stops_before_cross_replica_lock_success`.** Uses the actual
  `KubeChannelHandler` with an independent local authority backend, verifies impersonation and
  upgraded bidirectional bytes, then requires upstream closure after a source-replica lock.
- **`missing_remote_stopped_proof_errors_without_undoing_lock`.** Holds an upstream socket in
  blocked remote cleanup. Administrative success stays pending; missing STOPPED eventually
  produces an error, while fresh authoritative admission still rejects the locked user.
- **`proxy_ssh_routes_to_specific_pathway_tunnel`.** Registers `pathway/pw-1` and
  `pathway/pw-2` through authenticated forwarded handlers, then proves a user scoped to
  `pathway/pw-1` reaches that relay through the guarded channel path.

No `#[ignore]`d tests in this service.
