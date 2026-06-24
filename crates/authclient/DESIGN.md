# pw-authclient — Design

## Purpose
`pw-authclient` is the shared client every non-proxy pathwarden service uses to reach the cluster's
auth API. Services never connect to auth directly: they dial the proxy address with TLS ALPN
`pathward-auth`, and the proxy TCP-proxies that connection to the auth service. The client speaks a
minimal hand-rolled HTTP/1.1 over the resulting TLS stream. It also handles CA bootstrap — on first
start a service has no cluster CA, so the very first CA-fetch runs with certificate-chain/hostname
verification disabled, and `set_ca` then upgrades every later call to full mTLS verification.

## Public API

- `const ALPN_AUTH: &[u8] = b"pathward-auth"` (private const, but the trust boundary it defines is
  central to the design).

- `struct Response { pub status: u16, pub body: Vec<u8> }`
  - `pub fn into_result(self) -> Result<Vec<u8>>` — maps the HTTP status to a `pw_errs::Error`:
    `200..=299` → body; `400` → `bad_parameter`; `401` → `unauthenticated`; `403` → `access_denied`;
    `404` → `not_found`; `409` → `already_exists`; `503` → `unavailable`; anything else → `internal`.

- `type ClientAuth = (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)` — an optional client
  certificate chain + key for mTLS.

- `struct Client`
  - `pub fn new(proxy_addr: impl Into<String>, client_auth: Option<ClientAuth>, ca_pem: Option<&[u8]>) -> Result<Self>`
    — `ca_pem == None` selects bootstrap (verification-disabled) mode; pass the client cert/key for
    mTLS once available.
  - `pub fn set_ca(&self, ca_pem: &[u8]) -> Result<()>` — rebuild the TLS config to verify against
    the cluster CA; called after the bootstrap CA fetch. Hot-swaps via `ArcSwap`.
  - `pub async fn do_req(&self, method: http::Method, path: &str, body: &[u8]) -> Result<Response>`
    — convenience wrapper over `do_with_headers` with no extra headers.
  - `pub async fn do_with_headers(&self, method, path, body, headers: &[(&str, &str)]) -> Result<Response>`
    — the core request method; `headers` carries e.g. `Authorization`.

## Architecture & Implementation

### Client state
```rust
pub struct Client {
    proxy_addr: String,
    client_auth: Option<ClientAuth>,
    config: ArcSwap<ClientConfig>,
}
```
The rustls `ClientConfig` is held in an `ArcSwap` so `set_ca` can atomically replace it (bootstrap →
verified) without locking and without affecting an in-flight request. `client_auth` is retained so
`set_ca` can rebuild the config preserving the same client certificate.

### Building the TLS config (`build_config`)
- Uses `rustls::crypto::ring::default_provider()` and
  `ClientConfig::builder_with_provider(...).with_safe_default_protocol_versions()`.
- If `ca_pem` is `Some`, it parses certs with `rustls_pemfile::certs` into a `RootCertStore` and
  calls `with_root_certificates(roots)` — full chain verification.
- If `ca_pem` is `None`, it calls
  `.dangerous().with_custom_certificate_verifier(Arc::new(noverify::NoVerify::new(provider)))` —
  bootstrap mode.
- Client auth: with `Some((chain, key))` it calls `with_client_auth_cert(chain, key.clone_key())`,
  else `with_no_client_auth()`.
- Finally `config.alpn_protocols = vec![ALPN_AUTH.to_vec()]` pins the ALPN to `pathward-auth`.

### Request path (`do_with_headers`)
1. Derive the SNI/Host from `proxy_addr` by splitting off the port (`rsplit_once(':')`), wrapped in
   a `ServerName::try_from`.
2. Build a `TlsConnector::from(self.config.load_full())`, open a `TcpStream::connect(proxy_addr)`,
   and `connect(server_name, tcp)` to complete the TLS handshake. Connection/handshake failures map
   to `Error::unavailable`.
3. Hand-format an HTTP/1.1 request: request line, `Host`, `Content-Length: body.len()`,
   `Connection: close`, then each extra header, then `\r\n`, then the body bytes. Write request +
   body, flush.
4. Read the whole response with `read_to_end` (the server closes the connection — `Connection:
   close`), then `parse_response`.

### Response parsing (`parse_response`)
Finds the `\r\n\r\n` header/body separator, splits head and body, takes the first line, and parses
the status code as the second whitespace-separated token of `HTTP/1.1 <code> <reason>`. Malformed
responses map to `Error::internal`.

### Bootstrap verifier (`noverify.rs`)
`NoVerify` implements `rustls::client::danger::ServerCertVerifier`:
- `verify_server_cert` returns `ServerCertVerified::assertion()` unconditionally — chain and
  hostname validation are intentionally skipped.
- `verify_tls12_signature` / `verify_tls13_signature` still call the real
  `verify_tls12_signature` / `verify_tls13_signature` against the provider's
  `signature_verification_algorithms`, so the handshake signature is genuinely verified and the
  session is cryptographically sound.
- `supported_verify_schemes` delegates to the provider.

This is the Rust analogue of Go's `InsecureSkipVerify` with no custom `VerifyPeerCertificate`. It is
used only for the first CA fetch and never after `set_ca`.

## Key Design Decisions & Rationale

- **ALPN `pathward-auth` as the trust boundary.** All auth traffic is multiplexed through the proxy
  by ALPN; the client always pins this ALPN, so it can never accidentally speak auth to a non-auth
  endpoint, and the proxy can route purely on ALPN.
- **Bootstrap without trust, then upgrade.** A service that has never joined cannot pin the cluster
  CA yet, so the first `/ca/certs` call uses `NoVerify`. Critically, the handshake *signature* is
  still verified (only chain/name are skipped), and verification is disabled for exactly one call —
  `set_ca` swaps in a root-validating config for everything afterward. The danger surface is
  minimized to the single unavoidable trust-on-first-use fetch.
- **`ArcSwap<ClientConfig>` for lock-free hot-swap.** The bootstrap→verified upgrade must not block
  or race concurrent requests; `load_full()` per request reads the current config atomically.
- **Hand-rolled HTTP/1.1.** The auth API surface is tiny; avoiding a full HTTP client keeps the
  dependency footprint and attack surface small. `Connection: close` + `read_to_end` keeps response
  framing trivial (no chunked/keep-alive handling needed).
- **Status-to-error mapping centralized.** `Response::into_result` gives every caller a uniform,
  typed error mapping from auth's HTTP status codes.

## Dependencies

Internal:
- `pw-errs` — `Error`/`Result`, including the status-mapped variants used by `into_result`.

External:
- `tokio` — async TCP (`TcpStream`) and the `AsyncReadExt`/`AsyncWriteExt` I/O used to write the
  request and read the response.
- `tokio-rustls` — `TlsConnector` driving the TLS handshake over the TCP stream.
- `rustls` — `ClientConfig`/`RootCertStore`, the ring crypto provider, `pki_types`
  (`CertificateDer`, `PrivateKeyDer`, `ServerName`), and the `danger` verifier traits implemented by
  `NoVerify`.
- `rustls-pemfile` — parse CA PEM into DER certs for the root store.
- `arc-swap` — `ArcSwap<ClientConfig>` for atomic config replacement.
- `http` — `http::Method` for the request API.

## Testing

Unit tests in `lib.rs` spin up a local `tokio-rustls` TLS server (self-signed via `rcgen`) that
returns a fixed `200` JSON body:
- `client_dials_alpn_and_reads_response` — with the server's self-signed cert pinned as the CA, the
  client connects (matching SNI/SAN `localhost`), GETs `/auth/v1/ca/certs`, and reads status 200 and
  the body.
- `bootstrap_mode_connects_without_known_ca` — with `ca_pem = None`, the `NoVerify` bootstrap
  verifier accepts the unknown self-signed server cert and the request still succeeds.
- `parse_response_extracts_status_and_body` — parses a raw `403 Forbidden` response and confirms
  `into_result` yields `Error::AccessDenied`.
- `set_ca_upgrades_config` — `set_ca` with a valid CA PEM succeeds (config rebuild).
