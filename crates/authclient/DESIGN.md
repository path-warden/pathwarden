# pw-authclient — Design

## Purpose
`pw-authclient` is the shared client every non-proxy pathwarden service uses to reach the cluster's
auth API. Services never connect to auth directly: they dial the proxy address with TLS ALPN
`pathward-auth`, and the proxy TCP-proxies that connection to the auth service. The client speaks a
minimal hand-rolled HTTP/1.1 over the resulting TLS stream. Enrollment starts with a configured,
nonempty root CA bundle; the proxy chain and hostname are verified before any join credential is
sent. There is no unverified discovery mode or inherited system-root fallback.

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
  - `pub fn new(proxy_addr: impl Into<String>, client_auth: Option<ClientAuth>, ca_pem: &[u8]) -> Result<Self>`
    — requires a parseable, nonempty configured CA bundle; client certificate/key remain optional
    for the scoped enrollment request and are required by authenticated operations.
  - `with_server_name(name)` selects the verified TLS name independently of the dial address.
    `RecoveryClient` exposes the same builder. Neither changes the trust roots or HTTP authority.
  - `pub fn set_ca(&self, ca_pem: &[u8]) -> Result<()>` — atomically replace verified trust with
    another validated bundle, preserving client identity. Obtain refresh material over an already
    authenticated channel.
  - `pub async fn do_req(&self, method: http::Method, path: &str, body: &[u8]) -> Result<Response>`
    — convenience wrapper over `do_with_headers` with no extra headers.
  - `pub async fn do_with_headers(&self, method, path, body, headers: &[(&str, &str)]) -> Result<Response>`
    — the core request method; `headers` carries e.g. `Authorization`.
  - `authenticated_ca_bundle()` fetches active CA material over the configured verified channel.
  - `join_relay(&JoinCtx)` sends the same typed method/target contract used by Auth and binds its
    recovery operation ID to the credential, target kind, canonical name, and method.

## Architecture & Implementation

### Client state
The rustls `ClientConfig` is held in an `ArcSwap` so CA refresh can atomically replace verified
trust without locking or affecting an in-flight request. Client certificate/key material is retained
to rebuild the configuration without changing identity.

### Building the TLS config (`build_config`)
- Uses `rustls::crypto::ring::default_provider()` and
  `ClientConfig::builder_with_provider(...).with_safe_default_protocol_versions()`.
- Parses the mandatory CA PEM with `rustls_pemfile::certs` into a `RootCertStore`, rejects an empty
  store, and uses `with_root_certificates(roots)` for chain and hostname verification.
- Client auth: with `Some((chain, key))` it calls `with_client_auth_cert(chain, key.clone_key())`,
  else `with_no_client_auth()`.
- Finally `config.alpn_protocols = vec![ALPN_AUTH.to_vec()]` pins the ALPN to `pathward-auth`.

### Request path (`do_with_headers`)
1. Use the explicitly configured TLS name when present; otherwise derive it from `proxy_addr`.
   Validate it as a rustls `ServerName`. The HTTP Host remains the proxy address authority.
2. Build a `TlsConnector::from(self.config.load_full())`, open a `TcpStream::connect(proxy_addr)`,
   and `connect(server_name, tcp)` to complete the TLS handshake. TCP failures and stage deadlines
   remain retryable outages. `pw_tls::transport_error` preserves identity/protocol rejection as
   `Error::Unauthenticated`, including alerts received while writing or reading after the handshake.
3. Hand-format an HTTP/1.1 request: request line, `Host`, `Content-Length: body.len()`,
   `Connection: close`, then each extra header, then `\r\n`, then the body bytes. Write request +
   body, flush.
4. Read the whole response with `read_to_end` (the server closes the connection — `Connection:
   close`), then `parse_response`.
   Join, renewal, and trust-refresh adapters use `FailureClass::from_error`; they must not erase a
   permanent identity, configuration, or protocol failure into `Transient`.

### Response parsing (`parse_response`)
Finds the `\r\n\r\n` header/body separator, splits head and body, takes the first line, and parses
the status code as the second whitespace-separated token of `HTTP/1.1 <code> <reason>`. Malformed
responses map to `Error::internal`.

## Key Design Decisions & Rationale

- **ALPN `pathward-auth` as the trust boundary.** All auth traffic is multiplexed through the proxy
  by ALPN; the client always pins this ALPN, so it can never accidentally speak auth to a non-auth
  endpoint, and the proxy can route purely on ALPN.
- **Configured trust before enrollment.** Operators provision the root CA out of band; local
  bootstrap writes `ca-cert.pem` beside the admin credentials. An authenticated join may return
  active CA material, but cannot establish the initial trust anchor.
- **`ArcSwap<ClientConfig>` for lock-free CA refresh.** `load_full()` reads one verified
  configuration per request; refresh does not race a mutable TLS configuration.
- **Hand-rolled HTTP/1.1.** The auth API surface is tiny; avoiding a full HTTP client keeps the
  dependency footprint and attack surface small. `Connection: close` + `read_to_end` keeps response
  framing trivial (no chunked/keep-alive handling needed).
- **Status-to-error mapping centralized.** `Response::into_result` gives every caller a uniform,
  typed error mapping from auth's HTTP status codes.

## Dependencies

Internal:
- `pw-errs` — `Error`/`Result`, including the status-mapped variants used by `into_result`.
- `pw-lifecycle` — closed retry/terminal classification shared with process supervisors.
- `pw-tls` — common TLS transport classification, including post-handshake alerts.

External:
- `tokio` — async TCP (`TcpStream`) and the `AsyncReadExt`/`AsyncWriteExt` I/O used to write the
  request and read the response.
- `tokio-rustls` — `TlsConnector` driving the TLS handshake over the TCP stream.
- `rustls` — `ClientConfig`/`RootCertStore`, the ring crypto provider, and `pki_types`
  (`CertificateDer`, `PrivateKeyDer`, `ServerName`).
- `rustls-pemfile` — parse CA PEM into DER certs for the root store.
- `arc-swap` — `ArcSwap<ClientConfig>` for atomic config replacement.
- `http` — `http::Method` for the request API.

## Testing

Unit tests in `lib.rs` spin up a local `tokio-rustls` TLS server (self-signed via `rcgen`) that
returns a fixed `200` JSON body:
- `client_dials_alpn_and_reads_response` — with the server's self-signed cert pinned as the CA, the
  client connects (matching SNI/SAN `localhost`), GETs `/auth/v1/ca/certs`, and reads status 200 and
  the body.
- `bootstrap_requires_configured_ca` rejects missing configured trust.
- `wrong_configured_ca_blocks_join_transport` exercises a real TLS server signed by an unrelated
  CA and proves typed enrollment returns permanent invalid identity before HTTP admission.
- `rejected_client_certificate_is_terminal_during_auth_request` requires real mTLS and rejects an
  unrelated client certificate; Auth trust refresh reports permanent identity failure, not an outage.
- `parse_response_extracts_status_and_body` — parses a raw `403 Forbidden` response and confirms
  `into_result` yields `Error::AccessDenied`.
