# pw-connector — Design

## Purpose
`pw-connector` owns the connector's (the machine-identity agent's) credential lifecycle: persisting
its short-lived credentials to a destination directory and deciding, at startup, whether to re-join
the cluster or renew existing credentials. It implements the on-disk persistence and the
renew-vs-rejoin decision; the network lifecycle (join → fetch bot roles → impersonate → app
certs → reverse tunnel, plus the renewal loop) is composed elsewhere on top of these primitives
using `pw-authclient` against the auth endpoints.

It also provides the connector's **local-forward** primitives (the `forward` module): building the
`pathward-proxy-app` rustls client config and bridging one accepted plain-TCP connection through the
cluster. The binary owns the listener/accept loop and per-connection credential reload; this crate
owns the (pure, testable) config construction and the single-connection bridge.

## Public API

File names written under the destination directory:
- `tls-cert.pem` (`CERT_FILE`), `tls-key.pem` (`KEY_FILE`), `tls-ca-cert.pem` (`CA_FILE`),
  `token-hash` (`HASH_FILE`).

- `struct Credentials { pub cert_pem: String, pub key_pem: String, pub ca_cert_pem: String, pub token_hash: String }`
  — the connector's on-disk credential set.
  - `pub fn not_after(&self) -> Result<SystemTime>` — the cert's `notAfter`, parsed from the PEM via
    `pw_ca::pem_to_der` + `pw_identity::parse_cert_der`.
  - `pub fn is_expired(&self, now: SystemTime) -> Result<bool>` — `now >= not_after`.
  - `pub fn needs_renewal(&self, now: SystemTime, interval: Duration) -> Result<bool>` —
    `now + interval >= not_after` (within `interval` of expiry, or already expired).

- `struct CredentialStore { dir: PathBuf }`
  - `pub fn new(dir: impl Into<PathBuf>) -> Self`
  - `pub fn save(&self, creds: &Credentials) -> Result<()>` — persist all four files atomically,
    each mode 0600.
  - `pub fn load(&self) -> Result<Option<Credentials>>` — returns `Ok(None)` if no cert file exists.
  - `pub fn startup_action(&self, current_token_hash: &str, now: SystemTime) -> Result<StartupAction>`
    — the join-vs-renew decision.

- `enum StartupAction { Join, Renew(Credentials) }` — `Join` = no valid creds, re-join with the
  token; `Renew(creds)` = valid creds exist, renew immediately and continue.

Forward module (`forward`):
- `pub fn proxy_app_client_config(ca_pem, cert_pem, key_pem) -> Result<ClientConfig>` — build a
  rustls client config for the `pathward-proxy-app` path: verify the proxy's server cert against the
  cluster CA (`ca_pem`), present the app cert/key (`cert_pem`/`key_pem`) as the client identity, and
  set ALPN to `pw_mux::ALPN_PROXY_APP`. Fail-closed: errors on zero CA certs, an empty client chain,
  or a missing key; it never calls `.dangerous()` / disables verification.
- `pub async fn bridge(local: TcpStream, proxy_addr, sni, config: Arc<ClientConfig>) -> Result<()>` —
  open a proxy-app TLS connection to `proxy_addr` (SNI `sni`) and `copy_bidirectional` the local
  plain-TCP stream against it until either side closes.

## Architecture & Implementation

### Credential persistence
`CredentialStore` wraps a single destination directory. `save`:
- `create_dir_all(dir)`, then writes each of the four files via `write_atomic`.
- `write_atomic(path, data)` writes to `path.with_extension("tmp")`, applies mode 0600, then
  `rename`s the temp file over the target. The rename gives atomic visibility (a reader sees either
  the old or the new complete file, never a partial write). Note: there is no explicit `fsync`
  before rename (durability-after-crash is not guaranteed; the module doc calls this "fsync-less").
- `set_mode_0600` uses `std::os::unix::fs::PermissionsExt` to chmod 0600 on Unix; on non-Unix it is
  a no-op.

`load` returns `Ok(None)` when `tls-cert.pem` is absent. Otherwise it reads cert, key, and CA files
(each a `not_found` error if missing) and reads `token-hash` with `.unwrap_or_default()` (a missing
hash file degrades to an empty string rather than failing, e.g. for older installs).

### Credential lifecycle / timing
`Credentials` derives expiry by parsing the embedded certificate, so the renewal logic depends only
on the cert's own `notAfter`, not on any stored metadata:
- `not_after` → `pem_to_der(cert_pem)` → `parse_cert_der(der).not_after`.
- `is_expired(now)` = `now >= not_after`.
- `needs_renewal(now, interval)` = `now + interval >= not_after`. The renewal loop (implemented by
  the caller) calls this to decide when to proactively renew before expiry.

### Startup decision (`startup_action`)
Maps stored state + the current join-token hash to a `StartupAction` (Requirement 7.3):
1. `load()? == None` → `Join` (no credentials yet).
2. Stored `token_hash != current_token_hash` → `Join` (the join token changed; a changed token
   forces a fresh join).
3. Else evaluate `is_expired(now)`: `Ok(true)` (expired) or `Err(_)` (unparseable cert) → `Join`;
   `Ok(false)` → `Renew(creds)`.

The `token_hash` field is how a changed join token forces a re-join: the connector stores a hash of
the token it joined with, and on startup compares it against the hash of the currently configured
token.

## Key Design Decisions & Rationale

- **Atomic, 0600 writes for private key material.** The TLS key and certificate are secrets; writing
  to a temp file + rename prevents a partial/corrupt credential being read mid-write, and mode 0600
  restricts them to the owning user. A reader concurrent with a renewal always gets a coherent set.
- **Expiry derived from the certificate, not side metadata.** Parsing `notAfter` out of the cert
  itself means the renewal decision can never drift from the credential's real validity, and an
  unparseable/corrupt cert is treated as "must re-join" (fail safe).
- **Token-hash gate for re-join.** Persisting the join-token hash lets the connector detect that an
  operator rotated the join token and re-join cleanly, rather than trying to renew under stale trust.
- **Renew-by-default, join-on-doubt.** Any uncertainty (no creds, changed token, expired,
  unparseable) collapses to `Join`; only a clearly valid, same-token, unexpired credential renews.
- **Persistence/decision split from networking.** The credential-store half is pure local-filesystem
  + parsing logic with no async networking, keeping it small and trivially testable; the join/
  impersonate/tunnel/renew-loop orchestration lives in the binary that drives it.
- **Forward config is fail-closed and verification-preserving.** `proxy_app_client_config` always
  builds a verifying client (proxy cert checked against the cluster CA) and rejects malformed/empty
  PEM material up front, so a misconfigured forward fails to build rather than silently dialing
  without verification. The bridge is a thin per-connection primitive so the binary can reload
  credentials per connection and keep working across renewals.

## Dependencies

Internal:
- `pw-errs` — `Error`/`Result`.
- `pw-ca` — `pem_to_der` (used to extract DER from the stored cert before parsing); the forward
  tests (and the credential-store dev-tests) also use `CertAuthority`/`Encryptor`/`Issuer`/
  `TlsCertReq` to mint real CA + leaf certs.
- `pw-identity` — `parse_cert_der`, which yields the parsed cert's `not_after`.
- `pw-mux` — `ALPN_PROXY_APP`, the ALPN the forward client negotiates.

External:
- `tokio` + `tokio-rustls` — the forward `bridge` (TLS connect + `copy_bidirectional`).
- `rustls` + `rustls-pemfile` — the proxy-app client config and PEM parsing.

## Testing

Unit tests in `lib.rs` mint real TLS certs via `pw_ca::CertAuthority` so expiry parsing exercises
the actual cert format:
- `save_and_load_roundtrip` — `save` then `load` returns an identical `Credentials`.
- `saved_files_are_mode_0600` (Unix) — asserts `tls-key.pem` is mode 0600.
- `load_missing_returns_none` — loading from an empty dir yields `None`.
- `needs_renewal_within_interval` — a 10-minute cert needs renewal under a 30-minute interval but
  not under a 1-minute interval, and is not yet expired.
- `startup_action_rejoin_on_token_change` — same token hash → `Renew(_)`; changed hash → `Join`.
- `startup_action_rejoin_on_expired_cert` — a 1-second cert evaluated 120s in the future → `Join`.

Forward-module tests (`forward.rs`, test mod `#[allow(clippy::unwrap_used)]`) mint a real CA + leaf
via `pw_ca`:
- `config_rejects_bad_ca` — non-PEM CA input → "no CA certificates" error.
- `config_rejects_missing_client_cert` — a valid CA block but no client cert → "no client
  certificate" error.
- `config_built_from_issued_creds_negotiates_proxy_app_alpn` — a config built from freshly issued
  credentials has `alpn_protocols == [ALPN_PROXY_APP]`.
