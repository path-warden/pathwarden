# pw-connector — Design

## Purpose
`pw-connector` owns the connector's credential lifecycle: persisted startup state,
bot renewal, independent application-credential workers, immutable credential
publication, aggregate readiness, and owned local-forward listeners and streams.
The binary supplies configuration, pinned trust, an `IdentityClient`, and shutdown.

The `forward` module builds the verifying `pathward-proxy-app` rustls client
configuration and bridges local TCP connections using the current published
credentials. Each connection is bounded by both its bot and application source expiry.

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
  - `pub fn save(&self, creds: &Credentials) -> Result<()>` — persist each of the four
    files with fsync and atomic replacement, mode 0600.
  - `pub fn load(&self) -> Result<Option<Credentials>>` — returns `Ok(None)` if no cert file exists.
  - `pub fn startup_action(&self, current_token_hash: &str, now: SystemTime) -> Result<StartupAction>`
    — the join-vs-renew decision.

- `enum StartupAction { Join, Renew(Credentials) }` — `Join` requires absent stored
  credentials or an explicit token change. An invalid same-token identity returns an error.

Forward module (`forward`):
- `pub fn proxy_app_client_config(ca_pem, cert_pem, key_pem) -> Result<ClientConfig>` — build a
  rustls client config for the `pathward-proxy-app` path: verify the proxy's server cert against the
  cluster CA (`ca_pem`), present the app cert/key (`cert_pem`/`key_pem`) as the client identity, and
  set ALPN to `pw_mux::ALPN_PROXY_APP`. Fail-closed: errors on zero CA certs, an empty client chain,
  or a missing key; it never calls `.dangerous()` / disables verification.
- `pub async fn bridge(local: TcpStream, proxy_addr, sni, config: Arc<ClientConfig>, expires_at: SystemTime) -> Result<()>` —
  verify proxy TLS and copy bidirectionally only until `expires_at`. The listener
  supplies the minimum bot/application source `not_after`; expiry bounds the TCP
  dial, TLS handshake, and established stream, not just initial admission.

## Architecture & Implementation

### Credential persistence
`CredentialStore::save` writes uniquely named temporary files with `create_new`
and mode 0600, syncs each file, renames it, and syncs the parent directory.
Replacement is atomic per file, not a multi-file generation transaction.
The supervisor validates a complete replacement before saving and atomically
publishing its immutable in-memory snapshot. Restored-source inspection validates
certificate/key integrity, bot/generation binding, and source expiry without
pretending an expired cached view is live. Before workers start, independently
authenticated recovery must provide a current view, verify that it authorizes the
source issuer, and acknowledge it. Neither recovery nor renewal falls back to join.

`load` returns `Ok(None)` when `tls-cert.pem` is absent. Otherwise the key, CA, and
token binding must all be readable. Missing or empty token bindings fail closed
rather than masquerading as an operator-requested token change.

### Credential lifecycle / timing
`Credentials` derives expiry by parsing the embedded certificate, so the renewal logic depends only
on the cert's own `notAfter`, not on any stored metadata:
- `not_after` → `pem_to_der(cert_pem)` → `parse_cert_der(der).not_after`.
- `is_expired(now)` = `now >= not_after`.
- Bot renewal uses the earlier configured interval or certificate-derived renewal
  deadline. After the initial attempt, retryable failures get exactly seven delays:
  1, 2, 4, 8, 16, 32, and 60 seconds. `Retry-After` cannot alter this bot schedule.
- If the initial bot certificate is already due for renewal, applications wait
  for the replacement before starting issuance. Concurrent application issuances
  share a stable bot generation through publication; retries release it during backoff.
- Source expiry preempts scheduled renewal, stalled Auth calls, and backoff.
  The bot worker becomes terminal/unready; it does not invoke token bootstrap.
- Trust recovery uses the same seven-delay bot retry schedule and stays unready
  during dependency failures. Identity/protocol rejection is terminal. Periodic
  refresh runs at half the earlier trust/source lifetime, capped at 60 seconds;
  acknowledgement precedes publication and contributes its own aggregate health.
  Aggregate health checks the held view/source deadline independently of the RPC,
  so a stalled refresh cannot retain readiness until its network timeout.
- Each application refreshes 30 seconds before its certificate expires, with its
  own 2-second exponential backoff capped at 300 seconds. The refresh lead is not
  an expiry cutoff: still-valid credentials continue serving.
- Application expiry clears the published snapshot and makes that slot unready.
  It does not restart an in-flight replacement issuance or shorten its retry
  delay while the bot source remains valid. A verified expired recovery bundle
  completes its old durable operation without installation, allowing a fresh
  operation rather than replaying the expired result.
- Forward admission rejects expired sources; active streams close at the earliest
  captured bot/application expiry. Credential replacement never replays old bytes.

### Startup decision (`startup_action`)
Maps stored state + the current join-token hash to a `StartupAction` (Requirement 7.3):
1. `load()? == None` → `Join` (no credentials yet).
2. Stored `token_hash != current_token_hash` → `Join` (the join token changed; a changed token
   forces a fresh join).
3. With the same token, an expired or unparseable certificate returns an error;
   only a valid certificate produces `Renew(creds)`.

The `token_hash` field is how a changed join token forces a re-join: the connector stores a hash of
the token it joined with, and on startup compares it against the hash of the currently configured
token.

## Key Design Decisions & Rationale

- **Private persistence and coherent publication.** Key files use mode 0600 and
  per-file durable replacement. Readers of the runtime publisher get a complete
  validated credential snapshot, not independently reloaded PEM files.
- **Source expiry, not refresh timing.** Certificate `not_after` bounds use and
  stream lifetime. Renewal margins provide replacement opportunities, never
  additional lifetime or an implicit earlier safety cutoff.
- **Token-hash gate for re-join.** Persisting the join-token hash lets the connector detect that an
  operator rotated the join token and re-join cleanly, rather than trying to renew under stale trust.
- **No implicit rejoin after identity failure.** Expiry, invalid identity,
  generation mismatch, lock, and revocation are terminal. Only absent stored
  credentials or an explicit token change selects startup join.
- **Owned network lifecycle.** The supervisor joins bot/application/listener
  children; shutdown aborts and joins accepted forward tasks.
  Forward listeners wait for initial application credentials before binding, so TCP readiness
  cannot race initial issuance and discard the first request. This wait remains shutdown-cancellable;
  established listeners still revalidate credentials on each accepted connection.
- **Forward config is fail-closed and verification-preserving.** `proxy_app_client_config` always
  builds a verifying client (proxy cert checked against the cluster CA) and rejects malformed/empty
  PEM material up front, so a misconfigured forward fails to build rather than silently dialing
  without verification. Each accepted connection reads immutable current snapshots,
  so renewals are picked up without extending an older stream's captured expiry.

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
- `persisted_identity_failure_never_implicitly_rejoins` covers expired/corrupt
  same-token state, explicit token rotation, and missing token-binding denial.

Controlled-time supervisor tests cover the fixed bot schedule even under
rate limiting, source expiry during stalled Auth and retry waits, independent
application backoff through expiry, and recovery of expired durable results.
Real loopback restart coverage reloads a persisted two-second trust view after
expiry, observes the recovery transport rather than serving cached authority, and
requires cancellation to close that pending transport. An unavailable dependency
keeps startup retrying and unready instead of accepting the cached view.
The server's real recovery-TLS scenario stalls periodic refresh across expiry,
observes `StaleCredential` while the owner stays alive, restores authenticated
recovery and readiness, then requires joined shutdown.

Forward tests use real loopback mTLS, negotiated ALPN, and echoed application
bytes. Separate five-second bot and application credentials prove that valid
credentials inside the 30-second refresh window work, either source expiry
closes the live stream, and subsequent admission never dials the upstream.
