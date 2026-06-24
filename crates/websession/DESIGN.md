# pw-websession — Design

## Purpose
Browser web-session management for the proxy's web UI. A web session is an ES256 JWT signed by the
cluster JWT CA **and** backed by a server-side record in the key-value backend. Validation is
two-step: the JWT signature/claims are checked locally (cheap pre-filter), then the backend record is
re-checked so that logout/locks (which delete the record) take effect immediately rather than waiting
for JWT expiry. Validation auto-renews a session that has entered the last 25% of its TTL.
(design.md §3.9; Requirement 14.)

## Public API
- `pub struct Session { id, username, roles: Vec<String>, traits: Traits, issued_at: SystemTime, expires_at: SystemTime, renewed_at: Option<SystemTime>, connector_id: String }`
  - `pub fn needs_renewal(&self, now: SystemTime) -> bool` — true when `now` is at/after the 75% point of the lifetime (or when `expires_at <= issued_at`).
- `pub struct ValidateResult { pub session: Session, pub renewed_token: Option<String> }` — `renewed_token` is set when the session auto-renewed; caller should set a fresh cookie.
- `pub trait SessionManager: Send + Sync` (async_trait):
  - `async fn issue(&self, username: &str, roles: Vec<String>, traits: Traits, ttl: Duration, connector_id: &str) -> Result<(String, Session)>`
  - `async fn validate(&self, token: &str) -> Result<ValidateResult>`
  - `async fn renew(&self, session_id: &str) -> Result<(String, Session)>`
  - `async fn revoke(&self, session_id: &str) -> Result<()>`
  - `async fn revoke_all(&self, username: &str) -> Result<()>`
  - `async fn get_by_id(&self, session_id: &str) -> Result<Session>`
- `pub struct Manager { ... }` — backend-backed, JWT-issuing implementation of `SessionManager`.
  - `pub fn new(backend: Arc<dyn Backend>, jwt_private_pem: &[u8], jwt_public_pems: &[Vec<u8>], cluster: impl Into<String>) -> Result<Self>`
- `const AUDIENCE: &str = "web"` (private).

## Architecture & Implementation
- **Keys.** `Manager::new` builds an `EncodingKey::from_ec_pem` (the cluster JWT CA private key) and a
  `Vec<DecodingKey>` (`DecodingKey::from_ec_pem`) — multiple public PEMs are accepted to support key
  rotation. `cluster` becomes the JWT issuer string.
- **Claims.** Private `struct Claims { sub, jti, iss, aud, iat, exp, roles, traits }`. `jti` is the
  session id, `sub` the username, `aud` is the constant `"web"`.
- **Signing.** `sign()` builds `Claims` from a `Session` and calls
  `jsonwebtoken::encode(Header::new(Algorithm::ES256), …)`.
- **Verifying.** `verify()` constructs `Validation::new(Algorithm::ES256)`, sets the audience to
  `["web"]` and the issuer to the cluster name, then tries each decoding key in turn — returns the
  first successful decode, else `Error::unauthenticated`.
- **Session ids.** `new_session_id()` draws 16 random bytes via `ring::rand::SystemRandom` and hex-
  encodes them.
- **Storage.** `store()` serializes the `Session` to JSON and `backend.put`s it at the key
  `/web_sessions/<id>` with `with_expiry(session.expires_at)` (record TTL matches the JWT exp).
- **Issue.** `build_and_store` sets `issued_at = now`, `expires_at = now + ttl`, signs, stores, and
  returns `(token, session)`.
- **Validate (two-step).** Step 1: `verify` the JWT (no I/O). Step 2: `get_by_id(claims.jti)` — a
  missing record maps to `Error::unauthenticated("session revoked or expired")`. Then if
  `now >= expires_at` returns `unauthenticated("session expired")`. If `session.needs_renewal(now)`,
  it recomputes the original `ttl = expires_at - issued_at`, re-issues under the **same** session id
  via `build_and_store`, sets `renewed_at = Some(now)`, and returns a `renewed_token`; otherwise
  returns the session with `renewed_token = None`.
- **Renew.** `renew(session_id)` loads the record, recomputes the original TTL, and re-issues under
  the same id.
- **Revoke.** `revoke` deletes `/web_sessions/<id>`; treats `Ok(())` and `Error::NotFound` as success.
- **Revoke-all.** `revoke_all(username)` does a `get_range("/web_sessions/", "/web_sessions0", 0)`
  prefix scan, deserializes each record, and deletes those whose `username` matches.
- **Time.** `unix()` converts `SystemTime` to seconds since epoch, defaulting to `0` on error (no
  panics; the crate denies `unwrap`/`expect`/`panic` and forbids `unsafe`).

## Key Design Decisions & Rationale
- **Two-step validation (JWT + record).** The cryptographic JWT check is a cheap local pre-filter; the
  authoritative check is the backend record. This is what makes logout and account locks effective
  immediately — deleting the record invalidates a still-cryptographically-valid JWT. (Tested by
  `revoked_session_fails_validation_even_with_valid_jwt`.)
- **ES256 + multiple decoding keys.** Asymmetric signing lets any node verify with the public PEM;
  accepting several public keys enables zero-downtime CA key rotation.
- **Auto-renew at 75% lifetime.** Long-lived active sessions silently roll forward (under the same id,
  preserving the record key), avoiding mid-session logout, while idle sessions still expire.
- **Issuer + audience pinning.** `aud = "web"` and `iss = cluster` prevent tokens minted for other
  audiences/clusters from being accepted here.

## Dependencies
- Internal: `pw-errs` (`Error`/`Result`), `pw-backend` (`Backend`, `Item`, `MemoryBackend` in tests),
  `pw-identity` (`Traits`).
- External: `jsonwebtoken` (ES256 encode/decode), `ring` (`SystemRandom`), `hex`, `serde`/`serde_json`,
  `async-trait`. Dev: `tokio`, `rcgen` (generates ECDSA P-256 keypairs for tests).

## Testing
- `issue_then_validate_returns_session` — round-trip; fresh session does not renew.
- `revoked_session_fails_validation_even_with_valid_jwt` — record deletion beats valid JWT.
- `tampered_token_is_rejected` — appended byte fails verification.
- `token_from_other_issuer_is_rejected` — a different signing keypair fails to validate.
- `revoke_all_clears_user_sessions` — only the named user's sessions are removed.
- `needs_renewal_threshold` — boundary at the 75% point (299s no, 301s yes for a 400s TTL).
- `validate_auto_renews_near_expiry` — a record aged into the last 25% returns a `renewed_token` with
  a later `expires_at`.
