# pw-webauthn — Design

## Purpose
WebAuthn assertion verification and backend-backed credential/challenge storage for the proxy.
**Assertion-only**: credentials are admin-registered (not self-enrolled), and this crate verifies
`navigator.credentials.get()` assertions. `verify_assertion` enforces every WebAuthn gate (rpIdHash,
origin, challenge, type, UP, configured UV, sign-count, ECDSA P-256 signature); `BackendManager`
atomically consumes challenges and advances counters with durable audit acceptance.
(design.md §3.9; Requirement 15.)

## Public API
### `lib.rs`
- `pub struct Credential { id: String /*b64url*/, public_key_cose: Vec<u8>, sign_count: u32, name: String }`
- `pub struct AssertionResponse { credential_id: String, authenticator_data: Vec<u8>, client_data_json: Vec<u8>, signature: Vec<u8> }`
- `pub enum UserVerification { Required, Preferred, Discouraged }` — serialized lowercase; default `Required`.
- `pub struct Challenge { id: String, challenge: Vec<u8>, username: String, expires_at: SystemTime, user_verification: UserVerification }`
- `pub fn compute_rp_id(public_addr: &str) -> String` — strips a numeric `:port` suffix.
- `pub fn expected_origin(rp_id: &str) -> String` → `https://<rp_id>`.
- `pub fn cose_to_sec1(cose: &[u8]) -> Result<Vec<u8>>` — COSE EC2 P-256 key → SEC1 uncompressed point.
- `pub fn check_sign_count(new_count: u32, stored: u32) -> Result<()>`.
- `pub fn verify_assertion(credential: &Credential, expected_challenge: &[u8], rp_id: &str, response: &AssertionResponse, user_verification: UserVerification) -> Result<u32>` — returns the verified new counter.

### `manager.rs` (re-exported from crate root)
- `pub struct CredId { id: String, name: String }` — id + device name only (no public key), for the browser `allowCredentials` array.
- `pub trait Manager: Send + Sync` (async_trait):
  - `store_credential(&self, username, credential) -> Result<()>`
  - `list_credentials(&self, username) -> Result<Vec<Credential>>`
  - `credential_ids(&self, username) -> Result<Vec<CredId>>`
  - `delete_credential(&self, username, cred_id) -> Result<()>`
  - `has_credentials(&self, username) -> Result<bool>`
  - `new_challenge(&self, username) -> Result<Challenge>`
  - `verify_and_consume(&self, username, challenge_id, response: AssertionResponse, ceremony: Ceremony) -> Result<CeremonyReceipt>`
- `Ceremony` binds an authenticated `operation_id`, immutable `request_binding`, maximum `expires_at`, and current authority `checks`.
- `CeremonyReceipt` returns the original committed `expires_at`; retries cannot extend it.
- `BackendManager::new(backend: Arc<dyn Backend>, rp_id: impl Into<String>, audit: Arc<dyn Log>, user_verification: UserVerification)` requires audit bound to the same backend for ceremony commits.
- `const CHALLENGE_TTL: Duration = 120s` (private).

## Architecture & Implementation
### Assertion verification (`verify_assertion`)
1. Parse `client_data_json` into a private `ClientData { typ, challenge, origin }`. Require
   `typ == "webauthn.get"`, `origin == expected_origin(rp_id)` (i.e. `https://<rp_id>`), and that the
   base64url-decoded `challenge` byte-equals `expected_challenge`. Failures map to specific
   `Error::access_denied` reasons (`origin_mismatch`, `challenge_mismatch`).
2. Require `authenticator_data.len() >= 37`. Compute `rpIdHash = SHA-256(rp_id)` via `ring::digest`
   and require it to equal `authenticator_data[..32]`, else `rpIdHash_mismatch`.
   Require the signed UP flag in byte 32 for every policy and UV when verification is `Required`.
3. Read the big-endian sign count from `authenticator_data[33..37]` and run `check_sign_count`.
4. Build `signed = authenticator_data || SHA-256(client_data_json)`. Convert the stored COSE key to a
   SEC1 point and verify with `ring::signature::UnparsedPublicKey::new(ECDSA_P256_SHA256_ASN1, sec1)`
   `.verify(signed, signature)`. Failure → `signature_invalid`. On success returns the new sign count.

- `compute_rp_id`: `rsplit_once(':')` and strip the host part only when the suffix is all ASCII digits
  and non-empty (avoids mangling values that aren't host:port).
- `cose_to_sec1`: decodes the COSE_Key CBOR with `ciborium`, walks the map, reads label `-2` (x) and
  `-3` (y) as 32-byte coordinates, and returns `0x04 || x || y`. Missing/short coordinates →
  `bad_parameter`.
- `check_sign_count`: `Ok` if both counts are 0 (authenticator without counter support) or if
  `new > stored`; otherwise `access_denied("sign_count_not_increasing")`.
- `b64url_decode`: `URL_SAFE_NO_PAD`, trimming any trailing `=`.

### Storage (`BackendManager`)
- Key layout: credentials at `/webauthn/credentials/<user>/<cred_id>` (**no TTL**); challenges at
  `/webauthn/challenges/<user>/<id>` (2-minute TTL via `Item::with_expiry`).
- `store_credential` / `list_credentials` JSON-serialize `Credential`; listing uses a
  `get_range(prefix, "/webauthn/credentials/<user>0", 0)` prefix scan and skips records that fail to
  deserialize. `credential_ids` maps to `CredId { id, name }`. `has_credentials` = non-empty list.
- `delete_credential` treats `Error::NotFound` as success.
- `new_challenge`: 16 random hex bytes for the id, 32 random bytes for the challenge value (both from
  `ring::rand::SystemRandom`), `expires_at = now + 120s`; stored with matching backend expiry.
- `verify_and_consume` checks challenge ownership, identifier, expiry, credential identity, and the
  strongest of captured/current UV requirements. One audit-backed conditional batch checks the
  live challenge and credential revisions and caller authority, advances the counter, deletes the
  challenge, and stores the result at `/webauthn/ceremonies/<operation_id>`. Both-zero counters still
  require this single-use challenge transition. Competing replicas cannot both commit.
- The result's expiry is the authenticated caller's credential bound, not the short assertion
  submission window. A retry must match subject, challenge, full assertion hash, request binding,
  RP and policy; it rechecks current authority and returns only the original unexpired receipt.
  No assertion bytes or private credentials are stored in the audit event.
- Failure before commit leaves the challenge/counter untouched. Lost commit responses reconcile
  by operation ID without a second transition. Expired results cannot resurrect consumed challenges.

## Key Design Decisions & Rationale
- **Assertion-only.** Credentials are admin-provisioned, so the crate intentionally implements only
  `get()` verification — no attestation/registration ceremony, narrowing the attack surface.
- **Port-stripped RP ID.** A port in the RP ID is the classic cause of "rpIdHash mismatch";
  `compute_rp_id` strips it so the server's `rpIdHash` matches what the browser computed.
- **Strict sign-count.** Sign count must strictly increase (replay/clone defense). Both-zero is the
  documented exception for authenticators that don't implement a counter.
- **Origin + challenge + type checks.** Defends against phishing/cross-origin and replay; the challenge
  is server-issued, single-use, and consumed on success.
- **Challenge consume-on-success + 2m TTL.** A verified challenge is deleted (one-time use); unused
  challenges expire quickly via backend TTL. Credentials carry no TTL (long-lived registrations).

## Dependencies
- Internal: `pw-errs`, `pw-backend` (conditional batches and expiry), `pw-audit` (atomic acceptance).
- External: `ring` (SHA-256 + ECDSA P-256 verify, `SystemRandom`), `ciborium` (COSE CBOR decode),
  `base64` (`URL_SAFE_NO_PAD`), `hex`, `serde`/`serde_json`, `async-trait`. Dev: `tokio`.
- `#![deny(clippy::unwrap_used, expect_used, panic)]`, `#![forbid(unsafe_code)]`.

## Testing
- `lib.rs`: tests build real ES256 signatures with `ring` (`EcdsaKeyPair`), a fixture COSE key from a
  SEC1 point, and synthetic `authenticatorData`/`clientDataJSON`. Cover: `compute_rp_id` strips port;
  valid assertion returns the new count; rejection of wrong origin, wrong challenge, rpIdHash mismatch,
  non-increasing sign count, tampered signature; and the both-zero sign-count exception.
- `src/tests/ceremonies.rs` drives real signed assertions through `Manager` and shared
  `MemoryBackend`/`BackendLog`: replica races, competing counter transitions, counterless single
  use, before/after-commit faults, immutable retry bounds, current authority, captured/current UV
  requirements, and expired-result rejection with fresh-ceremony recovery.
