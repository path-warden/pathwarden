# pw-ca — Design

## Purpose
`pw-ca` is pathwarden's certificate authority. It issues the three credential classes the cluster
needs — TLS client/leaf certificates, SSH user/host certificates, and application JWTs — from
accepted backend authority snapshots. CA private keys are never held in plaintext at rest: they are sealed
with AES-256-GCM (`seal::Encryptor`). The authority supports graceful key rotation: when a key is
rotated, the previous key stays active so verifiers continue to accept signatures from both the old
and new CA during a grace period.

## Public API

Types and trait (all in `lib.rs` unless noted):

- `enum CaType { Ssh, Tls, Jwt }` — the three CA classes the authority manages.
- `struct CertPair { pub cert_pem: String, pub key_pem: String, pub release_ref: ReleaseRef }` —
  the credential, private key, and accepted issuance outcome reference.
- `struct TlsCertReq` — request for a TLS leaf: `username`, `roles: Vec<String>`, `traits: Traits`,
  `cluster`, `ttl: Duration`, `renewable: bool`, `bot_name: Option<String>`,
  `pinned_ip: Option<std::net::IpAddr>`, `route_to_app: Option<RouteToApp>`.
- `struct SshUserReq { username, principals: Vec<String>, ttl }`.
- `struct SshHostReq { node_name, principals: Vec<String>, ttl }`.
- `struct JwtAppReq { username, roles, traits, app_name, session_id, audience, ttl }`.
- `struct AppJwtClaims { sub, roles, traits, app_name, session_id, iss, aud, iat: u64, exp: u64 }`
  — `Serialize`/`Deserialize`; the claim set encoded into app JWTs.

The CA contract:

```rust
#[async_trait]
pub trait Issuer: Send + Sync {
    async fn issue_tls(&self, req: TlsCertReq) -> Result<CertPair>;
    async fn issue_ssh_user(&self, req: SshUserReq) -> Result<CertPair>;
    async fn issue_ssh_host(&self, req: SshHostReq) -> Result<CertPair>;
    async fn issue_jwt_app(&self, req: JwtAppReq) -> Result<(String, SystemTime)>;
    /// All active CA public certs/keys for `t`, newest first (rotation grace).
    async fn ca_certs(&self, t: CaType) -> Result<Vec<String>>;
    /// Begin a rotation: a new key is added while the old remains active.
    async fn rotate(&self, t: CaType, operation_id: &str, actor: &str) -> Result<()>;
    async fn jwt_signer(&self) -> Result<JwtSigner>;
}
```

The concrete authority:

- `struct CertAuthority` — implements `Issuer`.
  - `CertAuthority::load_or_init(cluster, enc, backend, audit).await` — loads or initializes
    persistent CA class state; `enc` seals private material and `audit` must use the same backend.
  - `Issuer::jwt_signer(&self) -> Result<JwtSigner>` — asynchronously pins an opaque JWT signer.
    Private key material stays inside the authority. Signing requires an exact-input, one-shot
    authorization and accepted audit outcome; verification uses `Issuer::ca_certs(CaType::Jwt)`.

Free helpers:

- `pub fn pem_to_der(pem: &str) -> Result<Vec<u8>>` — decode the DER of the first cert in a PEM.
- `pub fn identity_of(req: &TlsCertReq) -> Identity` — build a `pw_identity::Identity` from a TLS
  request's principal fields.
- `credential_origin(backend, audit, fingerprint)` — resolves a verified TLS leaf's SHA-256 DER
  fingerprint to its accepted original operation, credential ID, and expiry. Its
  `authority_conditions()` fence both the index and original operation row at child publication.
  Unknown, rewritten, unaccepted, or mismatched public certificates are rejected.

Sealing (re-exported from `seal`):

- `pub struct Encryptor { pub ephemeral: bool, .. }`
  - `pub fn from_master(master: &[u8]) -> Result<Self>`
  - `pub fn from_env() -> Result<Self>`
  - `pub fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>>`
  - `pub fn open(&self, blob: &[u8]) -> Result<Vec<u8>>`

## Architecture & Implementation

### Accepted authority and credential provenance
`CertAuthority` pins accepted TLS, SSH, and JWT class snapshots from its backend and retains
continuity leases while signing. Private material remains sealed in those snapshots; mutation,
signer claims, and outcomes use conditional backend/audit publication.

A typed TLS outcome publishes `/ca/credential-origins/<sha256(leaf DER)>` in the same accepted
batch and revision as its original `/ca/operations/` row. The index references the actual
operation, credential ID, bounded expiry, and outcome release. `credential_origin` checks the
accepted release, both row revisions, committed operation state, and exact public leaf DER.
Both rows remain downstream publication predicates. SSH certificate-looking text is not a
TLS issuance and cannot create this index.

`pw_credentials` consumes this provenance before authorizing a child. The index is not inferred
from caller claims, a fabricated parent operation ID, or CA key-rotation state.

### Durable clock observations
Clock observers serialize locally and conditionally publish an audited cluster-wide high-water
mark. A concurrent authority winning that conditional write is not a clock anomaly: the loser
re-reads and verifies the committed mark, then samples local time after the read. Up to eight
attempts retain the original genesis fence and any already-observed backward-clock anomaly;
contention exhaustion remains unavailable. A changed genesis, lost continuity, invalid audit
release, or a local clock behind the durable mark never becomes a successful observation.
These retries do not extend certificate, overlap, or trust-view deadlines.

### TLS CA (rcgen)
- CA key: `KeyPair::generate()` (rcgen's default — ECDSA P-256). Self-signed with CN
  `pathwarden <cluster> TLS CA`, `IsCa::Ca(BasicConstraints::Unconstrained)` (`generate_tls_ca`).
- Leaf issuance (`issue_tls`): the CA cert/key are reconstructed from the stored PEM
  (`KeyPair::from_pem` + `CertificateParams::from_ca_cert_pem(...).self_signed(...)`), a fresh leaf
  `KeyPair::generate()` is created, and the leaf is signed via `params.signed_by(&leaf_key,
  &ca_cert, &ca_key)`.
- Subject DN: CN = `username`; cluster is carried in StreetAddress (`DnType::CustomDnType(vec![2,5,
  4,9])`, i.e. OID 2.5.4.9 — rcgen has no named variant); the first role is also placed in
  `OrganizationName` best-effort. A `SanType::DnsName(username)` SAN is added.
- Validity: `not_before = now - 60s` (clock-skew slack), `not_after = now + ttl`, converted via the
  `offset_dt` helper into `time::OffsetDateTime`.
- Identity is embedded as custom X.509 extensions (see OIDs below), each added with
  `CustomExtension::from_oid_content(&oid_vec(OID), content)`. `oid_vec` splits the dotted-string
  OID into `Vec<u64>`.

### SSH CA (ssh-key)
- CA key: `PrivateKey::random(&mut OsRng, Algorithm::Ed25519)`. Stored as sealed OpenSSH-format
  private key plus the OpenSSH public key string (`generate_ssh_ca`).
- Issuance (`issue_ssh`, shared by `issue_ssh_user`/`issue_ssh_host` via a `CertType` argument):
  loads + opens the newest sealed CA key, generates a fresh Ed25519 subject key, then uses
  `ssh_key::certificate::Builder::new_with_random_nonce(...)` with `valid_after = now`,
  `valid_before = now + ttl`. The builder sets `cert_type` (User or Host), `key_id` (username or
  node_name), and each `valid_principal`, then `sign`s with the CA key. Both the cert and subject
  key are returned in OpenSSH text form inside `CertPair` (`cert_pem` actually holds the OpenSSH
  certificate text here).
- User certificates include the CA-signed `authority@pathwarden` extension: JSON-encoded
  original `SshUserReq.checks`, not the signer's temporary CA-snapshot checks. Direct SSH
  admission requires nonempty signed source conditions and combines them with fresh
  subject-lock checks before enrolling its session guard. Host certificates do not carry
  this user-admission extension. Older user credentials without it are refused by the
  guarded direct SSH entry point rather than admitted without live source revocation.

### JWT CA (jsonwebtoken)
- CA key: `KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)` (rcgen). The public key PEM is kept; the
  `kid` is `key_id(public_pem)` — the first 8 bytes of SHA-256 over the public key, hex-encoded
  (`generate_jwt_ca` / `key_id`).
- Issuance (`issue_jwt_app`): opens the newest sealed private key, builds an
  `EncodingKey::from_ec_pem`, constructs `AppJwtClaims` with `iss = cluster`, `iat = now`,
  `exp = iat + ttl`, sets a `Header::new(Algorithm::ES256)` with `header.kid = Some(ca.kid)`, and
  returns `(token, exp_systemtime)`.

### Custom X.509 OIDs (defined in `pw-identity`, used verbatim by `issue_tls`)
| Constant | Value | Carried content |
| --- | --- | --- |
| `OID_TRAITS` | `1.3.9999.1.1` | `traits` as JSON |
| `OID_PINNED_IP` | `1.3.9999.1.2` | pinned IP as string bytes |
| `OID_BOT_NAME` | `1.3.9999.1.3` | bot name bytes |
| `OID_RENEWABLE` | `1.3.9999.1.4` | single byte `1` when renewable |
| `OID_ROUTE_TO_APP` | `1.3.9999.1.5` | `RouteToApp` as JSON |
| `OID_ROLES` | `1.3.9999.1.6` | authoritative `roles` as a JSON array |

`OID_ROLES` is the authoritative role source. `pw-identity`'s comment notes roles live here rather
than in repeated `Subject.O` RDNs because not every X.509 builder preserves duplicate RDNs of the
same type; `O` is still populated best-effort for readability and used as a fallback.

### Rotation & grace
`rotate(t)` generates a new key of class `t` and `push`es it onto the corresponding `Vec` (newest
last); the old key is never removed by this crate. Issuance always uses `.last()` (newest).
`ca_certs(t)` returns every active key, `iter().rev()` so newest is first — verifiers thus receive
both old and new CA material and accept signatures from either during the grace window.

### Key sealing (`seal.rs`)
`Encryptor` derives a 32-byte AES-256-GCM key from a master secret using HKDF-SHA256 (via `ring`):
- `HKDF_SALT = b"pathwarden-static-salt"`, `HKDF_INFO = b"pathwarden ca key sealing v1"`.
- `from_master` runs `Salt::new(HKDF_SHA256, SALT).extract(master).expand([INFO], AES_256_GCM)` and
  fills 32 key bytes into a `LessSafeKey`.
- `from_env` reads `PATHWARD_ENCRYPTION_KEY`; if unset/empty it generates a random 32-byte master
  with `SystemRandom` and sets `ephemeral = true` (caller is expected to warn — cluster state
  sealed under an ephemeral key is unreadable after restart).
- `seal` generates a fresh random `NONCE_LEN` nonce, calls `seal_in_place_append_tag` with empty
  AAD, and returns `nonce || ciphertext || tag`.
- `open` validates length `>= NONCE_LEN + tag_len`, splits the nonce, and `open_in_place`s; failure
  maps to `Error::access_denied("aead open failed (wrong key or tampered)")`.

## Key Design Decisions & Rationale

- **Seal CA private keys at rest.** Keys live only as `Vec<u8>` ciphertext and are opened to
  plaintext PEM/OpenSSH transiently during issuance, then dropped. A leaked process dump or memory
  snapshot of the stored structs yields no usable key without `PATHWARD_ENCRYPTION_KEY`.
- **OID-encoded authoritative roles + identity facts.** Roles, traits, pinned IP, bot name,
  renewable flag, and route-to-app are baked into the certificate as custom extensions, so the
  verifying side reads identity from the cert itself and a client cannot assert privileges it does
  not hold. Roles use a dedicated JSON OID to survive X.509 builders that drop duplicate RDNs.
- **Graceful rotation keeps old keys active.** Returning all active keys newest-first from
  `ca_certs` lets a freshly rotated cluster keep validating in-flight credentials signed by the
  prior CA, avoiding a hard cutover.
- **Ephemeral-key trade-off is explicit.** Missing env key does not fail startup; it yields a
  random key and an `ephemeral` flag, accepting that sealed state is lost on restart.
- **ES256 / P-256 / Ed25519 chosen per class.** TLS and JWT use ECDSA P-256 (small, widely
  supported, fast verify); SSH uses Ed25519 (the modern OpenSSH default).

## Dependencies

Internal:
- `pw-errs` — the shared `Error`/`Result` types.
- `pw-identity` — `Identity`, `Traits`, `RouteToApp`, and the `OID_*` constants embedded into TLS
  certs (single source of truth shared with verifiers).

External:
- `ring` — HKDF-SHA256 key derivation, AES-256-GCM AEAD, SHA-256 for the JWT `kid`, and
  `SystemRandom`.
- `rcgen` (feature `x509-parser`) — TLS CA + leaf generation/signing; also the ECDSA P-256 keypair
  for the JWT CA.
- `ssh-key` (features `ed25519`, `std`) — SSH CA keypair, the certificate `Builder`, and OpenSSH
  encode/decode.
- `jsonwebtoken` — ES256 JWT encoding (`EncodingKey`, `Header`, `encode`).
- `rand_core` (feature `getrandom`) — `OsRng` for SSH key and certificate nonce generation.
- `serde` / `serde_json` — JSON encoding of roles, traits, and route-to-app into OID content, plus
  `AppJwtClaims`.
- `base64` — `pem_to_der` body decoding.
- `hex` — encode the JWT `kid` digest.
- `parking_lot` — `RwLock` guarding the per-class key lists.
- `time` — `OffsetDateTime` for cert validity bounds.

## Testing

Unit tests in `lib.rs` (async, `#[tokio::test]`):
- `tls_roundtrips_every_oid` — issues a TLS cert with all optional fields set and re-parses it via
  `pw_identity::parse_cert_der`, asserting username, roles, cluster, traits, renewable, bot name,
  pinned IP, and route-to-app all round-trip.
- `non_renewable_cert_has_no_renewable_flag` — omitting `renewable`/`bot_name` leaves them absent.
- `tls_rotation_keeps_old_ca_active` — after `rotate(Tls)`, `ca_certs` returns 2 entries and still
  contains the original.
- `jwt_issues_and_decodes` — issues an app JWT, then verifies it with `jsonwebtoken::decode` using
  the public key from `ca_certs(Jwt)` and an ES256 `Validation` with audience set; checks `sub`,
  `app_name`, `iss`.
- `ssh_user_cert_issues_with_principal` — issues an SSH user cert and confirms the principal and
  `CertType::User` via `ssh_key::Certificate::from_openssh`.

Unit tests in `seal.rs`:
- `seal_open_roundtrip`, `wrong_key_fails_to_open` (asserts `Error::AccessDenied`),
  `nonce_is_unique_per_seal` (fresh nonce randomizes ciphertext), and `tampered_blob_rejected`
  (flipping the last byte fails the GCM tag check).
