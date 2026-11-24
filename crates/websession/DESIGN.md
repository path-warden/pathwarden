# pw-websession — Design

## Purpose
`pw-websession` manages browser sessions as ES256 JWTs backed by accepted server-side records.
JWT verification is a cryptographic pre-filter; the authoritative check loads the record and verifies
its accepted audit release and exact backend revision. Revocation therefore wins immediately, and a
rewritten record cannot resurrect an older token. Issuance and renewal are durable, operation-ID
keyed workflows that recover their original result after a lost response.

Grant redemption and persisted session deadlines are rounded down to durable millisecond
precision before both record serialization and item expiry are constructed. Exact expiry,
revision, and source-binding checks remain mandatory; SQLite round-tripping must not reject
an otherwise accepted browser login. Canonicalization never extends source or policy authority.

## Public API
```rust
pub struct Session {
    pub id: String,
    pub username: String,
    pub roles: Vec<String>,
    pub traits: Traits,
    pub issued_at: SystemTime,
    pub expires_at: SystemTime,
    pub renewed_at: Option<SystemTime>,
    pub connector_id: String,
    pub release_ref: ReleaseRef,
}

pub fn needs_renewal(&self, now: SystemTime) -> bool;
pub struct ValidateResult { pub session: Session, pub renewed_token: Option<String> }
```

`SessionManager` methods are:
```rust
async fn issue(&self, operation_id: &str, username: &str, roles: Vec<String>, traits: Traits,
               ttl: Duration, connector_id: &str) -> Result<(String, Session)>;
async fn validate(&self, token: &str) -> Result<ValidateResult>;
async fn renew(&self, operation_id: &str, session_id: &str) -> Result<(String, Session)>;
async fn revoke(&self, session_id: &str) -> Result<()>;
async fn revoke_all(&self, username: &str) -> Result<()>;
async fn get_by_id(&self, session_id: &str) -> Result<Session>;
```

`Manager::new(backend: Arc<dyn Backend>, issuer: Arc<dyn Issuer>, cluster: impl Into<String>,
audit: Arc<dyn Log>) -> Result<Self>` requires audit and session backend identity to be the same.
The manager keeps the opaque `Issuer` and obtains `issuer.jwt_signer()` only when signing; it does
not extract private PEM material. The signer must itself be bound to the session backend and supplies
an authority condition used by the signing commit.

## Durable issue/renew workflow
The caller must provide a non-empty operation ID. Issue derives a stable session ID from the
operation ID; renew uses the supplied session ID and first loads its accepted record. A preparation
record progresses through `Pending`, `Signing`, and `Signed` phases. Preparation, effect, signing,
and outcome each carry release references and revision/authority checks. The final `session.outcome`
commit atomically writes the session record with its expiry, publishes `session.start`, and then
re-reads the accepted record and exact committed revision before returning.

The preparation fingerprint covers cluster, operation ID, and the complete request (including mode,
identity inputs, TTL, connector, and source session revision). A retry with the same operation ID and
same request resumes the stored preparation and returns the exact original token and deadline. A
changed request under that operation ID fails with `AlreadyExists`; it does not mint a new session.
Concurrent preparers converge on the first durable preparation. If signing/outcome commit succeeds
but its response is lost, a retry recovers the stored signed token/outcome. The signing phase uses the
opaque one-shot signer with conditions binding the session effect revision and preparation revision;
its signed token is retained rather than regenerated on retry.

`needs_renewal` becomes true at or after the last quarter of the lifetime (or for a non-positive
lifetime). Validation auto-renews using operation ID `<original session release operation>:renew` and
returns `renewed_token`; otherwise it returns no replacement token. Renewal preserves the exact
session identity and request-derived lifetime for its operation. Expired preparations/sessions are
rejected and expiry guards/record TTLs are never extended by stale retries.

## Validation and storage
Session records live at `/web_sessions/<id>` with backend expiry. JWT claims include subject, session
ID, issuer (`cluster`), audience `"web"`, times, roles, traits, connector ID, operation ID, and
`session.outcome` phase. Verification obtains current JWT CA certificates from the issuer and tries
ES256 decoding with issuer/audience pinning.

After decoding, validation loads the record, checks its `release_ref` through `audit.check_release`,
requires receipt `committed_revision == item.revision`, and compares every security-relevant claim to
the record. Missing, expired, unaccepted, revision-mismatched, or rewritten records fail closed as
unauthenticated/release-unavailable. `get_by_id` uses the same accepted-record path.

### Credential derivation provenance
`SessionManager::is_bound_to` exposes backend identity for composition checks.
`credential_origin(&AuthContext)` resolves the actual accepted session release operation,
session ID, and expiry, retaining the current session's `AdmissionChecks` for child publication.
It rejects TLS contexts and one-use grants, and requires the original flow/source binding,
connector, methods, and subject to match. Attenuated roles, traits, MFA state, and lifetime
cannot exceed the current accepted session. Revocation or policy changes fence subsequent signing.

`pw_credentials` uses this method for browser-owned Pathway grants. It does not manufacture a
TLS `CertIdentity` or substitute the Pathway ID for the parent session's issuance operation.

## Revocation
Revoke is denial-first and idempotent for a missing session. For an existing record it stages an
audit intent and conditional delete, then calls `accept`; the delete is committed only if the record
revision is still the staged revision. `revoke_all` scans `/web_sessions/` and applies the same staged
conditional deletion per matching username, retaining the first failure while attempting the rest.
No raw backend delete is a valid revocation path. Once deleted, the old JWT remains cryptographically
valid but cannot pass record/release validation; a rewritten row also cannot pass the old release
revision.

## Failure behavior

| Failure | Result |
|---|---|
| Empty issue/renew operation ID | `BadParameter`; no preparation or token. |
| Same operation ID, changed request | `AlreadyExists`; original preparation/token/deadline retained. |
| Audit/backend binding mismatch | Constructor or signer use denied before session effects. |
| Source session missing, expired, revoked, or rewritten | Renewal denied; no new outcome. |
| Preparation/effect/signing revision changed | Conditional workflow fails or converges to the already durable preparation. |
| Audit response lost after durable commit | Same operation retry recovers exact token and deadline. |
| Revoke race/revision change | Conditional accept/delete fails; current record is not accidentally deleted. |
| Audit acceptance/release missing | Validation and record reads fail closed. |

## Testing
Tests cover issue/validate round trips, issuer and token tampering rejection, accepted-release and
revision checks, operation retry and lost-response recovery, changed-payload conflicts, auto-renew
threshold and exact retry deadline/token behavior, denial-first revoke/revoke-all, and revoked or
rewritten records never validating.
