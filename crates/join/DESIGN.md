# pw-join — Design

## Purpose
Validates cluster join tokens and rate-limits join attempts per source IP. A relay/bot presents a
plaintext token; the validator confirms it against a list of bcrypt-hashed configured tokens, enforces
expiry, name allowlists, and single-use consumption, and returns the roles to grant. Single-use state
is persisted in the backend so a consumed token stays consumed across restarts.

## Public API
Token model and builders:
- `AllowedToken` carries bcrypt-hashed secret, grant roles, impersonation roles, token kind,
  expiry, single-use policy, and node/bot name allowlists. `authorize` binds configuration to
  durable release evidence on the same backend as the join operation.
- `AllowedToken::from_plaintext(plaintext: &str, roles: Vec<String>, cost: u32) -> Result<Self>` —
  hashes the secret at the given bcrypt cost (production uses 12).
- Chainable builders: `with_impersonate(roles)`, `single_use(bool)`, `expires_at(SystemTime)`,
  `allowed_node_names(Vec<String>)`, `allowed_bot_names(Vec<String>)`, `with_kind(TokenKind)`.

Request/response and contract:
- `JoinCtx { token: String, method: JoinMethod, target: JoinTarget }` has exactly one target.
  `JoinMethod` is `Token` (the omitted-method default) or `Kubernetes`; unknown values fail decoding.
- `JoinTarget` is `Node`, `Bot`, `Relay`, `TrustedCluster`, or `KubernetesServiceAccount`, each with
  one canonical name. Wire form: `{"kind":"node","name":"node-1"}`. Unknown/duplicate fields and
  legacy `node_name`/`bot_name` request fields are rejected.
- `Granted` holds authorized roles, impersonation roles, and the optional bot identity.
- `Validator::prepare(&JoinCtx)` checks source authority without consuming it;
  `authorize_recovery(&JoinCtx, &JoinOperation)` rechecks the same source for exact-operation retry.
- `JoinOperationStore::lookup(id, &ctx)` and `begin(id, &ctx, prepared, ttl)` bind the method,
  target kind/name, credential, original instance ID, and expiry to the durable operation.
- `pub struct TokenValidator` with `pub fn new(tokens: Vec<AllowedToken>, backend: Arc<dyn Backend>) -> Self`.

Rate limiter (re-exported from `ratelimit`):
- `pub struct RateLimiter` with `new(max: u32, window: Duration)`, `default_limits()` (10 / 60s),
  `check(&self, ip: &str) -> bool`, `record_failure(&self, ip: &str)`, `record_success(&self, ip: &str)`.

## Architecture & Implementation
### Token validation and durable consumption
`JoinCtx::validate` rejects empty, overlong, noncanonical names and method/target mismatch before
source lookup or consumption. Kubernetes requires the service-account target; token joins reject it.
1. **Constant-work matching**: bcrypt-`verify` runs against **every** configured token with no early
   break; the last matching token is recorded. This keeps work independent of which token matched or
   whether any did, blunting timing side-channels. `bcrypt::verify` errors are treated as non-matches
   (`.unwrap_or(false)`). No match → `access_denied("invalid join token")`.
2. **Expiry**: if `expires_at` is set and `now >= exp`, `access_denied("token_expired")`.
3. **Kind and name binding**: node tokens authorize node/bot/relay targets, while trusted-cluster
   tokens authorize only trusted-cluster targets. A nonempty opposite-kind allowlist cannot be
   bypassed: node/relay targets require an empty bot list; bot targets require an empty node list.
   The applicable nonempty list must contain the exact canonical name.
4. **Prepared authority**: source release evidence, source revision, and expiry are checked before
   a grant reaches `JoinOperationStore`. Dynamic tokens follow the same target checks.
5. **Single-use consumption**: the operation store conditionally consumes the configured marker
   or dynamic token together with audited operation state. Denied requests do not burn the token.
   Ambiguous outcomes recover only the exact accepted operation, never a fresh target or generation.

The used-token key is content-addressed, not the plaintext: `used_key` SHA-256s the plaintext via
`ring::digest` and hex-encodes it under `const USED_PREFIX = "/join_tokens/used/"`. So the backend
never stores the secret, and single-use bookkeeping is entirely backend-persisted — no in-memory state.

Static-authority reconciliation pages through the backend's inclusive lower-bound range API by
repeating the last key and skipping that duplicate on the next page. It MUST NOT append a NUL
sentinel to the cursor: PostgreSQL `TEXT` keys reject NUL bytes even though an in-memory backend
would accept them.

### Rate limiter (`ratelimit.rs`)
A fixed-window failure counter keyed by source IP (intended to be the real socket IP, never a
client-supplied header). Internally a `Mutex<HashMap<String, Entry>>` where
`Entry { failures: u32, window_end: Instant }`.

- `check(ip)`: returns `true` (allowed) immediately if `max == 0`. If the entry's `window_end` has
  passed, it resets `failures = 0`, starts a new window, and allows. If the window is current, allows
  iff `failures < max`. No entry → allowed.
- `record_failure(ip)`: no-op when `max == 0`. Inserts/fetches the entry; if the window elapsed it
  resets first; then increments `failures`.
- `record_success(ip)`: no-op when `max == 0`; otherwise removes the entry, clearing the counter.

`default_limits()` is 10 attempts per 60-second window.

## Key Design Decisions & Rationale
- **Constant-time over the token set**: iterating all tokens without an early return removes a timing
  oracle that could reveal whether/which token matched.
- **Secrets stored only as bcrypt hashes**; the single-use marker is a SHA-256 of the plaintext, so a
  backend dump never reveals usable tokens.
- **Backend-enforced single use in the audited operation batch**: conditional revision/absence
  checks bind source consumption and durable operation state across races and restarts.
- **Original generation and deadline survive recovery**: node/bot/relay/service-account operations
  retain the original instance ID; trusted-cluster operations never allocate a node instance.
- **Per-IP fixed-window limiting on the real source IP**: cheap, restart-tolerant brute-force defense;
  `max == 0` cleanly disables it for dev/test.
- **`#![forbid(unsafe_code)]`, `deny(unwrap/expect/panic)`**: a join attempt must never crash the auth
  path.

## Dependencies
- Internal: `pw-errs`, `pw-backend`, and `pw-audit` provide errors and same-backend audited
  conditional publication with exact-operation release evidence.
- External: `async-trait` (the `Validator` trait), `bcrypt` (hash/verify token secrets), `ring`
  (SHA-256 of the plaintext for the used-key), `hex` (encode the digest), `parking_lot` (the rate
  limiter's `Mutex`). Dev: `tokio` (async tests, `MemoryBackend`).

## Testing
`lib.rs` tests (against `MemoryBackend`, bcrypt cost 4 for speed): a valid token grants its roles; a
wrong token is denied; an expired token yields `token_expired`; the node-name allowlist is enforced; a
single-use token is rejected on reuse; single-use survives a simulated validator restart over the same
backend; impersonate roles and `bot_name` are returned. `ratelimit.rs` tests: allows up to `max`
failures then blocks; success resets the counter; `max == 0` disables limiting; the window rolls over
after it elapses (real sleep).

## Dynamic node-join tokens (specs/resources-console)

Alongside the static `AllowedToken` list, `NodeTokenStore` (`node_tokens.rs`) holds admin-minted,
per-relay tokens in the backend, keyed by `sha256(secret)` under `/node_join_tokens/` (the plaintext
is never stored). A record carries `roles`, `impersonate_roles`, `allowed_node_names`,
`allowed_bot_names`, `kind`, and `expires_at_unix`. `inspect(&JoinCtx, now)` validates the same typed
method/target contract and expiry without consumption. `JoinOperationStore` performs the audited
single-use delete; wrong kinds/names leave the token usable by its rightful target.

The validator's dynamic path runs only when no configured static token matches. Static bcrypt work
still visits every configured token. These tokens are minted by `pw-adminops::relays::provision_relay`
via the web console (`POST /admin/v1/relays`) or the CLI (`pathwardctl relay create`). Tests cover
mint→consume, single-use reuse rejection, expiry, the name-allowlist-doesn't-burn case, restart
persistence, plaintext-never-stored, and the validator's dynamic path (incl. `dynamic=false` leaving
behavior unchanged).

## Kubernetes and federation enrollment

Kubernetes verification retains structural algorithm pinning, signature, issuer/audience, and
subject allowlist checks. Expiry uses the caller's clock with no acceptance at or after the JWT
deadline. An authorized unexpired service-account JWT may enroll distinct named targets; each gets
its own instance, with issuance bounded by the original JWT expiry.

Ordinary Auth join routes reject trusted-cluster targets. Federation uses the separate scoped
handshake, with a configured root CA before transmitting its join token and structurally valid,
unexpired CA certificates on both sides. Root token consumption, remote trust, and an immutable
public enrollment receipt commit together. Exact retries may recover the accepted response only
while its source and trust revisions remain current; altered CA bundles or disabled trust deny.
Leaf publication is likewise exact-operation recovery, not permission to overwrite existing trust.

Regression coverage includes the actual Auth router rejection matrix, static/dynamic opposite-list
bypasses, target-kind recovery binding, expiry-bound service-account reuse, real wrong-root TLS,
and durable root/leaf lost-response recovery with malformed/non-CA material rejected before use.
