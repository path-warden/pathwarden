# pw-join — Design

## Purpose
Validates cluster join tokens and rate-limits join attempts per source IP. A relay/bot presents a
plaintext token; the validator confirms it against a list of bcrypt-hashed configured tokens, enforces
expiry, name allowlists, and single-use consumption, and returns the roles to grant. Single-use state
is persisted in the backend so a consumed token stays consumed across restarts.

## Public API
Token model and builders:
- `pub struct AllowedToken { pub value_hash: String, pub roles: Vec<String>, pub impersonate_roles:
  Vec<String>, pub single_use: bool, pub expires_at: Option<SystemTime>, pub allowed_node_names:
  Vec<String>, pub allowed_bot_names: Vec<String> }`.
- `AllowedToken::from_plaintext(plaintext: &str, roles: Vec<String>, cost: u32) -> Result<Self>` —
  hashes the secret at the given bcrypt cost (production uses 12).
- Chainable builders: `with_impersonate(roles)`, `single_use(bool)`, `expires_at(SystemTime)`,
  `allowed_node_names(Vec<String>)`, `allowed_bot_names(Vec<String>)`.

Request/response and contract:
- `pub struct JoinCtx { pub token: String, pub node_name: Option<String>, pub bot_name: Option<String> }`
  (`Default`).
- `pub struct Granted { pub roles: Vec<String>, pub impersonate_roles: Vec<String>, pub bot_name:
  Option<String> }`.
- `pub trait Validator: Send + Sync { async fn validate(&self, ctx: JoinCtx) -> Result<Granted>; }`
  (`#[async_trait]`).
- `pub struct TokenValidator` with `pub fn new(tokens: Vec<AllowedToken>, backend: Arc<dyn Backend>) -> Self`.

Rate limiter (re-exported from `ratelimit`):
- `pub struct RateLimiter` with `new(max: u32, window: Duration)`, `default_limits()` (10 / 60s),
  `check(&self, ip: &str) -> bool`, `record_failure(&self, ip: &str)`, `record_success(&self, ip: &str)`.

## Architecture & Implementation
### Token validation (`TokenValidator::validate`)
1. **Constant-work matching**: bcrypt-`verify` runs against **every** configured token with no early
   break; the last matching token is recorded. This keeps work independent of which token matched or
   whether any did, blunting timing side-channels. `bcrypt::verify` errors are treated as non-matches
   (`.unwrap_or(false)`). No match → `access_denied("invalid join token")`.
2. **Expiry**: if `expires_at` is set and `now >= exp`, `access_denied("token_expired")`.
3. **Name allowlists**: if `allowed_node_names` is non-empty, `ctx.node_name` (or `""`) must be in it,
   else `access_denied("node_name_not_allowed")`. Same for `allowed_bot_names` →
   `bot_name_not_allowed`.
4. **Single-use consumption**: if `single_use`, atomically `backend.create` an item at
   `used_key(token)` with body `{}`. The backend's `create` fails with `AlreadyExists` if the marker
   already exists, which is mapped to `access_denied("token_already_used")`. Any other backend error
   propagates unchanged.
5. On success, return `Granted { roles, impersonate_roles, bot_name: ctx.bot_name }` (cloning the
   token's role lists).

The used-token key is content-addressed, not the plaintext: `used_key` SHA-256s the plaintext via
`ring::digest` and hex-encodes it under `const USED_PREFIX = "/join_tokens/used/"`. So the backend
never stores the secret, and single-use bookkeeping is entirely backend-persisted — no in-memory state.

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
- **Backend-enforced single use via atomic `create`**: relying on `AlreadyExists` makes consumption
  race-free and durable across process restarts, with zero in-memory tracking — verified by a test
  that swaps in a fresh validator over the same backend.
- **Per-IP fixed-window limiting on the real source IP**: cheap, restart-tolerant brute-force defense;
  `max == 0` cleanly disables it for dev/test.
- **`#![forbid(unsafe_code)]`, `deny(unwrap/expect/panic)`**: a join attempt must never crash the auth
  path.

## Dependencies
- Internal: `pw-errs` (`Error`, `Result`), `pw-backend` (`Backend`, `Item`; uses `create` for atomic
  single-use marking).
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
`allowed_bot_names`, `kind`, and `expires_at_unix`. `consume` checks expiry and the name allowlists
**before** the atomic single-use delete, so a join with a wrong node/bot name is rejected without
burning the token; a fresh store over the same backend still rejects a consumed token (restart-safe).

`TokenValidator::with_dynamic(true)` makes `validate` fall through to the dynamic store when no static
token matches — the static path (constant-time bcrypt over the configured list) is unchanged, so
existing joins behave identically. These tokens are minted by `pw-adminops::relays::provision_relay`
via the web console (`POST /admin/v1/relays`) or the CLI (`pathwardctl relay create`). Tests cover
mint→consume, single-use reuse rejection, expiry, the name-allowlist-doesn't-burn case, restart
persistence, plaintext-never-stored, and the validator's dynamic path (incl. `dynamic=false` leaving
behavior unchanged).
