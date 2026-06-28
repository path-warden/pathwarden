# pw-webuser — Design

## Purpose
`pw-webuser` is the local web-user store for admin-console login (specs/admin-console-completion;
Requirements 1-3). pathwarden is otherwise entirely cert/OIDC/token based and has **no password
backend**: every other identity path assumes a CLI-issued client certificate or an external IdP. That
leaves a fresh cluster unreachable from a plain browser — there is no credential a human can type to
get into the admin console before any cert or SSO connector exists. This crate fills exactly that gap
and nothing more: a self-contained set of web users (`username` + bcrypt password hash + roles)
persisted in the key-value [`Backend`] under the `/web_users/` prefix, with verify/CRUD operations and
a startup bootstrap that seeds an initial `admin`. Passwords are hashed with `bcrypt` (the same
primitive join tokens use); neither the plaintext nor the hash ever leaves the process — the API
projection [`WebUserView`] has no hash field.

## Public API
Data model:
- `pub struct WebUser { pub username: String, pub roles: Vec<String>, pub password_hash: String }` —
  the persisted record. `Serialize/Deserialize`, `Clone`, `PartialEq/Eq`. The `password_hash` is bcrypt
  and is never returned from any API surface.
- `pub struct WebUserView { pub username: String, pub roles: Vec<String> }` — a secret-free projection,
  safe to return from the admin API. Has no `password_hash` field at all.

Store and operations:
- `pub struct WebUserStore` — holds an `Arc<dyn Backend>` and the bcrypt `cost: u32`.
  - `pub fn new(backend: Arc<dyn Backend>, cost: u32) -> Self` — the cost is chosen by the caller
    (production uses 12; tests use 4).
  - `pub async fn verify(&self, username: &str, password: &str) -> Result<Option<Vec<String>>>` —
    returns the user's roles on a correct login, `None` on any mismatch (unknown user or wrong
    password).
  - `pub async fn put(&self, username: &str, roles: Vec<String>, password: &str) -> Result<()>` —
    create or replace a user with a freshly hashed password.
  - `pub async fn set_password(&self, username: &str, password: &str) -> Result<()>` — reset an
    existing user's password; `NotFound` if absent.
  - `pub async fn set_roles(&self, username: &str, roles: Vec<String>) -> Result<()>` — replace an
    existing user's roles; `NotFound` if absent.
  - `pub async fn exists(&self, username: &str) -> Result<bool>`.
  - `pub async fn delete(&self, username: &str) -> Result<()>` — `NotFound` if absent.
  - `pub async fn list(&self) -> Result<Vec<WebUserView>>` — all users as secret-free views, sorted by
    username.
  - `pub async fn ensure_admin_bootstrap(&self, env_admin: Option<(String, String)>) -> Result<Option<String>>`
    — startup seeding (see Data / Control Flow).

All operations return `pw_errs::Result`; `WebUserStore` is constructed from a shared `Arc<dyn Backend>`
and is itself shareable across tasks behind an `Arc`.

## Architecture & Implementation
- **Keyspace.** Every user lives at `key(username) = "/web_users/{username}"`. `list` enumerates the
  half-open `[start, end)` range returned by `range()`, which is `("/web_users/", "/web_users0")` —
  the end bound increments the last byte of the prefix (`'/'` → `'0'`) so the range covers exactly the
  keys under the prefix. The backend yields keys in sorted order, so `list` is sorted by username with
  no extra work.
- **Internal helpers.** `load(username)` does a `Backend::get`, mapping `Error::NotFound` to
  `Ok(None)` and a decode failure to `Error::internal`. `store(user)` JSON-encodes the `WebUser` and
  `Backend::put`s it. `hash(password)` calls `bcrypt::hash(password, self.cost)`.
- **Hashing.** Passwords are hashed with `bcrypt` using the caller-supplied cost. The stored value
  always begins with `$2` (the bcrypt format prefix) and never contains the plaintext.
- **Validation** (applied on writes that accept new input):
  - `validate_username` requires non-empty and `[A-Za-z0-9_.-]` only. Because no `/` (and no other
    separator) is permitted, a username can never escape the `/web_users/` prefix — e.g. `"../etc"` is
    rejected, closing a key-injection / path-traversal vector. Invalid input fails with
    `Error::BadParameter` **before** any backend write.
  - `validate_password` requires non-empty and at most **72 bytes**. bcrypt silently truncates input
    beyond 72 bytes, so an over-long passphrase would be quietly shortened (and a weaker prefix would
    silently authenticate). Rejecting it instead makes the truncation explicit rather than a silent
    security surprise.
- **Lint posture.** `#![forbid(unsafe_code)]` and `#![deny(clippy::unwrap_used, clippy::expect_used,
  clippy::panic)]` — a credential store must surface failures as error values, never panic.

## Data / Control Flow
**Constant-work verify (anti-enumeration).** `verify` deliberately does equivalent work on both the
hit and miss paths so response timing does not reveal whether a username exists:
- On a **hit**, it `bcrypt::verify`s the candidate against the stored hash (treating a malformed stored
  hash as `false` via `unwrap_or(false)`), returning `Some(roles)` or `None`.
- On a **miss** (unknown user), it still computes a throwaway `self.hash(password)` — paying the same
  bcrypt cost — and then returns `None`. Without this, an unknown username would return almost
  instantly while a known one paid the bcrypt cost, leaking account existence through a timing
  side-channel.

**`ensure_admin_bootstrap`** is called once at server startup and has three mutually exclusive
outcomes:
1. `Some((username, password))` (an admin configured via environment) → `put` that user with the
   `["admin"]` role (an upsert: idempotent across restarts, and re-asserts the configured credential)
   and return `Ok(None)`.
2. `None` **and** the store is empty → generate a random password, create `admin` with the `["admin"]`
   role, and return `Ok(Some(password))` so the caller can log it once for the operator to capture.
3. `None` **and** the store is non-empty → no-op, returning `Ok(None)`; existing users are untouched
   and no `admin` is created.

The generated bootstrap password (`generate_password`) is 18 cryptographically random bytes from
`ring`'s `SystemRandom`, hex-encoded to a 36-character, log-displayable string.

## Key Design Decisions & Rationale
- **Why this crate exists at all.** Every other pathwarden auth path needs a cert or an external IdP;
  a brand-new cluster would have no way for a human to reach the admin console in a browser. A small,
  self-contained password store — scoped strictly to console login — removes that bootstrap dependency
  without weakening the cert/OIDC posture used everywhere else.
- **Secret-free projection (`WebUserView`).** Keeping the hash on `WebUser` and exposing only
  `WebUserView` from list/read makes it structurally impossible to leak a hash through the admin API —
  the type simply has no field for it.
- **Constant-work miss path.** Equalizing bcrypt cost on the unknown-user path defends against
  username enumeration via timing, which a naive "early return on not-found" would expose.
- **72-byte password cap.** Rejecting over-long passwords rather than letting bcrypt truncate them
  avoids a silent weakening where only the first 72 bytes authenticate.
- **Charset-restricted usernames as the only key sanitizer.** Allowing just `[A-Za-z0-9_.-]` doubles
  as path-traversal protection: a username can never break out of the `/web_users/` prefix.
- **Caller-supplied bcrypt cost.** The store takes `cost` at construction so production can use a
  strong cost (12) while tests stay fast (4) without the crate hard-coding a policy.
- **Three-way bootstrap.** The env-admin / generate-when-empty / no-op-otherwise split makes startup
  idempotent: configured deployments get a deterministic admin, greenfield clusters get a one-time
  printed password, and already-provisioned stores are never clobbered.

## Dependencies
- Internal: `pw-errs` (`Error`, `Result`, and the `BadParameter`/`NotFound`/`internal` constructors),
  `pw-backend` (`Backend`, `Item`, and `MemoryBackend` in tests).
- External: `bcrypt` (password hashing/verification), `ring` (`SystemRandom` for bootstrap password
  bytes), `hex` (encoding the bootstrap password), `serde` + `serde_json` (record (de)serialization).
- Dev: `tokio` (async test runtime).

## Testing
Inline `#[cfg(test)]` tests (`#[tokio::test]`, over a `MemoryBackend` at cost 4) cover:
- `put_hashes_and_verify_accepts_correct_password` — the stored value is a bcrypt hash (`$2…`, not the
  plaintext); a correct password yields the roles; a wrong password and an unknown user both yield
  `None`.
- `list_never_exposes_hashes` — serializing the `WebUserView` list contains neither a hash nor the
  string `"password"`, and views carry username + roles in sorted order.
- `set_password_and_set_roles_roundtrip` — password reset invalidates the old password and accepts the
  new one; role updates take effect; both mutations on a missing user return `NotFound`.
- `delete_removes_login` — delete removes the user and its login; deleting a missing user returns
  `NotFound`.
- `invalid_username_or_password_rejected_with_no_write` — empty username, traversal-style `"../etc"`,
  empty password, and a 73-byte password all fail `BadParameter` with no write; a 72-byte password is
  accepted.
- `bootstrap_env_admin_upserts` — the env path upserts the named admin and returns no generated
  password.
- `bootstrap_generates_admin_when_empty` — an empty store yields a 36-char generated password that
  logs in `admin`.
- `bootstrap_noop_when_users_exist_and_no_env` — a non-empty store with no env admin is a no-op that
  neither creates `admin` nor disturbs the existing user.
