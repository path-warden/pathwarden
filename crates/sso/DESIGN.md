# pw-sso — Design

## Purpose
SSO connector support: the OIDC authorization-code flow (discovery, JWKS, ID-token signature/claims
verification) plus the claims→roles mapping that turns a verified identity's traits into a role set.
After an ID token is verified, every string/string-array claim is surfaced into [`Traits`]; ordered
`claims_to_roles` rules then map any claim to roles, with a `groups`-claim fallback. An empty result
means login is denied. (design.md §3.9; Requirement 16.)

## Public API
### `lib.rs`
- `pub const DEFAULT_GROUPS_CLAIM: &str = "groups"`.
- `pub struct ClaimMapping { claim: String, value: String, roles: Vec<String> }` — one `claims_to_roles` rule.
- `pub fn map_roles(rules: &[ClaimMapping], traits: &Traits, groups_claim: &str) -> Vec<String>`.

### `oidc.rs` (`pub mod oidc`)
- `pub async fn discover_jwks_uri(issuer: &str) -> Result<String>`.
- `pub struct OidcEndpoints { authorization_endpoint: String, token_endpoint: String, jwks_uri: String }`.
- `pub async fn discover_endpoints(issuer: &str) -> Result<OidcEndpoints>`.
- `pub fn authorization_url(authorization_endpoint, client_id, redirect_uri, scopes, state, nonce: &str) -> String`.
- `pub async fn exchange_code(token_endpoint, client_id, client_secret, code, redirect_uri: &str) -> Result<String>` — returns the raw `id_token`.
- `pub async fn fetch_jwks(jwks_uri: &str) -> Result<JwkSet>`.
- `pub fn verify_id_token(token: &str, jwks: &JwkSet, issuer: &str, audiences: &[String]) -> Result<serde_json::Value>` — returns verified claims.
- `pub fn claims_to_traits(claims: &serde_json::Value) -> Traits`.

## Architecture & Implementation
### Role mapping (`map_roles`)
- Iterates `rules` in order. A rule matches when `traits.get(rule.claim)` exists and: if
  `rule.value == "*"`, the claim's value list is non-empty; otherwise some value equals `rule.value`.
- Matched rules union their `roles` into a `BTreeSet` (dedup + stable order). A `matched` flag tracks
  whether any rule fired.
- **Fallback**: if no rule matched, the raw values of `traits.get(groups_claim)` are used as role names
  (backward-compatible). If still empty → empty `Vec` → login denied.

### OIDC flow (`oidc.rs`)
- **Discovery**: both `discover_jwks_uri` and `discover_endpoints` GET
  `<issuer>/.well-known/openid-configuration` (trailing `/` trimmed) via `reqwest::get`, parse JSON,
  and pull string fields. Network errors → `Error::unavailable`; missing/non-string fields →
  `Error::bad_parameter`. `discover_endpoints` extracts `authorization_endpoint`, `token_endpoint`,
  `jwks_uri`.
- **authorization_url**: builds `…?response_type=code&client_id=…&redirect_uri=…&scope=…&state=…&nonce=…`
  with each value run through a local RFC-3986 `percent_encode` (unreserved `A-Za-z0-9-_.~` pass
  through; everything else `%XX`).
- **exchange_code**: `reqwest::Client::new().post(token_endpoint).form(...)` with
  `grant_type=authorization_code`, `code`, `redirect_uri`, `client_id`, `client_secret`; parses the
  JSON response and returns `id_token` (missing → `access_denied`).
- **fetch_jwks**: GET `jwks_uri`, deserialize into `jsonwebtoken::jwk::JwkSet`.
- **verify_id_token**: `decode_header` to read `kid` (required) and `alg`; look up the JWK by `kid`
  in the set (`jwks.find(&kid)`, missing → `access_denied("id token kid not in JWKS")`); build
  `DecodingKey::from_jwk(jwk)`. Construct `Validation::new(header.alg)`, set the issuer to `[issuer]`,
  and either set the audience or disable audience validation when `audiences` is empty. `decode` into
  a `serde_json::Value`; verification failures → `access_denied`. Returns the claims object.
- **claims_to_traits**: iterates the claims object; `String` values become a one-element trait, `Array`
  values become the array's string elements (only inserted when non-empty), other JSON types are
  skipped.

## Key Design Decisions & Rationale
- **Authorization-code flow only.** No implicit flow; the ID token is obtained server-side via the
  token endpoint, keeping it out of the browser URL.
- **JWKS signature verification with `kid` + alg from the header.** Pins the key by `kid` and derives
  the verification algorithm from the token header, using `DecodingKey::from_jwk` so the IdP's
  published key material is the trust anchor.
- **Issuer always validated; audience optional.** `iss` is always pinned to the configured issuer;
  audience pinning is enabled only when audiences are configured (allowing IdPs that don't set a
  predictable `aud`), trading some strictness for compatibility.
- **All string claims → traits.** Surfacing every string/array claim (not just `groups`) lets
  `claims_to_roles` rules key off any claim (e.g. `department`), making role mapping general.
- **`groups` fallback.** Preserves the simple "groups are roles" behavior for connectors without
  explicit rules; an empty mapping result deliberately denies login.

## Dependencies
- Internal: `pw-errs` (`Error`/`Result`), `pw-identity` (`Traits`).
- External: `reqwest` (discovery, JWKS fetch, token exchange), `jsonwebtoken` (`JwkSet`,
  `decode`/`decode_header`, `DecodingKey::from_jwk`, `Validation`), `serde`/`serde_json`. Dev:
  `tokio`, `ring` (generate ES256 keys), `base64` (build test JWKs).
- `#![deny(clippy::unwrap_used, expect_used, panic)]`, `#![forbid(unsafe_code)]`.

## Testing
- `lib.rs`: exact match yields roles; wildcard matches any non-empty value but not an empty claim;
  multiple rules union and dedup; fallback to raw `groups` when no rule matches; no rules + no groups
  is empty; matching on a non-`groups` claim; `ClaimMapping` deserialization.
- `oidc.rs`: sign a real ES256 token and verify it, then compose with `map_roles`; reject wrong
  issuer; reject unknown `kid`; `authorization_url` percent-encodes params; `exchange_code` against an
  in-process mock token endpoint (raw TCP) returns the `id_token`; discovery + JWKS fetch against an
  in-process mock IdP resolves `jwks_uri` and finds the key by `kid`.
