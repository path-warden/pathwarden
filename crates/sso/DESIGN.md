# pw-sso — Design

## Purpose
SSO connector support: the OIDC authorization-code flow (discovery, JWKS, ID-token signature/claims
verification) plus the claims→roles mapping that turns a verified identity's traits into a role set.
After an ID token is verified, every string/string-array claim is surfaced into [`Traits`]; ordered
`claims_to_roles` rules then map any claim to roles, with a `groups`-claim fallback. An empty result
means login is denied. (design.md §3.9; Requirement 16.)

## Public API
### `lib.rs`
- `pub struct ClaimMapping { claim: String, value: String, roles: Vec<String> }` — one explicit role mapping.
- `pub fn map_roles(rules: &[ClaimMapping], traits: &Traits) -> Vec<String>`.

### `oidc.rs` (`pub mod oidc`)
- `ProviderClient` owns bounded discovery, token exchange, GitHub API, metadata, and JWKS requests.
- `OidcEndpoints` contains authorization, token, JWKS, and optional end-session endpoints.
- `authorization_url` creates the nonce- and PKCE-bound authorization redirect.
- `verify_id_token` pins issuer, audience, algorithm, and the selected JWKS key.
- `claims_to_traits` exposes only connector-approved mapping claims.

## Architecture & Implementation
### Role mapping (`map_roles`)
- Iterates `rules` in order. A rule matches when `traits.get(rule.claim)` exists and: if
  `rule.value == "*"`, the claim's value list is non-empty; otherwise some value equals `rule.value`.
- Matched rules union their `roles` into a `BTreeSet` (dedup + stable order).
- No fallback exists: raw upstream group values are never interpreted as Pathwarden role names.

### OIDC flow (`oidc.rs`)
- Discovery, token exchange, metadata, and JWKS retrieval share one client with HTTPS enforcement,
  deadlines, bounded redirects, bounded bodies, status checks, and sanitized failures.
- Authorization uses single-use state, nonce, and PKCE S256.
- Token validation pins issuer and client audience, accepts only configured algorithms, and refreshes
  JWKS once when a token references an unknown key ID.

## Key Design Decisions & Rationale
- **Authorization-code flow only.** No implicit flow; the ID token is obtained server-side via the
  token endpoint, keeping it out of the browser URL.
- **JWKS signature verification with `kid` + alg from the header.** Pins the key by `kid` and derives
  the verification algorithm from the token header, using `DecodingKey::from_jwk` so the IdP's
  published key material is the trust anchor.
- **Issuer and audience are mandatory.** `iss` is pinned to the configured issuer and `aud` to the
  configured client ID.
- **Approved claims only.** Only claims named by explicit mapping rules become traits.
- **No role fallback.** An empty explicit mapping result denies login.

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
