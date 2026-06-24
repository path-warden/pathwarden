# pw-identity — Design

## Purpose
`pw-identity` owns the pathwarden identity types and the canonical mapping between an `Identity` and
its X.509 certificate encoding, so the issuing side (`pw-ca`) and the verifying side (services) share
exactly one definition. Identity is always derived from a certificate — extraction takes only request
headers, never a body — so a caller can never assert a username or roles it does not actually hold.
The crate also provides the credential TTL clamping helper. (design.md §3.3; Requirements 3, 4, 6.)

## Public API
**Custom extension OID constants** (string form), encoding pathwarden facts with no standard X.509 slot:
- `OID_TRAITS = "1.3.9999.1.1"`, `OID_PINNED_IP = "1.3.9999.1.2"`, `OID_BOT_NAME = "1.3.9999.1.3"`,
  `OID_RENEWABLE = "1.3.9999.1.4"`, `OID_ROUTE_TO_APP = "1.3.9999.1.5"`, `OID_ROLES = "1.3.9999.1.6"`
  (the authoritative JSON role list).

**Types**
- `type Traits = BTreeMap<String, Vec<String>>` — IdP/local attributes used in RBAC template
  interpolation.
- `struct Identity { username: String, roles: Vec<String>, traits: Traits }` —
  `Serialize/Deserialize/Default`, the authenticated principal.
- `struct RouteToApp { name: String, session_id: String, target_port: u16, cluster: String }` —
  routing facts in an app-scoped cert.
- `struct CertIdentity { identity: Identity, cluster: String, renewable: bool,
  bot_name: Option<String>, pinned_ip: Option<IpAddr>, route_to_app: Option<RouteToApp>,
  not_after: SystemTime }` — full decoded cert identity plus cert-level metadata.
  - `CertIdentity::is_expired(&self, now: SystemTime) -> bool` (`now >= self.not_after`).

**Functions**
- `cap_ttl(requested: Duration, max: Duration, default: Duration) -> Duration` — TTL clamping.
- `extract_client_cert(headers: &HeaderMap) -> Result<CertIdentity>` — decode from
  `Authorization: Bearer <base64(DER)>`.
- `parse_cert_der(der: &[u8]) -> Result<CertIdentity>` — decode `CertIdentity` from DER bytes.

## Architecture & Implementation
- **Header extraction** (`extract_client_cert`): reads the `AUTHORIZATION` header; a missing header,
  non-text header, or non-`"Bearer "` prefix all yield `Error::Unauthenticated` (401). The trimmed
  base64 payload is decoded with the standard engine; decode failure yields `Error::BadParameter`
  (400). The resulting DER is handed to `parse_cert_der`. Taking only headers (never a body) is the
  enforcement of "identity comes from the cert, not from caller-asserted data" (Requirement 4.4).
- **DER decoding** (`parse_cert_der`): uses `x509-parser`'s `X509Certificate::from_der`.
  - Subject RDNs are scanned for standard attribute OIDs: `OID_CN ("2.5.4.3")` → `username`,
    `OID_ORG ("2.5.4.10")` → appended to a best-effort role list, `OID_STREET ("2.5.4.9")` →
    `cluster`.
  - Extensions are scanned by string OID: `OID_TRAITS` → JSON-decoded `Traits` (default on failure);
    `OID_ROLES` → JSON `Vec<String>` that **overrides** the `O`-derived roles when present;
    `OID_RENEWABLE` → presence sets `renewable = true`; `OID_BOT_NAME` → UTF-8 string;
    `OID_PINNED_IP` → UTF-8 then parsed `IpAddr`; `OID_ROUTE_TO_APP` → JSON `RouteToApp`.
  - `not_after` is converted from the cert's validity timestamp via `system_time_from_timestamp`,
    which handles both positive and pre-epoch (negative) seconds by adding/subtracting a `Duration`
    from `UNIX_EPOCH`.
- **TTL clamping** (`cap_ttl`): a zero `requested` means "use `default`"; otherwise use `requested`.
  A zero `max` means "uncapped"; otherwise the result is `min(ttl, max)`. The cap is applied silently,
  so callers may always request more than they receive (Requirement 6.2-3).
- **Robustness/encoding details.** Malformed individual extensions degrade gracefully
  (`unwrap_or_default` / `.ok()`) rather than failing the whole parse, except structural cert/base64
  errors which surface as `BadParameter`. Role values are read from both `O` RDNs and the
  authoritative `OID_ROLES` JSON, with the latter winning. Lint posture:
  `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]`, `#![forbid(unsafe_code)]`.

## Key Design Decisions & Rationale
- **Identity from the certificate only.** `extract_client_cert` accepts headers, not bodies, so a
  client cannot self-assert username/roles — the core anti-impersonation property (Requirement 4.4).
- **Roles in a dedicated `OID_ROLES` JSON array** rather than relying solely on repeated `Subject.O`
  RDNs, because not every X.509 builder preserves duplicate RDNs of the same type. `O` is still
  populated best-effort for human readability and serves as a fallback when the authoritative
  extension is absent.
- **Custom OIDs under the `1.3.9999.1.*` arc** carry facts (traits, pinned IP, bot name, renewable,
  app route) that have no standard X.509 location, keeping issuance and verification in lockstep.
- **Shared crate for both issuer and verifier** guarantees the encode/decode contract is defined once,
  avoiding drift between `pw-ca` and consuming services.
- **Silent TTL cap with zero-as-sentinel** gives a simple, surprise-free clamping contract: requests
  are never rejected for being too long, just shortened.
- **Graceful per-extension decoding** means an unrecognized or malformed optional extension does not
  deny an otherwise valid identity.

## Dependencies
- Internal: `pw-errs` (for `Error` / `Result`).
- External:
  - `x509-parser` — DER certificate parsing (subject RDNs, extensions, validity).
  - `base64` — decoding the Bearer-token DER payload (standard engine).
  - `serde` + `serde_json` — (de)serialization of `Identity`/`RouteToApp` and JSON-encoded extensions
    (`traits`, `roles`, `route_to_app`).
  - `http` — `HeaderMap` / `AUTHORIZATION` header access.

## Testing
The `#[cfg(test)]` module covers:
- `cap_ttl` behavior across cases: zero request → default; over-max request clamps to `max`; request
  below max passes through; zero `max` → uncapped; request exactly equal to `max` is kept.
- `extract_client_cert` error paths: missing `Authorization` → `Unauthenticated`; `Basic` (non-Bearer)
  → `Unauthenticated`; invalid base64 → `BadParameter`.
- `timestamp_conversion_roundtrips` — `system_time_from_timestamp` round-trips a positive timestamp.
(The full DER decode path is exercised by integration/issuer-side code in other crates.)
