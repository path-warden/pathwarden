# P21 — Downstream SAML identity-provider review

**Status:** [owner-approved local implementation and isolated tests](design.md). No remote SP, tenant, production key, or client is qualified. P21 remains a separately released REQ-009 capability.

## Scope and authority

REQ-009 requires downstream SAML IdP/SP registration to have its own authority, isolation, offboarding, and real-system acceptance ([requirements](requirements.md), REQ-009). The P21 plan requires an independent SP registry, exact ACS and metadata, per-SP role/attribute release, short-lived signed assertions, signer overlap, SP-requested and authorized dashboard launch, assurance checks, audit and disable ([tasks](tasks.md), P21). The governing design says the downstream IdP is a separate issuer: it must not reuse inbound verifier keys or release extra traits merely because a user can log in ([design](design.md), “Separately enrolled workforce, issuer and telemetry”).

The local profile reuses verified session and role authority but separates outbound issuer keys, SP registrations, attribute policy, audit receipts, and disable authority.

## OASIS protocol authority

The primary specifications are the OASIS SAML V2.0 Profiles, Bindings, Metadata, and Core standards:

- The [Profiles specification](https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf) defines the Web Browser SSO profile (§4.1), including SP-issued `AuthnRequest`, IdP `Response`, bearer subject confirmation, audience restriction, metadata use, and unsolicited-response rules. In particular, an SP must verify signatures, Recipient, bearer `NotOnOrAfter`, `InResponseTo` for solicited responses, and assertion validity (§4.1.4.3); POST responses require signed assertions and replay prevention (§4.1.4.5).
- The [Bindings specification](https://docs.oasis-open.org/security/saml/v2.0/saml-bindings-2.0-os.pdf) defines HTTP-Redirect (§3.4) and HTTP-POST (§3.5). Redirect messages are URL encoded and exposed to the user-agent intermediary; a signed message must carry and have its `Destination` checked. POST carries base64 XML in `SAMLRequest`/`SAMLResponse` form controls, uses the exact form action endpoint, and recommends `no-cache, no-store`. RelayState is limited to 80 bytes and must be returned exactly when present (§3.1.1, §3.5.3–§3.5.5).
- The [Metadata specification](https://docs.oasis-open.org/security/saml/v2.0/saml-metadata-2.0-os.pdf) defines `EntityDescriptor`, role descriptors, `SPSSODescriptor`, `KeyDescriptor`, indexed `AssertionConsumerService`, and `AttributeConsumingService` (§§2.3–2.4). `entityID` is a unique identifier within a deployment; endpoint `Binding` and `Location` are required. Metadata documents agreement about identifiers, endpoints, certificates and keys, but metadata omission is not proof that an option is unsupported (§2).

These documents define interoperability rules, not Pathwarden authorization. OASIS permits capabilities that this proposed policy intentionally narrows (for example, unsolicited responses and multiple bindings).

## Supported profile and binding proposal

The first profile should be the OASIS Web Browser SSO profile with Pathwarden as IdP and each downstream service as an SP. Support is proposed for:

1. **SP-initiated Redirect request → POST response:** the registered SP generates and signs the `AuthnRequest`. Pathwarden validates it as the IdP and returns a signed assertion in an HTTP-POST response to that SP's registered ACS.
2. **Authorized dashboard launch → POST response:** a fresh, single-use Pathwarden action selects a named enabled SP and starts at that SP's registered initiation URL. The SP then generates the signed request. The dashboard cannot mint an unsolicited assertion or supply an arbitrary destination.
3. **No general unsolicited mode:** OASIS §4.1.5 defines unsolicited responses, but P21 does not enable them by default. Any future enablement would require separate authority, explicit per-SP policy, and an acceptance row proving no open ACS or replay path.
4. **Redirect requests are bounded:** cap request bytes, RelayState bytes, mapping output, and total transaction lifetime; reject unregistered ACS/index, foreign destination, unknown SP, stale revision, malformed DEFLATE/base64/XML, and unsupported algorithms before expensive processing. Do not put secrets or sensitive claims in RelayState or query strings.
5. **Exact ACS:** resolve an ACS URL or index only against the registry. The assertion `Recipient`, response `Destination`, and browser POST target must all equal the resolved registered ACS. RelayState and `return_to` never select an endpoint.

The implementation must follow the OASIS rules for `Issuer`, audience, bearer `SubjectConfirmationData`, `Recipient`, `NotOnOrAfter`, and solicited `InResponseTo`; it may additionally require signed responses, signed assertions, TLS, and stricter freshness.

## Vendored signing-method boundary

The vendored `saml-rs` 0.8.0 `SignatureAlgorithm` enum exposes RSA-SHA256 (the default), RSA-SHA384, RSA-SHA512, RSA-SHA1, DSA-SHA1, HMAC-SHA1, and a custom backend URI ([`src/config/algorithms.rs`](../../vendor/saml-rs/src/config/algorithms.rs)). This is an inventory of library/API possibilities, not an approved P21 allowlist. RSA-SHA1 is not emitted by AWS-LC or FIPS; DSA-SHA1 requires the RustCrypto provider plus `crypto-legacy-algorithms`; HMAC-SHA1 requires a shared secret. Custom URIs can still fail in the selected backend.

For the proposed issuer, allow only RSA-SHA256/384/512 with an RSA key of at least 2048 bits, and select one explicit algorithm per SP/policy revision. Do not enable SHA-1, DSA, HMAC, MD5, RIPEMD-160, short RSA keys, or arbitrary custom URIs for downstream signing. The vendored `StrictRsaSha2` profile accepts RSA-SHA256/384/512 and requires SHA-256/384/512 digests, exclusive canonicalization, and a local `#id` reference; its recommended/exclude-weak profile rejects MD5/RIPEMD-160 and RSA keys shorter than 2048 bits ([`src/config/policies.rs`](../../vendor/saml-rs/src/config/policies.rs)). The 0.8 migration notes confirm that `StrictRsaSha2` applies to detached HTTP-Redirect/POST-SimpleSign `SigAlg`, and that signed metadata follows the weak-algorithm/key exclusions ([migration notes](../../vendor/saml-rs/docs/migrations/0.7-to-0.8.md)).

This boundary must be tested separately for XML assertion/response signatures, Redirect request signatures, metadata signatures, and any future encryption/key-transport profile. A peer requiring RSA-SHA1 is an unsupported or explicitly unqualified combination, not a reason to weaken the global policy.

## Proposed SP registry and metadata policy

Each SP is a separately named, tenant-scoped registry record with an immutable internal ID and monotonically increasing policy revision. A record contains:

- SP entity ID, exact ACS URI(s), allowed binding(s), default ACS index, and optional registered logout endpoint;
- metadata publication document and a digest/version, or operator-authenticated imported metadata; retrieval origin, expiry, and last successful validation when fetched;
- SP-specific assertion audience, NameID format, pairwise/restricted subject namespace, attribute release allowlist, role mapping, assurance/freshness policy, and enabled/disabled state;
- an SP-specific signing-key set with active/next/retiring states, algorithm policy, creation/activation/retirement times, material reference and digest (never private key material in audit); and
- owner, actor, revision, proof expiry, disable/rollback state, and audit references.

Metadata is descriptive input, not an authorization bypass. A fetched descriptor must use an operator-approved origin and authenticated transport, bounded size/time/redirects, explicit expiry, and verified document signature or an approved certificate/digest pin. Inline metadata must be explicitly authenticated by the operator. The registry must verify the expected entity ID and exact endpoint/key values, reject ambiguous duplicates, and prevent metadata refresh from silently changing ACS, audience, release, or signer policy. Publish a metadata document containing only the selected SP-facing descriptor and currently valid public signing keys; publish overlap before retiring a key.

`AssertionConsumerService` indexes are not a license to accept arbitrary request indices: only registry values are accepted. `AttributeConsumingService` and `RequestedAttribute` are hints from the SP; local release policy remains authoritative. Do not infer that a requested attribute is approved merely because metadata asks for it.

## Identity, pairwise and restricted release

The assertion subject is an outbound, SP-scoped identifier derived from the verified Pathwarden identity and the registered SP namespace. Prefer persistent pairwise NameID (`urn:oasis:names:tc:SAML:2.0:nameid-format:persistent`) or a documented restricted format; never use email, display name, mutable username, inbound NameID, or an account-wide stable identifier as the default cross-SP subject. Two unrelated SPs must not receive correlatable identifiers unless an explicit reviewed policy says so.

Release is an allowlist per SP and revision. It may contain only the minimum stable subject, approved NameID, bounded role/attribute values, and explicitly approved assurance/session fields. A successful inbound login, directory group claim, role match, or SP metadata request does not expand release. Never release raw upstream assertions, credentials, broad directory data, internal IDs, tenant identifiers, management claims, or attributes not named by the SP policy. Role-to-attribute mapping is deterministic, bounded, and evaluated after authorization; unmapped/denied users receive no assertion.

## Fresh action and assurance

Dashboard launch is a fresh action, not a reusable login fact. Bind the single-use action to the original principal, parent session, SP ID, exact ACS/audience, requested operation, connector/policy revision, browser transaction, and freshness deadline. Require a current authenticated Pathwarden session and, where policy requires, native WebAuthn or delegated step-up; do not turn an ordinary SAML login claim into general MFA. A used, expired, disabled, or revision-mismatched action is denied atomically.

For an SP requesting assurance, support only configured `ForceAuthn`, `RequestedAuthnContext` class/Comparison, and a bounded maximum age. The issuer must record the assurance decision and emit only the approved class/context. A prior session, unsigned request hint, arbitrary `acr`-like attribute, or SP-controlled parameter cannot satisfy freshness. The assertion lifetime is short and independently bounded; `SessionNotOnOrAfter` and local authority-until are separate from transaction consume-by.

## Signer isolation and rollover

Outbound issuer signing keys are a separate key domain from inbound SAML verifier certificates, OIDC/JAR keys, TLS keys, native credential keys, and metadata-signing keys. An SP policy names only the outbound signer set. A verifier certificate received in SP metadata is never used as a Pathwarden signing key, and an inbound connector rotation cannot alter downstream assertions.

Rollover is two-phase: publish the next public key in the SP-facing metadata, activate it only after a successful metadata/key-readback check, sign with one selected active key, retain the prior key for a bounded overlap, then retire it after all assertion validity windows and SP propagation delay. Every assertion records signer key ID/digest and policy revision, not private material. Refresh, signing, and metadata failures are isolated to the affected SP; they must not fall back to another SP's signer or an old untrusted revision. Disable stops new issuance immediately and invalidates pending actions; teardown revokes/retire keys and independently confirms that the SP no longer accepts test assertions.

## Replay and delivery controls

The IdP must atomically consume the validated request ID and fresh launch action in shared durable state before releasing a response. Each SP must independently reject reuse of an assertion ID through its validity window plus skew. The IdP cannot observe or prevent a second POST of an already delivered assertion at an SP. Test these two replay boundaries separately. Responses use `Cache-Control: no-store`; assertion values never enter logs.

## Proposed local two-SP acceptance

This is the minimum offline proof before a support claim; it is not yet evidence that P21 is implemented:

1. Register two unrelated synthetic HTTPS SPs with distinct entity IDs, ACS URIs, metadata, release policies, and signer/public-key readback fixtures. Use synthetic users and no remote accounts.
2. Complete one SP-initiated Redirect-to-POST browser flow for each SP. Each SP accepts only its own exact audience, ACS/Recipient, issuer, and signed assertion; the other SP rejects it. Record resource outcomes and sanitized provenance, never assertions or secrets.
3. Prove bounded rejection: unregistered SP/entity ID, unregistered ACS, altered request ACS/index, wrong destination, malformed/oversized request, wrong RelayState, expired transaction, denied user, disabled SP, and stale policy revision produce no assertion.
4. Prove pairwise/restricted release: the same synthetic user receives distinct SP-scoped subjects and only each policy's allowlisted attributes; changing SP policy or role revision invalidates pending actions.
5. Prove fresh action: ordinary dashboard access cannot mint an assertion for a protected action; a fresh authorized launch succeeds once, replay/second tab/changed target/changed revision fails, and local WebAuthn or configured delegated assurance is checked where required.
6. Prove signer isolation and rollover: rotate SP1's outbound signer through published overlap while SP2 remains unchanged; old/new keys are accepted only in the documented overlap, a wrong-SP key is rejected, and disabling SP1 does not affect SP2.
7. Prove replay and teardown across restart/two replicas using shared durable state: duplicate response/assertion, copied POST, and delayed retry are denied; disable, key retirement, pending-action drain, and fixture teardown leave no usable downstream grant.

## Unresolved release gates

1. Choose the exact library/backend profile and algorithm allowlist for signing, metadata, and verification; qualify every supported SP fixture, including key size, canonicalization, and encryption expectations.
2. Decide whether outbound assertions are response-signed, assertion-signed, or both (the proposal requires at least signed assertions for POST and recommends both), and define encryption support separately.
3. Specify registry ownership, tenant namespace, metadata trust/pinning, endpoint normalization, revision/CAS behavior, durable replay retention, and disable/rollback semantics.
4. Specify pairwise identifier derivation, rotation/adoption behavior, collision handling, and the restricted attribute vocabulary and maximum sizes.
5. Define assurance classes, fresh-action age, native/delegated step-up binding, local authority-until, clock skew, and behavior when an SP requests unsupported context.
6. Run the local two-SP acceptance above plus negative and restart/two-replica cases. Remote SP or tenant qualification remains unrun/unqualified unless an authorized environment, exact vendor/version/profile, result, residual access, and teardown are recorded.

The isolated profile does not imply a general interactive OIDC IdP, unsolicited SAML support, inbound/outbound key reuse, or production interoperability. External qualification requires independent evidence and authorization.

## Primary sources

- [OASIS SAML V2.0 Profiles](https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf), §§4.1, 4.1.4.3–4.1.6.
- [OASIS SAML V2.0 Bindings](https://docs.oasis-open.org/security/saml/v2.0/saml-bindings-2.0-os.pdf), §§3.1, 3.4–3.5.
- [OASIS SAML V2.0 Metadata](https://docs.oasis-open.org/security/saml/v2.0/saml-metadata-2.0-os.pdf), §§2–3.
- [Vendored `saml-rs` 0.8.0 signature algorithms](../../vendor/saml-rs/src/config/algorithms.rs) and [signature acceptance policy](../../vendor/saml-rs/src/config/policies.rs).
- [`saml-rs` 0.7→0.8 algorithm migration notes](../../vendor/saml-rs/docs/migrations/0.7-to-0.8.md), including detached Redirect/SimpleSign and metadata algorithm behavior.
- [Cross-provider SSO requirements](requirements.md), [design](design.md), and [implementation plan](tasks.md).
