<!-- doc: guide capability -->
# SAML 2.0

> **Status:** Available · [Evidence](../../../crates/sso/)

Configure a SAML connector with pinned signed metadata and solicited responses.

## How it works

Pathwarden's SAML support is deliberately narrow. It uses **solicited** requests only, and validates the issuer, audience, destination, recipient, `InResponseTo`, time windows and XML signatures on every response. The assertion consumer service accepts HTTP-POST responses.

**Metadata must verify against a pinned certificate.** Downloading a descriptor does not establish trust: the signing certificates are obtained independently and pinned, and unsigned metadata is refused. By default both metadata and assertion signatures require RSA-SHA2 with exclusive canonicalization, and weak algorithms are rejected.

**Unsolicited assertions are rejected even when the signature is valid.** For a provider dashboard tile, bookmark `/web/sso/<name>/login`, which starts a fresh request. Do not configure the tile to post an assertion to the callback.

There is a browser-binding check worth understanding. A cross-site assertion POST can arrive without the `SameSite=Lax` flow cookie. The callback verifies the response against the original request and stages a **single-use** result; a same-site landing request must then present the initiating browser's flow cookie before any session or device credential is issued.

The login name comes from **one** source, and neither falls back to the other:

- `username_attribute` requires exactly one non-empty value of that attribute, or
- `use_email_name_id: true` requires a subject NameID with the SAML `emailAddress` format.

A NameID supplies a login name. It is **not** proof that this is the same person as an existing local or provisioned account. Role mappings match assertion attributes in either mode.

## Prerequisites

- An administrator credential with the four `PATHWARDCTL_*` values set, and a tested [local recovery login](logout-and-recovery.md).
- The provider's exact entity ID, and its signed metadata — either an HTTPS metadata URL or the exact signed XML, **never both**.
- The metadata signer certificates, obtained independently, to pin.
- The local roles you intend to map onto, already created.
- Two test accounts: one whose signed attributes match a mapping, one whose do not.

## Step 1 Write the connector resource

```yaml
schema_version: 1
name: saml-workforce
revision: 1
enabled: true
logout_policy: local_only
kind: saml
metadata_url: https://idp.example.com/metadata
issuer: https://idp.example.com/entity
audience: https://pathwarden.example.com/saml
assertion_consumer_url: https://pathwarden.example.com/web/sso/saml-workforce/callback
signing_certificates: [secret/sso/idp-signing-current, secret/sso/idp-signing-next]
binding: http_post
request_binding: http_redirect
signing_key_slot: current
username_attribute: email
mappings:
  - claim: groups
    value: platform-admins
    roles: [admin]
```

`request_binding` selects the outbound authentication request binding: `http_redirect` by default, or `http_post`. The `audience` is the expected assertion `AudienceRestriction`; if the provider issues something other than the service-provider entity ID, state it explicitly.

Each mapping's literal name and value selects its existing local roles. Any matching value in a multi-valued signed attribute counts. **Templates, regular expressions and wildcard rewrites are unsupported**, and missing or unmatched values grant nothing.

## Step 2 Set the authentication context, if required

`required_authn_context` lists the class URIs this connector accepts. Pathwarden requests fresh authentication with `ForceAuthn`, and `authn_context_comparison` defaults to `exact`, also supporting `minimum`, `maximum` and `better` where a provider implements them.

This controls the **request** to the provider, not the local allowlist. At least one verified authentication statement must contain both an allowed class and an `AuthnInstant` within the last five minutes, no earlier than the login transaction and not in the future. An empty list imposes no class requirement.

These are login checks, not reusable authorization for a protected action. Publication step-up requires its own separate transaction.

## Step 3 Draft and export the service-provider metadata

```sh
pathwardctl sso draft saml-workforce --expected-revision 0 --file connector.yaml
```

Read the revisions, then export the metadata for this exact candidate and register it with the provider **before** testing:

```sh
pathwardctl sso metadata saml-workforce --expected-revision 1 --candidate-revision 1 > sp.xml
```

Metadata export uses the same scoped verifier as testing.

## Step 4 Test, then publish

```sh
pathwardctl sso test saml-workforce --expected-revision 1 --candidate-revision 1 --web-url https://pathwarden.example.com
```

Complete the one-use handoff in the initiating operator's browser and sign in with both test accounts. A test produces a diagnostic, not a login or a device credential.

```sh
pathwardctl sso publish saml-workforce --expected-revision 1 --candidate-revision 1 --tested-by admin
```

Do not substitute a newer candidate for the tested one. Use `sso status` for the actual revisions.

## Verify

### Allowed

Sign in as the account whose signed attributes match a mapping, then perform the granted operation:

```sh
pathwardctl role ls
```

It succeeds with exactly the mapped roles. Confirm the login name came from the source you configured, and that the stable subject attribute identified the principal rather than a display name or a matching email.

### Denied

Three denials, each testing a different control:

1. The account whose attributes match **no** mapping authenticates and is then refused. Missing or unmatched values grant nothing.
2. An **unsolicited assertion** posted to the callback is rejected, even with a valid signature.
3. **Unsigned metadata**, or metadata not verifying against the pinned certificate, is refused rather than trusted.

Where `decryption_key` is set, also confirm that a signed **plaintext** assertion and an encrypted but **unsigned** assertion are both rejected. That connector requires a signed, encrypted assertion; neither half alone is sufficient.

## Roll back

```sh
pathwardctl sso rollback saml-workforce --expected-revision 2 --candidate-revision 1
```

Use the local recovery profile first if the connector is the default, then disable it:

```sh
pathwardctl sso disable saml-workforce --expected-revision 2
```

Rolling back does not revoke issued certificates. Apply a [lock](../access-controls/locks.md) to end those sessions.

## Stage a v2 SAML resource

Start from [the example resource](../../../examples/config/resources/okta-saml.yaml) and its matching [deployment grant](../../../examples/config/grants/okta-saml.json), and edit both for the destination. Create the target roles first. Do not also declare this name in static connector configuration. Keep a working local recovery login until cutover.

| Resource field | What the provider administrator must configure or verify |
|---|---|
| `spec.issuer` | The exact provider entity ID, in both the trusted descriptor and the response. |
| `spec.entity_descriptor_url` **or** `spec.entity_descriptor` | An HTTPS metadata URL or the exact signed XML, **never both**. `pathwarden.signing_certificates` pins independently obtained metadata signer certificates; downloading the descriptor does not establish trust. |
| `spec.service_provider_issuer` | The entity ID published in service-provider metadata and sent as the request issuer. |
| `spec.audience` | The expected assertion `AudienceRestriction`. Commonly the service-provider entity ID; state it explicitly if the provider issues something else. |
| `spec.acs` | The exact destination `https://HOST/web/sso/NAME/callback`, used as both POST destination and recipient. Do not keep a previous system's callback as an alias. |
| `spec.attributes_to_roles` | Each literal name and value match selects its existing local roles. Any matching value in a multi-valued signed attribute counts; missing or unmatched values grant nothing. Templates, regular expressions and wildcard rewrites are unsupported. |

Destination settings live under `spec.pathwarden`. Select **either** a `username_attribute` **or** `use_email_name_id`, and separately require a unique, immutable signed `stable_subject_attribute`. A display name or a matching email does not establish ownership of an existing principal.

`trait_allowlist` restricts which mapped traits are released; an empty list preserves native mapped-trait behaviour. Releasing a verified email requires `verified_email_attribute` **and** `allow_verified_email`, not merely a username called `email`.

Authorize the matching cluster and name, metadata source, identities, callback and secret slots in `PATHWARD_CANDIDATE_SECRET_POLICY`, the JSON array in the deployment grant. For inline metadata, set `registration.metadata_xml` to the exact XML instead of a metadata URL. This grant is distinct from the app-scoped policy used by the console's Okta administration.

The example signs redirect authentication requests and requires signed assertions over POST. For rotation, authorize both `signing_key_next` and `signing_certificate_next` before selecting the next `signing_key_slot`. `decryption_key` is optional.

## Certificate rotation

Publish **both** the current and next certificate references, then select `signing_key_slot: next` only after the provider trusts the new pair.

The selected private key and certificate must be a matching, currently valid pair. Activation **fails closed** for an expired, foreign or incomplete pair. Remove the old pair only after cutover.

Put the referenced material on every serving replica, never in the connector file.

## Single logout

`local_only` revokes the Pathwarden session without contacting the provider.

For `saml_single_logout`, register `/web/sso/<name>/logout` at the provider for HTTP-Redirect; the signed descriptor must advertise a Redirect SingleLogoutService. Configure signed requests and require signed assertions. Pathwarden revokes locally first, then sends the signed request for the NameID and session index from the verified login.

Only a **signed success response for that request, in the initiating browser**, confirms upstream logout. A missing session index, a provider outage or a rejected response cannot restore the local session.

## Troubleshooting

**Metadata is rejected.** Signed, pinned metadata is required. Re-pin the signed document rather than relaxing validation. Set `allow_metadata_other_canonicalization: true` only for an approved, authenticated legacy provider — it still requires a pinned signature and still rejects unsigned metadata and weak algorithms, and it does **not** weaken assertion validation.

**A tile posts an assertion and it is refused.** Unsolicited assertions are rejected by design. Bookmark `/web/sso/<name>/login` instead.

**The assertion validates but no session is issued.** The same-site landing request did not present the initiating browser's flow cookie. The staged result is single-use and bound to that browser.

**Login name extraction fails.** Choose one source. `username_attribute` needs exactly one non-empty value; `use_email_name_id` needs an `emailAddress`-format NameID. Neither falls back.

**Rotation activation fails.** The selected key and certificate are not a matching, currently valid pair. It fails closed rather than serving a mismatch.

**An encrypted assertion is refused.** With `decryption_key` set, the connector requires a signed **and** encrypted assertion, and the provider needs the matching service-provider encryption certificate.

**Responses are rejected after a provider change.** Key rotation upstream invalidates the pinned metadata. Re-pin and republish.

## Next steps

- [Okta SAML worksheet](okta-saml.md) — the Okta-specific registration contract.
- [Logout and recovery](logout-and-recovery.md) — what logout proves.
- [Generic OIDC](oidc.md) — the OIDC alternative.
