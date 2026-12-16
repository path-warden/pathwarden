<!-- doc: guide -->
# SSO providers and resilient clients

Pathwarden supports generic OIDC, Okta OIDC, GitHub OAuth, and SAML 2.0 connector resources. Connector
resources are versioned, validated before publication, and activated atomically. A callback for a
superseded connector revision is rejected; restart the login after a connector update.

Migrating an Okta Custom SAML app? Use the [printable operator worksheet](okta-saml.md)
and the [qualification record](../../reference/evidence/okta-saml-qualification.md) before changing the default.
For the combined chart and SAML install, use the [fresh-install exercise](../../reference/evidence/fresh-install-saml.md) and [supported profile matrix](../../reference/teleport-compatibility/migration-release-boundaries.md); fixture results do not qualify a licensed tenant.

## Shared security rules

- Store only a secret reference in connector resources. The referenced client secret or certificate
  is resolved at activation and is redacted from summaries, diagnostics, audit records, and errors.
- Every role comes from an explicit mapping to an existing local role. Unmapped upstream groups,
  organizations, teams, and attributes never become Pathwarden roles. A login with no mapped role is
  denied.
- Login state is single-use and expires. OIDC uses nonce validation and PKCE S256. Provider HTTP
  calls use HTTPS outside test mode, bounded bodies, deadlines, same-origin redirects, and sanitized
  errors. For a private IdP CA, point `PATHWARD_IDP_CA_FILE` at a deployment-owned PEM trust bundle.
- `required_acr` on a typed OIDC connector requests and checks the returned authentication context.
  Ordinary sign-in records provider methods for provenance, not fresh local MFA. Do not treat an
  unsolicited `acr` or `amr` as authorization for another action. Duo has no proprietary integration here.
- Diagnostics check activation and redirect construction; they skip callback, token exchange,
  token validation, username extraction, and role mapping. A passing diagnostic is not a login.

The examples below are typed resources, **not entries in `server.yaml`'s `sso.connectors`**.
`schema_version` is `1`; submit revision `0` for a new backend resource and the current revision for
an update. Published revisions advance on write. `logout_policy` defaults to `local_only`.
For file-owned connectors, place typed resources under `sso.resources` with revision `0` and
`env:VARIABLE_NAME` references instead of the backend secret references shown below. Configure
the variables on every replica. Connector names must be unique across both static lists.

For a managed candidate, `pathwardctl sso plan` and `sso draft` accept native v1 JSON/YAML
or a [v2 SAML YAML resource](#stage-a-v2-saml-resource). Neither planning nor saving a draft
activates it, changes the cluster default, or grants it access to a referenced secret.

## Generic OIDC

```yaml
schema_version: 1
name: workforce
revision: 1
enabled: true
logout_policy: oidc_rp_initiated
kind: oidc
issuer: https://id.example.com
client_id: pathwarden
client_secret: secret/sso/workforce
redirect_uri: https://pathwarden.example.com/web/sso/workforce/callback
scopes: [openid, email, groups]
username_claim: email
groups_claim: groups
allowed_signing_algorithms: [RS256]
required_acr: ["urn:example:mfa"]
mappings:
  - claim: groups
    value: platform-admins
    roles: [admin]
```

OIDC RP-initiated logout requires discovery metadata containing a valid
`end_session_endpoint`. Local revocation happens first. If upstream logout is unavailable, the local
session remains revoked.

## Okta OIDC

Use `kind: okta_oidc` with the generic OIDC fields plus:

```yaml
group_claim: groups
client_authentication: client_secret_basic
```

Organization issuers (`https://example.okta.com`) and custom authorization-server issuers
(`https://example.okta.com/oauth2/default`) are accepted. Other issuer path forms are rejected.
Select `client_secret_post` only when the Okta application is configured for it. Okta-specific
workforce provisioning and proprietary lifecycle APIs are outside this profile.

**Standalone setup:** use the [commented `sso.connectors` example](../../../examples/config/server.yaml).
This server configuration builds a generic OIDC connector: use a Web Application with the
Authorization Code grant, token-endpoint client authentication `client_secret_post`, and the exact
sign-in redirect URI `https://<public-proxy>/web/sso/okta/callback` for a connector named `okta`.
Assign the intended users/groups to the app. Configure the authorization server to emit the named
group claim in the **ID token**, not only in the access token. Use exact group values and existing
local roles in `claim_mappings`. Keep `sub` as the username unless you have an explicit identity
migration policy. The legacy `sso.connectors` form does not set `client_authentication` or
`required_acr`; use `sso.resources` with `kind: okta_oidc` for these fields.

**Check the result:** open `/web/login`, choose `okta`, and verify the assigned user's effective
permissions. A user without a mapped group must not get a session. For CLI access, run
`pathward --proxy-addr <public-proxy>:443 login --browser --auth okta --ca <root-ca.pem>`.
Open the printed link, sign in, then check `pathward whoami`. Without `--auth`, the server binds
the device request to its selected default. When no default exists, the browser shows the chooser.
An explicitly named connector never falls back to another connector.
The printed link identifies the pending request; a separate polling secret stays in the CLI.
No localhost listener is needed.

### Enroll a managed draft without changing login

Use `/web/admin/okta` or the native `pathwardctl okta` commands. The CLI uses the same admin
mTLS enrollment as other `pathwardctl` commands; no Okta management API is needed. Grant
`okta_publish` for enrollment and publication and `okta_test` for draft edits, status, and browser
tests, scoped to the exact `tenant` and `integration` labels on `okta_integration`. The web
console also requires the `admin` role; `admin` alone does not grant Okta operations. The native
CLI does not require the console role.

```sh
pathwardctl okta enroll --tenant engineering --integration workforce \
  --org-id example --org-origin https://example.okta.com --workforce-app-id 0oaExample
pathwardctl okta status --tenant engineering --integration workforce
pathwardctl okta draft --tenant engineering --integration workforce \
  --expected-revision 1 --file workforce.json
pathwardctl okta test --tenant engineering --integration workforce \
  --expected-revision 2 --candidate-revision 2 --web-url https://pathwarden.example.com
```

Enrollment creates a disabled, login-only integration. A saved candidate is also inactive: it
does not test or publish, and cannot replace the live connector. Use the integration revision
from `status` for `--expected-revision`. In the JSON connector resource, use `name: workforce`,
the current **candidate** revision (`0` if absent), and `env:NAME` for each credential reference.
No private key or client secret belongs in the file or command line. If another operator saves
first, read status before submitting a new edit. Saving stores a draft only: it does not initiate
a login, publish a connector, select a default, synchronize users, or allow management writes.

To test a saved draft, configure `PATHWARD_OKTA_CANDIDATE_SECRET_POLICY` on **every** server
replica and restart. Its value is a JSON array of grants. This OIDC example delegates one
reference to one client and callback; it contains no secret value:

```json
[{
  "cluster": "main", "tenant": "engineering", "integration": "workforce",
  "org_origin": "https://example.okta.com", "workforce_app_id": "0oaExample",
  "issuer": "https://example.okta.com/oauth2/default", "relying_party": "your-client-id",
  "callback": "https://pathwarden.example.com/web/sso/workforce/callback",
  "client_secret": "env:WORKFORCE_OIDC_SECRET"
}]
```

For the Okta-specific enrollment policy, `issuer` is the IdP entity ID, `relying_party`
is the expected assertion audience, `service_provider_issuer` is the SP entity ID (defaults to
`relying_party`), and `callback` is the ACS. Use `metadata_pins` and, when configured, the exact
`signing_key`, `signing_certificate`, `signing_key_next`, `signing_certificate_next`, and
`decryption_key` references instead of `client_secret`. The Okta enrollment flow uses metadata
from the registered org, not inline metadata. An absent or malformed grant denies secret use.

In `/web/admin/okta`, choose **Test saved candidate** and complete the IdP login in the same
browser session, as the same operator who initiated the test. A pass shows the mapped local
roles. A failed verification reports a category, not the provider's response body. The result
belongs to the initiating operator session: it does not sign in as the test user, publish the
draft, or switch the default.

For `pathwardctl okta test`, first sign in to the target console as the user named in the
CLI certificate. Open the printed URL in that browser profile within five minutes. Its fragment
is a single-use handoff, not a login token; do not share it or include it in support logs.
Use the console origin that serves the registered callback, not a replica's internal address.

### Require fresh MFA to publish

At enrollment, set **Publish step-up connector** (CLI: `--publish-step-up-connector NAME`)
to a **different** named OIDC connector. Configure that connector's `required_acr` with exact
values your IdP issues **only after MFA**. A value that also represents password-only sign-in
is not an MFA policy. The setting is immutable for that enrollment. Omitting it retains the
existing publication workflow.

Sign in to the console through that connector, test the candidate, then choose **Verify and
publish tested candidate**. Complete the new IdP prompt in the same tab within five minutes.
The signed ID token must identify the original issuer and subject, carry an allowed `acr`, and
report authentication no earlier than this operation. A successful return publishes only the
requested candidate; it does not replace the operator session, issue a device credential, or
authorize a second publication. If a return is interrupted, refresh status before starting over.
Direct publication, including `pathwardctl okta publish`, cannot satisfy this policy. Local
administrators can still recover a previously published revision or clear the default.

During upgrade, operators with older OIDC sessions should sign in again. This cannot retroactively
change certificates already issued; use normal credential revocation or allow their TTL to expire.

### Cut over and recover

Before changing the default, sign in through `/web/login` with an independent local administrator
in a separate browser profile. Keep that credential available throughout the cutover. Every
operation below is independently recoverable; recovery does not require a management API or a
successful login through the unavailable connector.

1. Refresh integration status. Publish the exact candidate revision that passed verification:
   `pathwardctl okta publish --tenant engineering --integration workforce --expected-revision 2
   --candidate-revision 2`. Publication rechecks role policy and provider material. If either
   changed, test again; do not retry with a newer revision number alone. Publication does not by
   itself select a default.
2. Try the named connector first: `pathward login --browser --auth workforce`. Verify the
   identity with `pathward whoami` before selecting the default. Keep the configuration-owned
   connector under its existing name; managed drafts do not take over static connector names.
3. Select the published connector as default:
   `pathwardctl okta default --tenant engineering --integration workforce
   --expected-revision 3`. If a default already exists, also pass its opaque
   `--expected-pointer-revision` from `status`; do not substitute the candidate or active
   revision for the pointer token.
4. To recover independently, use the operation that matches the failure:
   `pathwardctl okta rollback --tenant engineering --integration workforce
   --expected-revision <current-revision> --candidate-revision 2` restores an earlier published candidate;
   `pathwardctl okta default --tenant engineering --integration workforce --clear
   --expected-revision <current-revision> --expected-pointer-revision <pointer>` restores the chooser without
   contacting the IdP. Check status and start a new login after rollback or clear; do not reuse a
   browser or device transaction from before the recovery.

The `candidate` runner lane (`bash scripts/run-okta-integration.sh candidate "$server_image"`)
is a browser-only fixture check that includes live managed login and rollback.
Use the `operator` lane to also exercise native CLI publication, device selection and clearing the default.
To exercise these operations without a tenant, build both native clients and use the
isolated operator lane. Supply a local server image built from the same revision with
the web console included. `prestage` fetches the pinned test dependencies; `operator`
uses an internal network and never pulls an image.

```sh
cargo build --locked -p pathward -p pathwardctl
bash scripts/run-okta-integration.sh prestage "$server_image"
bash scripts/run-okta-integration.sh operator "$server_image" target/debug/pathward target/debug/pathwardctl
```

Run one offline lane per checkout. If interrupted, first let its cleanup finish.
If the next invocation reports an existing Compose project, check that nobody is
using the named fixture. To preserve a disposable PostgreSQL tmpfs, pause the project with its
owner's approval, run the isolated lane, then unpause it. Stopping the database loses tmpfs data.
The runner never removes another project.

For the differences from Teleport's SAML preset, pre-publication test, and optional Okta governance
integration, see [SSO provider parity](../../reference/teleport-compatibility/sso-provider-parity.md) and the [Okta operations runbook](okta.md).

## GitHub OAuth

```yaml
schema_version: 1
name: github
revision: 1
enabled: true
logout_policy: local_only
kind: github
client_id: Iv1.example
client_secret: secret/sso/github
redirect_uri: https://pathwarden.example.com/web/sso/github/callback
organization_roles:
  acme: [developer]
team_roles:
  acme/platform: [admin]
```

Pathwarden requests `read:user read:org`, reads the authenticated login, organizations, and teams,
and unions only explicitly mapped roles. GitHub does not provide a verifiable OIDC ACR in this flow;
configuring `required_acr` therefore fails closed. Upstream logout is not supported.

## SAML 2.0

**Browser binding:** a cross-site assertion POST can arrive without the `SameSite=Lax`
flow cookie. The callback verifies the response against the original SAML request and
stages a single-use result. A same-site landing request must present the initiating
browser's flow cookie before Pathwarden issues a session or device credential.
This does not constitute qualification against an Okta tenant.

### Stage a v2 SAML resource

Start with [the resource](../../../examples/config/resources/okta-saml.yaml) and its matching
[deployment grant](../../../examples/config/grants/okta-saml.json). Edit both for the destination.
Create the target roles (including `viewer` in this example) first. Do not declare this name in
static connector configuration as well. Keep a working local recovery login until cutover.

| Resource field | What the IdP administrator must configure or verify |
|---|---|
| `spec.issuer` | Exact IdP entity ID in the trusted descriptor and response. |
| `spec.entity_descriptor_url` **or** `spec.entity_descriptor` | HTTPS metadata URL or the exact signed XML, never both. `pathwarden.signing_certificates` pins independently obtained metadata signer certificates; downloading the descriptor does not establish trust. |
| `spec.service_provider_issuer` | Entity ID published in SP metadata and sent as the AuthnRequest issuer. |
| `spec.audience` | Expected assertion AudienceRestriction. Okta commonly uses the SP entity ID here; if the IdP issues a different audience, specify it explicitly. |
| `spec.acs` | Exact destination `https://HOST/web/sso/NAME/callback`, used for the POST destination and recipient. Do not keep the Teleport ACS as an alias. |
| `spec.attributes_to_roles` | Each literal `name`/`value` match selects its existing local `roles`. Any matching value in a multi-valued signed attribute counts; missing or unmatched values grant nothing. Templates, regexes and wildcard rewrites are unsupported. |

Destination settings live under `spec.pathwarden`. Select a `username_attribute` **or**
`use_email_name_id` (email-format NameID), and separately require a unique, immutable signed
`stable_subject_attribute`. A display name or matching email does not establish ownership of an
existing principal. `trait_allowlist` restricts which mapped traits are released; an empty list
preserves native mapped-trait behavior. Releasing verified email requires `verified_email_attribute`
and `allow_verified_email`, not just a username called `email`. `required_authn_context` constrains
the authentication context. `logout_policy` defaults to `local_only`.

The example signs Redirect AuthnRequests (`sign_requests`, `signing_key`, `signing_certificate`)
and requires signed assertions over POST. For rotation, authorize both `signing_key_next` and
`signing_certificate_next` before selecting the next `signing_key_slot`. `decryption_key` is
optional. Put the referenced material on every serving replica, never in the connector file.
Authorize the matching cluster/name, metadata source, identities, callback and secret slots in
`PATHWARD_CANDIDATE_SECRET_POLICY` (the JSON array in the deployment grant). For inline metadata
set `registration.metadata_xml` to the exact XML instead of `metadata_url`. This grant is distinct
from the app-scoped `PATHWARD_OKTA_CANDIDATE_SECRET_POLICY` for `/web/admin/okta`.

For a **new** connector, as an authorized operator:

```sh
resource=examples/config/resources/okta-saml.yaml
pathwardctl sso plan okta --file "$resource"
pathwardctl sso draft okta --expected-revision 0 --file "$resource"
pathwardctl sso metadata okta --expected-revision 1 --candidate-revision 1 > okta-sp.xml
# Register the public SP metadata with the IdP before testing.
pathwardctl sso test okta --expected-revision 1 --candidate-revision 1 --web-url https://pathwarden.example.com
# Complete that one-use handoff in the initiating operator's browser, then:
pathwardctl sso publish okta --expected-revision 1 --candidate-revision 1
```

For updates, use `sso status` to obtain the actual revisions; do not substitute a newer
candidate for the tested one. Metadata export uses the same scoped verifier as testing. A test
produces a diagnostic, not a login or device credential. Publishing does not make this connector
the default unless requested. Configure an Okta **bookmark** to `/web/sso/NAME/login` for a tile;
an unsolicited assertion POST is rejected even when its signature is valid.

### Native v1 SAML example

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

Metadata must verify against a pinned certificate. The SAML adapter uses solicited requests and
checks issuer, audience, destination, recipient, `InResponseTo`, time windows, and XML signatures.
The ACS accepts HTTP-POST responses. Set `request_binding` to `http_redirect` (default) or
`http_post` to select the outbound authentication request binding.
For an IdP dashboard tile, bookmark `/web/sso/<name>/login`. This starts a fresh
SP request. Do not configure the tile to post an unsolicited assertion to the ACS.
For the login name, choose **one** source: `username_attribute` requires exactly one nonempty
value of that attribute; `use_email_name_id: true` requires a subject NameID with the SAML
`emailAddress` format instead. Neither falls back to the other. NameID supplies a login name,
not proof that this is the same person as an existing local or provisioned account. Role
mappings still match assertion attributes in either mode.
Certificate rotation is performed by publishing both current and next certificate references, then
selecting `signing_key_slot: next` only after the IdP trusts the new pair. The selected private key
and certificate must be a matching, currently valid pair; activation fails closed for an expired,
foreign, or incomplete pair. Remove the old pair only after cutover.
`logout_policy: local_only` revokes the Pathwarden session without contacting the IdP.
For `saml_single_logout`, register `/web/sso/<name>/logout` at the IdP for HTTP-Redirect.
The signed IdP descriptor must advertise a Redirect SingleLogoutService. Configure signed
requests and require signed assertions. Pathwarden revokes locally first, then sends the
signed request for the NameID and session index from the verified login. Only a signed
success response for that request in the initiating browser confirms upstream logout.
A missing session index, provider outage or rejected response cannot restore the local session.
Metadata signatures require pinned certificates and reject weak algorithms. By default metadata and
assertion signatures require RSA-SHA2 with exclusive canonicalization. Set
`allow_metadata_other_canonicalization: true` only for an approved authenticated legacy IdP; this
still requires a pinned signature and rejects unsigned metadata and weak algorithms. This exception
does not weaken assertion validation.
When `decryption_key` is set, configure the IdP with the matching SP encryption certificate.
Pathwarden requires a **signed, encrypted assertion** on this connector. A signed plaintext
assertion or an encrypted but unsigned assertion is not sufficient.

Set `required_authn_context` to the class URIs this connector accepts. Pathwarden requests
fresh authentication (`ForceAuthn`); `authn_context_comparison` defaults to `exact` and also
supports `minimum`, `maximum`, and `better` for providers that implement them. This controls
the request to the IdP, not the local allowlist: at least one verified authentication
statement must contain both an allowed class and an `AuthnInstant` within the last five minutes,
no earlier than the login transaction and not in the future. An empty list imposes no class
requirement. These are login checks, not reusable authorization for a protected action:
publication step-up requires its separate OIDC transaction.

## Logout and propagation delay

`local_only` revokes the Pathwarden session immediately; upstream account disablement can remain
effective until that local session is revoked or reaches its configured TTL. `oidc_rp_initiated`
also redirects to the discovered provider logout endpoint after local revocation. Back-channel
logout and token introspection are not implied. A return redirect alone does not prove
that the provider ended its session. If the provider requires a stored ID-token hint,
use `local_only` rather than treating upstream logout as confirmed.

## Client restart and readiness

Connector and relay supervisors renew credentials before expiry and retry only transient failures.
Revocation, lock, generation mismatch, authorization denial, malformed success responses, and
identity mismatch are terminal. Connector application credential slots and required local forwards
are supervised independently; one degraded application does not discard another valid slot.

Liveness means the supervisor process is running. Readiness additionally requires a valid bot or
relay identity, required application credentials/listeners, an active relay session, and successful
heartbeat publication where applicable. Immutable relay configuration should be rolled by publishing
a newly named ConfigMap and updating the Deployment reference; do not mutate mounted configuration
in place.

## Troubleshooting

Run the authenticated diagnostic endpoint on an **active** connector. To check assignments and
role mapping, complete an actual login; those stages are skipped by the diagnostic. Investigate its
reported stage and category. Compare
that result with `sso.login_failure` and `sso.connector_tested` audit events and the SSO result
counters. Never paste provider response bodies, authorization codes, client secrets, SAML assertions,
private keys, or login state into tickets or logs.
