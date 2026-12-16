<!-- doc: guide -->
# Okta Custom SAML operator worksheet

Printable worksheet for an **Okta Custom SAML 2.0 app** and a Pathwarden v2 SAML
connector. This is an inbound sign-in procedure only: it does not require SCIM,
directory write access, downstream issuance, or a Teleport OIN integration. Read the
[Pathwarden SAML reference](saml.md) and record tenant evidence in the
[Okta SAML qualification record](../../reference/evidence/okta-saml-qualification.md).

> **Qualification boundary.** A local fixture or a successful Pathwarden diagnostic is
> not an Okta tenant qualification. Record tenant behavior only in the
> [licensed-tenant record](../../reference/evidence/okta-saml-qualification.md) after an authorized run.

For a new Helm installation, start with the [fresh-install operator record](../../reference/evidence/fresh-install-saml.md). Check the [supported profiles and pilot boundaries](../../reference/teleport-compatibility/migration-release-boundaries.md) before moving any assignment.

## 1. Prepare an unassigned pilot

- [ ] Keep an independently tested local administrator login in a separate browser
      profile. Do not change the default until named login and rollback work.
- [ ] Confirm the public origin and connector name. The ACS is exactly
      `https://<public-host>/web/sso/<name>/callback`; do not retain a Teleport ACS
      alias. The dashboard bookmark is
      `https://<public-host>/web/sso/<name>/login`.
- [ ] Create the local Pathwarden roles first. An upstream group that has no literal
      mapping is denied; it does not create a role.
- [ ] Create **Applications → Create App Integration → SAML 2.0** with no end-user
      assignments. Enter the destination ACS as the Single sign-on URL; use the
      same value for Recipient URL and Destination URL. Do not use the login bookmark here.
- [ ] For Okta's single **Audience URI (SP Entity ID)** field use one identical value
      for `spec.service_provider_issuer` and `spec.audience`. For the checked-in example,
      both are `https://pathwarden.example.com/saml`. A separate audience is not implied.
- [ ] From this app's **Sign On** tab obtain the IdP metadata URL or exact XML.
      Compare the descriptor signer's SHA-256 fingerprint to an independently supplied
      fingerprint. Do not take both the certificate and its purported pin from the same download.

Okta's official guide describes custom app integrations, the SAML sign-in method,
metadata URL/“More details,” assignments, and dashboard testing:
[Create an app integration (Okta Developer)](https://developer.okta.com/docs/guides/create-an-app-integration/saml2/main/).

## 2. Fill the destination contract

Copy [`examples/config/resources/okta-saml.yaml`](../../../examples/config/resources/okta-saml.yaml)
and edit the destination. Keep private material as deployment-owned references
(`env:NAME`), never inline values.

| Pathwarden field | Value to record | Okta-side value/check |
|---|---|---|
| `metadata.name` | `________________` | Pathwarden route name; the Okta app label need not match |
| `spec.issuer` | `________________` | Okta IdP entity ID from trusted metadata |
| `spec.entity_descriptor_url` **or** `spec.entity_descriptor` | `________________` | Metadata URL or exact XML; never both |
| `spec.service_provider_issuer` | `________________` | SP entity ID / Entity ID |
| `spec.audience` | `________________` | AudienceRestriction expected by Pathwarden |
| `spec.acs` | `https://________________/web/sso/________________/callback` | Single sign-on URL / recipient URL |
| NameID format/source | `________________` | Name ID format and Application username |
| immutable subject attribute | `________________` | Signed, unique, stable Okta user identifier |
| group attribute name | `________________` | Attribute Statement name, usually `groups` |
| group filter | `________________` | Exact Okta group filter/value(s) |
| local role mapping | `________________` | Existing Pathwarden role(s) only |
| logout policy | `local_only` / `saml_single_logout` | If SLO: configure exact logout URL and verify it |
| Signer SHA-256 fingerprint / verification source | `________________` | Metadata signer, not the TLS certificate or assertion key |
| Okta assignments / bookmark audience | `________________` | Pilot people/groups only; record an excluded account |

Choose **one** login-name source: `username_attribute`, or
`use_email_name_id: true` with an email-format NameID. NameID is a login name, not
proof that the subject is the same existing principal. Always require a separate
stable, immutable signed subject attribute; never use a mutable display name or email
as the ownership key. For multi-valued group attributes, any exact matching value may
select its mapped role; missing or unmatched values grant nothing.

### Key-role check

- **Okta IdP signing certificate:** when configured, Okta uses the app's IdP signing
  certificate to sign the SAML response/assertion. Pathwarden verifies the assertion
  with the IdP key advertised by trusted metadata. Okta's documentation explains
  where to view/manage app signing certificates and SAML setup instructions:
  [Manage signing certificates](https://help.okta.com/en-us/Content/Topics/apps/manage-signing-certificates.htm).
- **Pathwarden SP signing key/certificate:** signs outbound requests when enabled.
  Publish only the public certificate in SP metadata and register it in Okta for
  the selected binding. This is not the IdP signing key.
- **Pathwarden SP encryption certificate/private key:** optional; if configured,
  Okta encrypts to the SP certificate and Pathwarden decrypts. Keep the private key
  deployment-owned.
- **Metadata signer versus assertion key:** the pinned certificate authenticates the
  metadata document itself. The trusted descriptor then supplies the IdP key(s) used
  to authenticate signed assertions; these are separate trust decisions and must be
  recorded separately. An unsigned metadata document is not acceptable: stop rather
  than treating a known assertion certificate as a substitute.
- **Binding/signature separation:** the checked-in example sets `sign_requests: true`,
  which signs Redirect-bound AuthnRequests with the Pathwarden SP key, and
  `require_signed_assertions: true` for POST-bound responses. Keep request, ACS/logout,
  assertion, response, and metadata signing as separate settings; an omitted binding
  is an unqualified gap, not an implicit default
  ([provider qualification guidance](../../reference/evidence/provider-qualification.md)).

## 3. Candidate → browser test → publish

Use the native v2 resource workflow. All revisions below are examples: use `status`
for an existing connector and preserve its current publication/default pointer.
This is the managed candidate workflow. A connector under static `sso.resources` is
file-owned configuration, not this candidate; do not edit both owners or expect
`pathwardctl sso draft/publish` to replace it. Move a static connector through a
reviewed configuration rollout, with the same metadata/key overlap and recovery
checks, before changing ownership.

Install the matching [deployment grant](../../../examples/config/grants/okta-saml.json) in
`PATHWARD_CANDIDATE_SECRET_POLICY` on every replica. It authorizes this cluster,
connector, registration and secret references; it contains no private key. The
app-scoped `PATHWARD_OKTA_CANDIDATE_SECRET_POLICY` is a different workflow.

```sh
resource=examples/config/resources/okta-saml.yaml
name=okta
public_url="${PUBLIC_URL:?set PUBLIC_URL to the registered public origin}"
sp_metadata_file=okta-sp.xml
pathwardctl sso status "$name"
pathwardctl sso plan "$name" --file "$resource"
pathwardctl sso draft "$name" --expected-revision 0 --file "$resource"
pathwardctl sso metadata "$name" --expected-revision 1 --candidate-revision 1 \
  > "$sp_metadata_file"
```


## 4. Okta Custom SAML app setup and assignment

Open the unassigned pilot app created in step 1, **not** the existing Teleport OIN
tile. Compare its settings with the exported SP metadata before assigning anyone.
Keep the independent metadata-signer certificate in the secret slot authorized by
the deployment grant; the grant references that slot, not a private key or login token.

- **Name ID:** select the recorded format and application username source. Keep it
  stable; if using email, separately release the immutable subject attribute.
- **Group attribute/filter:** add a Group Attribute Statement. For the checked-in
  mapping use Name `groups`, filter **Equals** `engineering`, target role `viewer`.
  For `username_attribute: email` and `stable_subject_attribute: uid`, also release
  two signed Attribute Statements: `email` from the user's email and `uid` from the
  tenant's immutable, non-reassignable identifier. Confirm values with a test identity.
- **Assignments:** assign the test user and allowed test group explicitly. Record one
  denied user/group with no assignment and one assigned user whose group has no local
  mapping. Assignment is an Okta app decision; it is not a Pathwarden role grant.
- **Immutable ID:** record the Okta user identifier emitted in the signed subject
  attribute (for example, a directory/object identifier chosen by the tenant), not an
  email alias. Do not claim a particular Okta identifier unless observed in the
  assertion and documented by the tenant.


Create the SP-initiated dashboard entry only after the app is configured:

- In Okta, create a **Bookmark** app (or equivalent app-launcher bookmark), set its URL
  to `https://<public-host>/web/sso/<name>/login`, and assign it to the same intended
  people/groups. This URL starts a fresh solicited AuthnRequest; it must not POST an
  unsolicited assertion to the ACS.
- If the Custom SAML app's native tile is not the intended entry point, hide that app
  from the end-user dashboard using its visibility setting, while leaving the bookmark
  visible to the assigned users. Record both assignments and visibility choices.

```sh
expected_revision=1
candidate_revision=1
pathwardctl sso test "$name" --expected-revision "$expected_revision" \
  --candidate-revision "$candidate_revision" --web-url "$public_url"
```

Open the one-use handoff in the same browser session/operator that initiated the test.
Complete the Okta login and verify the mapped identity, role, lifetime, and denial for
an unassigned or unmapped test user. A draft/test does not activate or publish, issue a
credential, or alter the default.

Publish **the exact candidate that passed**:

```sh
pathwardctl sso publish "$name" --expected-revision "$expected_revision" \
  --candidate-revision "$candidate_revision"
# If policy records the browser operator, append:
#   --tested-by "$operator_id"
```

For an existing publication, first use `status`; do not guess revisions or replace a
newer candidate with an older number. Publication does not select a default unless the
command is explicitly given `--make-default`.


## 5. Named login, then optional default

First use the named browser route and CLI route while the recovery login remains open:

```text
Browser: https://<public-host>/web/sso/<name>/login
```

```sh
pathward login --browser --auth "$name" --ca root-ca.pem
pathward whoami
```

The named route must not fall back to another connector. Verify an allowed assignment,
a denied assignment, mapped role, session lifetime, configured logout, and a fresh login
after logout. Do not configure an unsolicited assertion POST to the ACS; the bookmark
starts a solicited Pathwarden request.

Only after those checks, optionally select the published candidate as the cluster
default. Read `status` again: the **current** revision is now the publication revision
(2 in the example); the candidate is still 1. Record the opaque existing default
pointer revision separately. The server rejects a second `publish` of the same candidate.

```sh
current_revision="${CURRENT_REVISION:?set from status after named login}"
pointer_revision="${POINTER_REVISION:-}"
if [ -n "$pointer_revision" ]; then
  pathwardctl sso rollback "$name" --expected-revision "$current_revision" \
    --candidate-revision "$candidate_revision" --make-default \
    --expected-pointer-revision "$pointer_revision"
else
  pathwardctl sso rollback "$name" --expected-revision "$current_revision" \
    --candidate-revision "$candidate_revision" --make-default
fi
```

Here `rollback` reactivates a **previously activated** candidate as a new revision
and selects it atomically. It checks that the activation's role policy and material
still match. If they changed, review and test a new draft; do not bypass the fence.
If no default change is desired, stop after named login.
If an Okta-managed enrollment already owns the pointer, clear it through that
enrollment's scoped default operation before switching owners; a generic connector
cannot take it over merely by supplying its pointer revision.

## 6. Local recovery and reversible rollback

Keep the local administrator credential and the last known-good connector available
until the new route has been observed. Recovery does not contact Okta and must not
reuse a browser/device transaction from before recovery.

```sh
# Restore an earlier tested publication as a new fenced revision:
pathwardctl sso rollback "$name" --expected-revision "$current_revision" \
  --candidate-revision "$tested_old_revision" --make-default \
  --expected-pointer-revision "$pointer_revision"

# First pilot with no earlier publication: withdraw it instead.
# Refresh current_revision from status before this alternative:
# pathwardctl sso disable "$name" --expected-revision "$current_revision"
```
After rollback/clear: run `sso status`, start a new named login, and verify the local
administrator path. Rollback changes Pathwarden's active revision; it does not revoke
already-issued browser sessions, device credentials, or other residual credentials.
Revoke those through the normal local credential/session controls or let their TTL
expire, and record the residual access and revocation time. Retire an old Okta app or
assignment only after Pathwarden has no remaining dependency on it; do not delete the
recovery assignment during rollback.

