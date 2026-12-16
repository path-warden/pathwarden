<!-- doc: evidence -->
# Provider profiles and qualification

`test/cross-provider/provider-profiles.json` is the versioned catalog. A profile is a protocol recipe, not a vendor dialect implementation. Each row pins its version, required fields, bindings/authentication modes, negative cases, and evidence status.

The catalog is not an availability or support advertisement. `recipe-only` and
`offline-fixture-only` rows must remain unadvertised; only a result row with
`status: observed-offline` may be surfaced, and that status still describes
the named disposable fixture rather than the vendor. The runner emits
`advertised: false` for unrun rows and rejects catalog rows that try to set an
advertisement flag.

OIDC presets pin the interoperable choices needed by an operator recipe:
`token_endpoint_auth_method` and `pkce_method` are explicit (`client_secret_basic`
and `S256` in the installed profiles). SAML presets keep ACS/request/logout
bindings separate from assertion, response, and metadata signing. An omitted
binding is an unqualified gap, not an implicit default.

## Rendering a typed inactive draft

Catalog presets intentionally include vendor/operator notes that are not
Pathwarden connector fields. Render only the supported schema fields after
supplying every required value:

```sh
python3 test/cross-provider/render-profile.py keycloak-oidc-v1 --name kc \
  --set issuer=https://idp.example/realms/acme \
  --set client_id=pathwarden --set client_secret=env:KC_SECRET \
  --set redirect_uri=https://pathwarden.example/web/sso/kc/callback
```

The command emits one `enabled:false`, revision-zero draft. Overrides are
restricted to inputs present in the selected profile and are type-checked
(including certificate string lists and exact `env:NAME` secret references).
It refuses unknown connector fields, unresolved placeholders, duplicate/unknown
mappings, malformed or inline secrets; unsupported recipe hints such as
`pkce_method` are printed as operator notes rather than silently serialized.
Supply claims and mappings only after inspecting the target discovery document
or signed metadata.

## Preset facts

The generic Keycloak presets follow the provider's documented realm-scoped
endpoints and settings:

- OIDC discovery is realm-scoped; use the discovered issuer, endpoints, and
  JWKS rather than a host-wide assumption. Configure a confidential client with
  exact HTTPS redirect URI and PKCE S256
  ([Keycloak OIDC layers](https://www.keycloak.org/securing-apps/oidc-layers);
  [client credentials](https://www.keycloak.org/docs/26.8.2/server_admin/#_client-credentials)).
- SAML metadata is fetched from the realm descriptor. Keep request binding,
  response binding, assertion signing, document signing, and metadata signing
  as separate fields; a successful POST callback does not prove a signed
  descriptor ([Keycloak SAML client configuration](https://www.keycloak.org/docs/26.8.2/server_admin/#_client-saml-configuration)).
- `acr_values`, `ForceAuthn`, and a fresh timestamp do not independently prove
  MFA. Qualification must inspect the verified `auth_time`/ACR or
  `AuthnContextClassRef` and the configured realm flow
  ([Keycloak step-up flow](https://www.keycloak.org/docs/26.8.2/server_admin/#_step-up-flow);
  [SAML step-up](https://www.keycloak.org/docs/26.8.2/server_admin/#_step-up-authentication-saml)).

## Run the catalog and offline lane

Validate every recipe and produce a secret-free result record:

```sh
bash test/cross-provider/qualify.sh
```

Select one profile with its exact ID:

```sh
bash test/cross-provider/qualify.sh keycloak-saml-v1
```

The fixture lane is shared by the installed generic Keycloak profiles and runs
the disposable local browser/CLI scenarios. It is not an Okta tenant run:

```sh
PATHWARD_RUN_FIXTURE=1 \
PATHWARD_IMAGE=pathwarden-server:qualification \
PATHWARD_PATHWARD="$PWD/target/debug/pathward" \
PATHWARD_PATHWARDCTL="$PWD/target/debug/pathwardctl" \
bash test/cross-provider/qualify.sh keycloak-oidc-v1
```

Use `keycloak-saml-v1` for the signed SAML interoperability lane. The command captures the
runner's actual output and writes `observed-offline` only for scenarios whose
profile-specific candidate or protocol marker is present. Failed runs are `failed`;
unselected rows retain their previous evidence for the same catalog version.
No catalog declaration is treated as observed evidence. The OIDC lane checks
normal mapped-user sign-in, protected-resource allow and denial, and logout. The
SAML lane checks a signed callback, distinct mapped-user RBAC denial, and whether
a new non-forced login requires credentials after logout.
Callback rejection is not counted as protected-resource denial. These are browser
observations against the disposable Keycloak realm, not Okta tenant evidence.

The fixture's `test-oidc` connector is configured for OIDC RP-initiated logout with
an exact registered post-logout callback. A test of that path must report the
actual top-level browser navigation and Keycloak end-session response; discovery
or local cookie deletion is not sufficient. To exercise rollover, the fixture
reimports the same realm with a new signing key. It checks the old and new public
certificate fingerprints against the issuer's JWKS and repeats the browser login
and protected-resource checks without restarting either Pathwarden replica. For
OIDC the operator disables the old revision, tests a candidate against the new
JWKS, and publishes that candidate. This is a planned cutover, not uninterrupted
login across an unannounced key change. SAML uses a signed descriptor containing
both assertion keys before the switch; it does not demonstrate old-key rejection
after the overlap ends.
Teardown checks project containers, networks, volumes, and local fixture files.

The `keycloak-oidc` lane runs only the generic OIDC candidate against its
registered issuer. The separate `candidates` acceptance suite still runs all
four candidate providers. Neither suite infers OIDC evidence from SAML.

## Evidence status

- Catalog `offline-fixture`: an installed disposable provider fixture exists.
- Catalog `offline-fixture-only`: only a protocol fixture exists; vendor-specific
  tenant behavior is not represented.
- Catalog `recipe-only`: setup and negative cases are documented, but no
  installed local provider or authorized tenant is available.
- Result `observed-offline`, `failed`, or `not-run`: generated solely from the
  selected command's actual output; these are not catalog declarations.
  Observed rows record the Keycloak reference pinned in `test/okta/images.lock`
  and the local Pathwarden image ID inspected for the run. Local revocation
  is recorded separately from protocol-specific upstream logout.

## Actual fixture proof inventory

The checked-in result record contains observed output only for the disposable
generic Keycloak lanes:

- `keycloak-oidc-v1`: Keycloak `26.8.2` image digest
  `sha256:7e66a96e4739239070aeaf72e4c5decf0f7f682cfc725b9f7ea2b336eaba38b3`;
  Pathwarden image ID and before/after realm signer fingerprints are recorded
  in `qualification-results.json`.
- `keycloak-saml-v1`: the same pinned Keycloak image and a separate
  before/after signer-fingerprint pair are recorded there.

These records prove only the fixture markers listed in each result row. The
OIDC record has no observed MFA case, and the SAML record has no observed
candidate or MFA case; neither is promoted to live qualification. No Okta,
GitLab, OneLogin, AD FS, JumpCloud, Ping, NetIQ, or Duo tenant output is
present. Required prerequisites for those lanes are an authorized
non-production deployment, disposable users/groups, and permission to collect
issuer/metadata, callback, logout, rollover, and MFA evidence without changing
the historical result file.

No profile in this catalog is live-qualified. There are no remote tenant
credentials, deployment writes, propagation measurements, production SLA
observations, or vendor-specific MFA claims. Exact gaps are retained in each
row's `live_gap` field:

- GitLab: the recipe is unqualified. Prompt and group mapping need a real claims check.
- Keycloak: the installed generic realm is covered by the fixture lanes; arbitrary realm transforms and signed metadata variants need qualification.
- OneLogin: descriptor, NameID format, and assertion shape need a tenant run.
- AD FS and JumpCloud: canonicalization and requested-context comparison need their actual servers.
- PingOne/PingFederate: OIDC/SAML claims and freshness dialects need actual deployments.
- NetIQ: actual ACR representation and MFA validation need an issuer run.
- Okta: both rows are offline-only; an authorized non-production org is required for issuer policy, key propagation, SLO, and MFA behavior.

Duo is intentionally not a provider row: Duo-backed MFA is an upstream OIDC/SAML policy and must be qualified through that upstream profile, not advertised as a native connector.

## Workforce provisioning (P18–P19)

These are opt-in integrations, not login presets. Install the approved source connector and local roles first. Deploy the same owner files on every serving replica **after** all replicas understand workforce revocation. Do not roll a serving replica back to a version that ignores this authority. Both files are JSON arrays: a regular file, no final symlink, at most 1 MiB, owned by root or the daemon user, with no group or other permissions. A missing configured file or invalid registration prevents startup. Removing the file is not a disconnect.

Enrollment pins a backend-managed source publication, or its absence for a static connector. A replacement publication cannot inherit the enrollment. Use a separately reviewed source and enrollment for cutover. Before enabling a source on an upgraded cluster, revoke any pre-upgrade credentials for the pilot cohort; older credentials cannot contain a workforce revocation marker.

**Generic SCIM (P18).** Set `PATHWARD_GENERIC_SCIM_FILE`. Each entry has `tenant`, `integration`, `connector`, `issuer`, `client_id`, `client_secret`, `scopes` and `lists`. Each list has an `id`, `title` and nonempty `roles`. Configure a signed-assertion SAML connector whose immutable subject attribute equals the SCIM User's `externalId`. Neither a display name nor equal email establishes ownership. Bind each normalized group title to exactly one pre-created list; ambiguous names contribute no roles.

Give the provisioning client a dedicated secret. Use HTTP Basic at `POST /workforce/{tenant}/{integration}/oauth/token` over TLS, with form `grant_type=client_credentials` and the needed subset of `scim.read scim.write`. Tokens last five minutes and work only on the issuing enrollment's `/workforce/{tenant}/{integration}/scim/v2` base. For overlapping edits send `If-Match` from the resource's `ETag`; on `412`, reread and reapply the intended change. The configuration digest pins the confidential client: replacing its secret in place is not a rotation workflow. Legacy SCIM and managed Okta retain their own endpoints and credentials.

**Microsoft Entra (P19).** Set `PATHWARD_ENTRA_WORKFORCE_FILE`. Each entry has `cluster`, `tenant` (directory GUID), `integration`, `connector`, `issuer`, `service_principal_id` (resource enterprise application's **object ID**), `client_id` (separate reader application's **application ID**), `client_secret_env` (environment variable name), `interval_secs` (5–3600), `stale_after_secs` (interval–86400) and `list_bindings`. A list binding has `id`, `title`, `roles` and `external_id` (governed group's object ID). Use the tenant-specific v2 OIDC issuer or tenant SAML issuer and signed object identifier. Public cloud only. Review the reader application's effective consent: `Application.Read.All`, `User.Read.All`, `GroupMember.Read.All`. Do not grant write permissions. Hidden group memberships and sovereign clouds are not qualified.

Only complete observations grant access. Enterprise application assignments constrain eligibility; transitive membership in the configured groups determines governed list roles. Interrupted pages resume; loss of delta history requires full resynchronization. During a transient outage, the last accepted observation cannot authorize past its configured freshness deadline.

**Disconnect and adoption.** Use a verified operator certificate with `WorkforceIntegration` permission on the cluster, tenant and integration. `GET /auth/v1/workforce/{tenant}/{id}/status` returns the current revision and counts. `POST` to `.../disconnect` with `expected_revision`; reread status for `enabled: false`, retained counts and the cleanup receipt. Disconnect revokes the enrolled source, not unrelated integrations or remote directory objects. For generic SCIM only, `POST` to `.../adopt` requires `expected_revision`, `user_id`, `alias`, `alias_revision` and `prior_principal`. Review both identities before approval. Never infer adoption from a matching label.

**Evidence boundary:** independent generic SCIM SDK, signed SAML and isolated Graph fixture. No SailPoint deployment, live Entra tenant, remote provisioning writes, or measured propagation SLA. See the [SCIM protocol review](../../../specs/cross-provider-sso-parity/p18-scim-protocol-review.md) and the P19 permission review linked from the [approved design](../../../specs/cross-provider-sso-parity/design.md).

## Outbound assignments and SAML issuance (P20–P21)

Both integrations default off. Their [approved scope](../../../specs/cross-provider-sso-parity/design.md) is local implementation and isolated tests, not deployment or live qualification. The owner files are JSON arrays. Install the same inputs on every serving replica. Do not use inbound connector credentials.

**AWS assignments:** `PATHWARD_AWS_ASSIGNMENTS_FILE` registers `cluster`, `tenant`, `integration`, `region`, `identity_store_id`, `max_grant_secs` (1–86400), `reader`, optional `writer`, and `edges`. Reader/writer objects name separate credentials via `access_key_id_env`, `secret_access_key_env`, optional `session_token_env`. Each edge name maps to `requester`, `reviewer`, `consenter` and `edge` (`instance_arn`, `account_id`, `permission_set_arn`, `principal_type` USER or GROUP, `principal_id`). The operator verifies IDs against the intended store; the client does not discover principals by name or email. Scope IAM separately as described in the [permission review](../../../specs/cross-provider-sso-parity/p20-aws-assignment-review.md).

Read `GET /auth/v1/aws/assignments/{tenant}/{id}` and post commands to that URL using the reviewed `revision`: `request` (edge name, absolute Unix `expires_at`), `review` (edge, `approve`), then `consent` (edge, full `tuple`, same expiry). `GET .../edges/{edge}` uses the independent reader. Only a consented, absent direct assignment can be created. Reserve this exact tuple for one owner throughout the grant: AWS cannot distinguish removal and recreation of an identical tuple by another administrator. If external ownership changes, stop automation and investigate.

Post `disable` with the current revision to stop new grants; retain credentials and run the worker until every owned deletion has terminal success **and** complete independent absence readback. A dispatch already in flight may still land and require draining. `*_dispatch_unconfirmed` or `quarantined` is not proof of grant, revocation, or safe teardown. Inspect remote operation history and the complete exact-edge inventory with the AWS owner; never retry blindly, adopt a preexisting edge, or remove the journal to clear an alarm. Local expiry does not terminate an existing AWS session.

**Downstream SAML:** `PATHWARD_DOWNSTREAM_SAML_FILE` registers `cluster`, `tenant`, `id`, `revision` (starts at 1; increments by one), `enabled`, and `provider`. The provider specifies distinct `entity_id` (SP) and `idp_entity_id`, exact `acs`, SP `start_url`, and `idp_redirect_url` ending in `/web/saml/{tenant}/{id}/sso`. Supply owner-pinned `metadata_xml`; set `metadata_pin` to a PEM verification certificate for signed metadata, or `""` for the exact owner-pinned document. Set the inbound `connector`, nonempty `allowed_roles` and explicit `allowed_traits`. Use dedicated `PATHWARD_IDP_*` references `outbound_key_env` and `subject_secret_env` (independent random pairwise secret, at least 32 bytes), plus `outbound_certificate` and optional `overlap_certificate`. Replacing the pairwise secret changes the SP's user identifiers; never use that as a transparent rotation.

Provide `/web/saml/{tenant}/{id}/metadata` to the SP. Configure signed RSA-SHA2 Redirect requests and signed assertions at the exact registered POST ACS. The portal launch requires fresh approval before navigating to the SP; issuing the resulting assertion requires approval bound to the signed request. There is no unsolicited assertion endpoint. The SP must enforce recipient, audience, request correlation, time and replay independently.

For rollover, publish the next public cert as overlap, confirm each SP has imported it, then publish the next key as active with the previous public cert as overlap. Keep both through the downstream cache and assertion-validity windows; retirement has a 90-second minimum after activation. Disable with a newer revision, `enabled:false`, `provider:null`, before removing the entry. Already-issued assertions may remain usable until their expiry; disabling cannot terminate an SP session. See the [downstream protocol review](../../../specs/cross-provider-sso-parity/p21-downstream-saml-review.md) before onboarding an external SP.

## P18–P22 release qualification record

**Decision: isolated profiles passed; hold external release.** Candidate `8eaabb3a162fc0929ad80bf90f223a8a0731efba` (Pathwarden 0.1.0, Rust/Cargo 1.98.0, Linux x86-64). These are five independent [REQ-009 release decisions](../../../specs/cross-provider-sso-parity/tasks.md#d--separate-releases-beyond-inbound-login), not inbound-login catalog results. No live credentials were used and no deployment or vendor-side change was made. No release owner has signed these rows.

| Milestone and fixture | Passed on the candidate | Not run / evidence required before promotion |
|---|---|---|
| **P18 · Generic SCIM** — `scim2-client` 0.14.1, `scim2-models` 0.12.4, scoped client credentials (300 s); separate signed SAML fixture | **3 tests.** SDK discovery and User/Group lifecycle; concurrent rename returned 200/412 and retry succeeded. Read-only writes and wrong-tenant reads were denied; ambiguous list names granted nothing. List removal denied an existing signed-in session; deactivate/reprovision did not restore old credential authority. Disconnect returned a cleanup receipt. | This is generic-client evidence, not SailPoint certification. For a deployment claim, use the intended provisioning client and signed SAML source together; record stable IDs, successful and denied resource decisions, and the disconnect receipt. |
| **P19 · Entra workforce** — loopback Graph v1.0 fixture, 5 s polling / 300 s staleness | **2 tests.** Page-two 401 withheld admission; a fresh sync object resumed at the checkpoint. Only an assigned, verified object ID gained access. Transitive removal changed app credential issuance from 200 to 403. Delta 410 forced full resync without restoring old credentials; disconnect left the sibling enrollment valid. | Sync-object restart is not a daemon/DB restart. Verify durable recovery across replicas and an authorized Entra tenant's actual app-only grants, direct assignment, nested removal and propagation time. |
| **P20 · AWS IAM Identity Center** — distinct signed reader/writer calls to a loopback service, SQLite restart, simulated 299 s grant | **3 tests.** Consent did not itself dispatch. Delayed operation success without independent visibility did not establish ownership. Expiry led to one create and one delete with absence readback. A later-page denial, preexisting edge and lost response did not authorize takeover or blind retry. | No AWS sandbox, IAM evaluation or existing AWS session was tested. With the sandbox owner, baseline the exact and unrelated tuples, run consent → grant → expiry → drain, and retain redacted operation IDs, complete reader results, residual sessions and final inventory. |
| **P21 · Downstream SAML** — two SP configurations using OpenSAML 0.8.0; signed Redirect requests / POST assertions, 60 s assertion cap | **3 tests.** SPs accepted correlated assertions with separate attribute policies; wrong-peer and replayed assertions were rejected. The portal handler required fresh action approval. Registration enforced signer overlap and refused premature retirement; disable fenced the stale registration. | Two local SP configurations are not two vendor products. Exercise both actual SPs in browsers, including dashboard launch, authenticator interaction, metadata-cache rollover, replay denial and post-disable residual SP sessions. Handler approval is not browser/MFA evidence. |
| **P22 · Okta identity security** — local HTTPS service app, SQLite and scoped console; console fixture retention 1 day / stale after 60 s | **8 tests.** Empty poll and expired cursor were distinguished; SQLite reopen preserved the cursor and deduplicated replay. Interrupted inventory retained its last complete snapshot without changing roles or assignment state. Wrong-tenant access was denied, disable fenced pending work, and purge preserved a sibling. Earlier local browser verification showed the coverage gap and inferred path, then cleared both on a wrong-tenant request; not rerun in this pass. | Verify effective read-only grants/resource sets, real System Log and inventory pagination, and scoped disable/purge in an authorized Okta org. Separately verify backup/journal retention: a live-store purge does not erase either. [Operator procedure](../../identity-governance-and-security/security/identity-security-telemetry.md#identity-security-telemetry-p22). |

**Reproduce the isolated pass.** Run from the repository root with the locked Rust dependencies and local `pathwarden-okta-scim:fixture` image available. The observed image ID was `sha256:a22356f6daeb266b3d4b940f4e879926d91244e2b4fa44783340667e038945bb`. The SCIM SDK is opt-in: omitting `PATHWARD_TEST_SCIM_SDK=1` skips it even if the Rust test reports success.

```sh
PATHWARD_TEST_SCIM_SDK=1 cargo test --offline --locked -p pw-auth --lib generic_scim_sdk_lifecycle
cargo test --offline --locked -p pw-webadmin --lib -- workforce_signed_saml signed_workforce_predicate entra_admission_requires
cargo test --offline --locked -p pw-auth --lib entra_workforce::
cargo test --offline --locked -p pw-auth --lib aws_assignment::
cargo test --offline --locked -p pw-webadmin --lib downstream::
cargo test --offline --locked -p pw-auth -p pw-adminops -p pw-webadmin -p pw-okta-client --lib telemetry
cargo test --offline --locked -p pw-okta-client --test https_management telemetry
cargo clippy --offline --locked -p pathward-server -p pw-auth -p pw-webadmin -p pw-adminops -p pw-scim -p pw-rbac -p pw-okta-client
```

**Run outcome:** 19 passed, 0 failed, 0 ignored across the selected cases; Clippy exited successfully with warnings. The SDK ran with networking disabled over a mounted Unix socket. After the run, Docker reported zero containers (running or stopped) from that fixture image. The remaining cases used local test state; no cloud cleanup was needed. Simulated expiry and injected provider errors do not measure production latency or retention.

**Release-owner gate:** In addition to each row's missing evidence, attach workspace CI for the candidate, two-replica PostgreSQL and rollback/restore evidence, and a verified local recovery login. For each proposed profile record build and peer version, approved scope, expected and observed allows/denials, timestamps, residual access, teardown and owner decision. Keep failed and unrun cases in the record. Do not promote another row on the strength of one provider's sign-off.

## Sources

The catalog is a protocol recipe, not vendor qualification. Vendor documentation establishes configuration facts; only `qualification-results.json` records Pathwarden observations.

- **Keycloak OIDC/SAML:** [OIDC layers](https://www.keycloak.org/securing-apps/oidc-layers), [SAML client configuration](https://www.keycloak.org/docs/26.8.2/server_admin/#_client-saml-configuration), [ACR-to-assurance mapping](https://www.keycloak.org/docs/26.8.2/server_admin/#_mapping-acr-to-loa-realm).
- **Okta OIDC/SAML:** [authorization servers](https://developer.okta.com/docs/concepts/auth-servers/), [step-up authentication](https://developer.okta.com/docs/guides/step-up-authentication/main/), [SAML fields](https://help.okta.com/en-us/content/topics/apps/aiw-saml-reference.htm), [SLO](https://help.okta.com/en-us/content/topics/apps/apps_single_logout.htm).
- **GitLab OIDC:** [provider and claims](https://docs.gitlab.com/integration/openid_connect_provider/), [discovery](https://gitlab.com/.well-known/openid-configuration).
- **OneLogin SAML:** [custom connector field reference](https://onelogin.service-now.com/kb_view.do?sys_kb_id=8a1f3d501b392510c12a41d5ec4bcbcc).
- **AD FS SAML:** [relying-party trust settings](https://learn.microsoft.com/en-us/powershell/module/adfs/set-adfsrelyingpartytrust), [version-specific context rules](https://learn.microsoft.com/en-us/previous-versions/adfs-2.0/hh599318%28v=msdn.10%29).
- **JumpCloud SAML:** [custom SAML application](https://jumpcloud.com/support/sso-using-custom-saml-application-connectors), [connector fields](https://jumpcloud.com/support/sso-application-connector-fields).
- **PingOne OIDC:** [OIDC application settings](https://docs.pingidentity.com/pingone/applications/p1_edit_application_oidc.html), [token authentication](https://docs.pingidentity.com/pingone/applications/p1_token_endpoint_authentication_methods.html), [step-up](https://docs.pingidentity.com/pingone/authentication/p1_stepup_authentication_for_apis.html).
- **PingFederate SAML:** [ACS settings](https://docs.pingidentity.com/pingfederate/13.1/administrators_reference_guide/help_spprotocolsettingstasklet_assertionconsumerservicestate.html).
- **NetIQ Access Manager OIDC:** [OAuth application developer guide](https://www.microfocus.com/documentation/access-manager/developer-documentation-5.1/pdfdoc/oauth-application-developer-guide/oauth-application-developer-guide.pdf).
- **Duo boundary:** [generic SAML integration](https://duo.com/docs/sso-generic); Duo is upstream policy, not a native connector row.

These sources do not justify MFA claims by themselves. Qualification must record returned ACR/authentication time or SAML authentication context, the configured policy, and a negative weaker/stale case. No remote tenant was exercised for this catalog; only the pinned disposable Keycloak lanes are `observed-offline`.
