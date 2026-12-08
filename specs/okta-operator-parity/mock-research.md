# Testing Pathwarden's Okta integration without an Okta tenant

**Decision: use local fixtures; never use production Okta.** The original selection was based on public sources and inspection of the integrity-checked Okta emulator package. The [implementation tracker](tasks.md#phase-1--isolated-tests-and-durable-authority) now records which fixtures were actually exercised. No tenant, customer data or credentials were used.

## Recommended fixtures

| Direction under test | Use | Coverage and limit |
|---|---|---|
| Pathwarden → Okta management | [jsj/api-emulator-registry](https://github.com/jsj/api-emulator-registry/tree/main/providers/%40okta), MIT [`@api-emulator/okta@0.2.2`](https://registry.npmjs.org/@api-emulator/okta/0.2.2). Pin the [host package](https://registry.npmjs.org/api-emulator/0.9.0) and dependency lock too. | Local, stateful user lifecycle, group membership and app-user reads. Useful for common discovery and group membership cases. Not sufficient for authoritative app-write, pagination, inheritance or service-client tests; concrete differences below. |
| Browser ↔ Pathwarden ↔ IdP | [Keycloak 26.8.2](https://github.com/keycloak/keycloak/releases/tag/26.8.2), [Apache-2.0](https://github.com/keycloak/keycloak/blob/26.8.2/LICENSE.txt). Prestage the distribution, compatible JDK and browser; [import a synthetic realm](https://www.keycloak.org/server/importExport). | Real independent SAML/OIDC endpoints and cryptography for A01/A02. Not Okta MFA policy or a substitute for Okta-specific org/custom issuer discovery. |
| Okta-like client → Pathwarden SCIM | [`scim2-tester` 0.6.5](https://github.com/python-scim/scim2-tester/releases/tag/0.6.5), [Apache-2.0, Python ≥3.11](https://github.com/python-scim/scim2-tester/blob/0.6.5/pyproject.toml). Run against a fresh disposable Pathwarden database. | Independent **client** tests the actual SCIM server, including mutations. Supplement its generic checks with original sequences based on [Okta's SCIM 2.0 client reference](https://developer.okta.com/docs/api/openapi/okta-scim/guides/scim-20/); generic user DELETE is not Okta unassignment. |

### Management fixture: use its real coverage, not its name

The [local host interface](https://api-emulator.jsj.sh/docs/programmatic-api) supports `createEmulator({ service: "okta", port, seed })`, reset/snapshot and close. Prestage locked packages and use a TLS endpoint inside the disposable test network. Seed a synthetic user, two groups and two apps. First smoke criterion: mutate one group with Pathwarden's normal wire client, then independently read both groups and check that only the selected membership changed. No product-side alternate method, mock-only credential mode or public network fallback.

I checked the [`0.2.2` tarball](https://registry.npmjs.org/@api-emulator/okta/-/okta-0.2.2.tgz) against the registry SHA-512 before reading `api-emulator.mjs`. As the [emulator documentation](https://api-emulator.jsj.sh/docs/okta) suggests, it assigns an app user via `PUT /api/v1/apps/:appId/users/:userId`. [Okta assigns via `POST /api/v1/apps/{appId}/users`](https://developer.okta.com/docs/api/openapi/okta-management/management/tags/applicationusers/other/assignusertoapplication). The pinned list handler returns all assignments as `scope: "USER"` in one response. It cannot distinguish inherited assignments or test traversal of app-user pages. No `private_key_jwt`/`client_assertion` implementation was found in this provider file. A green run against it must not establish those contracts.

For those gaps, use a **narrow test-only HTTP fixture** that implements documented wire behavior independently of Pathwarden's client: real scoped service-token validation using test keys; direct vs inherited edges; correct POST and subsequent independent GET; same-origin `Link` pagination; deterministic 403/429, partial pages and lost write responses. Keep an inspectable provider-state journal distinct from Pathwarden's ledger. Do not build a second full IdP or teach production code the emulator's incorrect PUT. If the emulator's auth contract prevents the real client from connecting, run that scenario entirely against the narrow fixture; do not record an emulator pass.

An alternative, [Ancha's Okta mock](https://docs.ancha.io/tools/okta), documents the correct app-user POST, direct vs inherited assignments and `after` pagination. Its documented profile uses one org, a fake super-admin SSWS token and immediate lifecycle updates. That cannot qualify scoped OAuth, tenant isolation or eventual consistency; not selected for the default offline lane.

## Other GitHub candidates considered

[`ltsch/mock-scim-server`](https://github.com/ltsch/mock-scim-server/tree/a975080809df91a1ffdfa37ccfea30115e8ef945), [`sample-node-scim-server`](https://github.com/andreihava-okta/sample-node-scim-server/tree/34a120831c3d6af7009a8f93847c58c91ea8b032) and the [Okta Developer Flask example](https://github.com/oktadev/okta-scim-flask-example/tree/a72916c45121d27c520bde28d39a5641384df488) all **receive** SCIM requests. Running one instead of Pathwarden would test the sample server, not our inbound provisioning. [`GoodSystemOrg/mock-okta-oidc`](https://github.com/GoodSystemOrg/mock-okta-oidc/tree/44cbfcb6561323573b430400364ca7f1cdfecab9) is a login example, not a stateful Okta management implementation. None replaces the three fixtures above.

## Configure the protocol tests in the right direction

- For A01/A02, configure [Keycloak's SAML client](https://www.keycloak.org/docs/26.8.2/server_admin/index.html#_client-saml-configuration) with Force POST Binding. Use distinct HTTPS sites, not two localhost ports. Configure signed metadata separately from signed assertions, plus SP keys for signed requests and encryption. Record browser outcome and effective access, not the assertion. Use an actual authentication flow for positive fresh-MFA evidence; inserting `acr` tests parsing only. Supplement `/realms/...` with local discovery for [Okta's org and custom issuer shapes](https://developer.okta.com/docs/concepts/auth-servers/).
- For A03, the SCIM **client** calls Pathwarden: `GET /Users?startIndex=1&count=2`, plus `GET /Groups?startIndex=1&count=100` when group import is enabled; then filtered lookup, create, rename, deactivate and reactivate. Prioritize custom App Integration Wizard PUT updates. Some OIN lifecycle operations use PATCH. Unassignment deactivates; suspension does **not** emit SCIM deprovisioning. The suspension test changes upstream state and waits for pull.
- [Okta's published SCIM assets](https://github.com/okta/okta-developer-docs/tree/2e9d4c078b15097a571e4a8fffde3046944ce585/packages/%40okta/vuepress-site/.vuepress/public/standards/SCIM/SCIMFiles) are useful references, not an offline tenant. The [SPEC procedure](https://developer.okta.com/docs/guides/scim-provisioning-integration-prepare/main/#test-your-scim-api) uses hosted Runscope; the [CRUD procedure](https://developer.okta.com/docs/guides/scim-provisioning-integration-test/main/) also requires a real org, app and credentials. Do not tunnel a developer machine to either suite.

## Evidence policy

The SCIM server samples above play the same role as Pathwarden, not Okta's outbound provisioning client. They are **not** recommended dependencies. Keep the local fixture network egress-denied and independent of developers' environment credentials. Offline results can establish Pathwarden's behavior and cover fault case A04. A01–A03 and A05–A07 retain their separate **not run / tenant unqualified** status pending an authorized non-production organization.

## Primary sources consulted

* [`requirements.md`](./requirements.md) (approved scope and acceptance cases).
* [`ltsch/mock-scim-server` README](https://raw.githubusercontent.com/ltsch/mock-scim-server/main/README.md), [repository metadata/license](https://api.github.com/repos/ltsch/mock-scim-server), and [pinned branch commit](https://api.github.com/repos/ltsch/mock-scim-server/branches/main).
* [`andreihava-okta/sample-node-scim-server` README](https://raw.githubusercontent.com/andreihava-okta/sample-node-scim-server/master/README.md), [repository metadata/license](https://api.github.com/repos/andreihava-okta/sample-node-scim-server), and [pinned branch commit](https://api.github.com/repos/andreihava-okta/sample-node-scim-server/branches/master).
* [`oktadev/okta-scim-flask-example` README](https://raw.githubusercontent.com/oktadev/okta-scim-flask-example/master/README.md), [repository metadata/license](https://api.github.com/repos/oktadev/okta-scim-flask-example), and [pinned branch commit](https://api.github.com/repos/oktadev/okta-scim-flask-example/branches/master).
* [`GoodSystemOrg/mock-okta-oidc` README](https://raw.githubusercontent.com/GoodSystemOrg/mock-okta-oidc/main/README.md), [repository metadata/license](https://api.github.com/repos/GoodSystemOrg/mock-okta-oidc), and [pinned branch commit](https://api.github.com/repos/GoodSystemOrg/mock-okta-oidc/branches/main).
* For the semantics Pathwarden must emulate, Okta's public [Core Okta API](https://developer.okta.com/docs/reference/core-okta-api/), [Users API](https://developer.okta.com/docs/api/openapi/okta-management/management/tag/User), [Applications API](https://developer.okta.com/docs/api/openapi/okta-management/management/tag/Application), [Groups API](https://developer.okta.com/docs/api/openapi/okta-management/management/tag/Group), and [Application Groups API](https://developer.okta.com/docs/api/openapi/okta-management/management/tag/ApplicationGroups) are the authority. No calls to an Okta tenant were made.

## Encrypted SAML assertion backend decision

The web console uses `opensaml` 0.8.0's typed SP configuration. When a SAML
connector supplies `decryption_key`, it enables encrypted assertions and
requires a signed assertion; connectors without that key preserve compatibility
behavior. This is intentionally not a hand-rolled decrypt-and-reparse path:
`saml-rs` validates the signed response/assertion, decrypts with bounded XML
limits, revalidates the protocol profile, and verifies the decrypted assertion
([`saml-rs` flow source](https://docs.rs/crate/saml-rs/0.8.0/source/src/flow.rs#L542-L645)).
Its `XmlEncryptionPolicy::encrypt_assertions()` setting requires the decryption
credential and therefore rejects plaintext input ([`saml-rs` policy source](https://docs.rs/crate/saml-rs/0.8.0/source/src/config/policies.rs#L216-L271)).

The approved workspace now selects `opensaml = 0.8.0` with its `crypto-aws-lc`
backend. Upstream exposes `crypto-aws-lc`, `crypto-fips`, and
`crypto-rustcrypto`; RustCrypto RSA key-transport decryption remains gated by
RUSTSEC-2023-0071, so no insecure opt-in is used
([opensaml 0.8.0 release metadata](https://crates.io/api/v1/crates/opensaml/0.8.0)).
AWS-LC is the approved safe backend for encrypted-assertion acceptance.

`vendor/saml-rs` is based on the [0.8.0 release source](https://github.com/salasebas/saml-rs/tree/75c648e3d6dc41c39ed2e94f0f9bce60ca2f4529). When decryption replaces an `EncryptedAssertion`, its child can inherit the `saml` namespace from that wrapper. Preserve the in-scope bindings with the library's standalone-element extractor before the wrapper disappears. Do not infer missing bindings or relax signature checks. The regression is `cargo test --locked -p saml-rs --lib crypto::enc::tests`. Drop the patch when both that regression and the independent `saml-assurance` browser lane pass on a released verifier.

This backend selection applies to SAML XML signatures and key transport, not
Pathwarden's TLS stack. The independent Keycloak and Chromium lane is separate
from the synthetic OIDC fixture for Okta's [org and custom authorization server
layouts](https://developer.okta.com/docs/concepts/auth-servers/). Neither is
evidence of interoperability with an actual Okta tenant.
