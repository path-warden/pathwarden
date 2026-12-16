<!-- doc: landing -->
# Single sign-on

Authenticate people through the identity provider your organization already uses, then map their groups to Pathwarden roles.

- [Generic OIDC](oidc.md) — any standards-compliant OpenID Connect provider.
- [Okta](okta.md) — the Okta OIDC connector and Okta-specific operations.
- [Okta SAML worksheet](okta-saml.md) — the operator worksheet for an Okta Custom SAML application.
- [SAML 2.0](saml.md) — the generic SAML connector, with pinned signed metadata.
- [GitHub OAuth](github.md) — organization and team mapping.
- [Logout and recovery](logout-and-recovery.md) — logout policies, propagation delay, and client readiness.

## Rules that apply to every connector

These hold regardless of provider, and most connector problems are one of them.

**Secrets are references, not values.** A connector resource stores only a secret reference. The referenced client secret or certificate is resolved at activation and is redacted from summaries, diagnostics, audit records and errors.

**Every role comes from an explicit mapping.** Unmapped upstream groups, organizations, teams and attributes **never** become Pathwarden roles. A login with no mapped role is denied. There is no fallback role and no implicit default.

**Login state is single-use and expires.** OIDC uses nonce validation and PKCE S256. Provider HTTP calls use HTTPS outside test mode, with bounded bodies, deadlines, same-origin redirects and sanitized errors. For a private provider authority, point `PATHWARD_IDP_CA_FILE` at a deployment-owned PEM trust bundle.

**Provider authentication context is provenance, not local multi-factor.** `required_acr` on a typed OIDC connector requests and checks the returned context, but ordinary sign-in records provider methods for provenance only. Never treat an unsolicited `acr` or `amr` as authorization for another action. Local per-session multi-factor is a [separate control](../access-controls/mfa-and-webauthn.md).

**A passing diagnostic is not a login.** Diagnostics check activation and redirect construction. They **skip** the callback, token exchange, token validation, username extraction and role mapping. Checking assignments and role mapping requires completing a real login.

## Typed resources, not server config entries

The connector examples in this section are **typed resources**, not entries in the server configuration's connector list. `schema_version` is `1`. Submit revision `0` for a new backend resource and the current revision for an update; published revisions advance on write.

For file-owned connectors, place typed resources under the configuration's resources list with revision `0` and `env:VARIABLE_NAME` references instead of backend secret references, and configure those variables on **every replica**. Connector names must be unique across both lists.

`logout_policy` defaults to `local_only`.

## Staging a candidate

`pathwardctl sso plan` and `sso draft` accept native v1 JSON or YAML, or a v2 SAML YAML resource. Neither planning nor saving a draft activates anything, changes the cluster default, or grants access to a referenced secret.

Every mutating `sso` command is revision-gated: it takes the revision you believe is current and refuses if the real one differs, so a concurrent change by another operator fails loudly instead of silently overwriting yours. Read the current revisions with `sso status` rather than assuming them.

> [!IMPORTANT]
> Keep a working local recovery login, and test it, before making any connector the default. A default connector that is also broken locks out every administrator. See [Logout and recovery](logout-and-recovery.md).
