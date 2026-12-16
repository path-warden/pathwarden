<!-- doc: guide capability -->
# Generic OIDC

> **Status:** Available · [Evidence](../../../crates/sso/)

Configure any standards-compliant OpenID Connect provider as a connector.

## How it works

Pathwarden drives the authorization-code flow: it redirects to the provider, exchanges the code, verifies the ID token against the provider's key set with the issuer pinned, converts claims to traits, and maps those traits to roles.

Nonce validation and PKCE S256 are used throughout, and login state is single-use and expires.

Role mapping is explicit. Each mapping names a claim, a literal value, and the existing local roles that match selects. **An unmapped group becomes nothing**, and a login with no mapped role is denied.

Trait release is separate from role mapping. A role whose selector reads a trait the connector does not release matches nothing, so a correct mapping and a correct role can still produce no access.

## Prerequisites

- An administrator credential with the four `PATHWARDCTL_*` values set, and a tested [local recovery login](logout-and-recovery.md).
- The provider's issuer URL, a registered client, and a client secret stored as a **secret reference** rather than a literal.
- The local roles you intend to map onto, already created.
- Two test accounts: one in a group you will map, one in no mapped group.
- For a private provider authority, `PATHWARD_IDP_CA_FILE` pointing at a deployment-owned PEM bundle on every replica.

## Step 1 Write the connector resource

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

`redirect_uri` must be the exact destination callback, and the same value must be registered at the provider. `allowed_signing_algorithms` constrains what the ID token may be signed with; keep it narrow.

`required_acr` requests and checks the returned authentication context. It records what the provider did; it is not local multi-factor.

## Step 2 Plan and draft the candidate

```sh
pathwardctl sso plan workforce --file connector.yaml
pathwardctl sso draft workforce --expected-revision 0 --file connector.yaml
```

`--expected-revision 0` asserts no revision exists yet. Neither command activates anything or grants access to the referenced secret.

## Step 3 Read the revisions

```sh
pathwardctl sso status workforce
```

Every later command needs the current, candidate and pointer revisions. Read them rather than assuming; the numbers below are illustrative.

## Step 4 Test the candidate

```sh
pathwardctl sso test workforce --expected-revision 1 --candidate-revision 1 --web-url https://pathwarden.example.com
```

This prints a one-use browser handoff. Complete it in the initiating operator's browser. The current configuration keeps serving throughout.

Sign in with **both** test accounts here, because a diagnostic skips the callback, token exchange, validation, username extraction and role mapping. Those stages only run in a real login.

## Step 5 Publish

```sh
pathwardctl sso publish workforce --expected-revision 1 --candidate-revision 1 --tested-by admin
```

`--tested-by` refuses a candidate whose browser test was not completed by the named operator. Publishing activates the connector; it does **not** make it the default.

## Verify

Both results come through the same connector, so only the group mapping differs.

### Allowed

Sign in as the account in the mapped group, then perform the operation its role permits:

```sh
pathwardctl role ls
```

It succeeds, and the account holds exactly the expected role. Check the released traits too: a role that matched through an empty selector rather than the intended trait also succeeds, and that is a policy problem.

### Denied

Sign in as the account in no mapped group and attempt the same operation:

```sh
pathwardctl role ls
```

Authentication **succeeds** and the operation is refused, because an unmapped claim maps to no role. The distinction matters: failing to authenticate means the connector is misconfigured, whereas authenticating and then being refused is the access decision working.

## Roll back

```sh
pathwardctl sso rollback workforce --expected-revision 2 --candidate-revision 1
```

If the connector is the default and sign-in is broken, use the local recovery profile first, then disable it:

```sh
pathwardctl sso disable workforce --expected-revision 2
```

Rolling back does not revoke certificates already issued through the connector. Apply a [lock](../access-controls/locks.md) to end those sessions now.

## Troubleshooting

**Sign-in succeeds but the person has no access.** Their group is not mapped, or the claim the role's selector reads is not released. Check the trait allowlist first.

**The ID token is rejected.** Check `allowed_signing_algorithms` includes what the provider actually uses, and that the issuer matches exactly. The issuer is pinned.

**The callback fails with a redirect error.** `redirect_uri` must match the registered value exactly, including scheme and trailing path.

**Logout does not end the provider session.** `oidc_rp_initiated` requires discovery metadata with a valid `end_session_endpoint`. Local revocation happens first and stands regardless. See [Logout and recovery](logout-and-recovery.md).

**A provider behind a private authority cannot be reached.** Set `PATHWARD_IDP_CA_FILE` to a deployment-owned PEM bundle on every replica.

**The diagnostic passes but logins fail.** Expected. The diagnostic checks activation and redirect construction only.

## Next steps

- [Okta](okta.md) and [SAML 2.0](saml.md) — provider-specific connectors.
- [Logout and recovery](logout-and-recovery.md) — the recovery login that must be tested first.
- [Roles](../access-controls/rbac.md) — what a mapped role grants.
