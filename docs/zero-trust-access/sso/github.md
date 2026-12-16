<!-- doc: guide capability -->
# GitHub OAuth

> **Status:** Available · [Evidence](../../../crates/sso/)

Map GitHub organizations and teams to Pathwarden roles.

## How it works

Pathwarden requests the `read:user read:org` scopes, reads the authenticated login, the organizations and the teams, and **unions only explicitly mapped roles**.

Two things are worth knowing before choosing this connector:

- **GitHub provides no verifiable OIDC authentication context in this flow.** Configuring `required_acr` therefore **fails closed** rather than being ignored. If you need an authentication-context requirement, this is not the connector for it.
- **Upstream logout is not supported.** `logout_policy` can only be `local_only`. Revoking the Pathwarden session does not end the GitHub session.

Organization membership and team membership are mapped separately, so you can grant broadly by organization and narrowly by team.

## Prerequisites

- An administrator credential with the four `PATHWARDCTL_*` values set, and a tested [local recovery login](logout-and-recovery.md).
- A registered GitHub OAuth application, with its client secret stored as a **secret reference**.
- The local roles you intend to map onto, already created.
- Two test accounts: one in a mapped organization or team, one in neither.
- Confirmation that organization membership visibility lets Pathwarden read what you intend to map.

## Step 1 Write the connector resource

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

`organization_roles` keys on the organization login. `team_roles` keys on `organization/team`. A person in both receives the union of the mapped roles.

Do not set `required_acr`; it fails closed on this connector.

## Step 2 Draft and read the revisions

```sh
pathwardctl sso draft github --expected-revision 0 --file connector.yaml
pathwardctl sso status github
```

## Step 3 Test with both accounts

```sh
pathwardctl sso test github --expected-revision 1 --candidate-revision 1 --web-url https://pathwarden.example.com
```

Complete the one-use handoff in the initiating operator's browser and sign in with both test accounts. A diagnostic does not exercise the callback or the role mapping.

## Step 4 Publish

```sh
pathwardctl sso publish github --expected-revision 1 --candidate-revision 1 --tested-by admin
```

Publishing activates the connector without making it the default.

## Verify

### Allowed

Sign in as the account in the mapped organization or team, then perform the operation its role permits:

```sh
pathwardctl role ls
```

It succeeds with exactly the mapped roles. If the account is in both a mapped organization and a mapped team, confirm it received the union rather than one or the other.

### Denied

Sign in as the account in neither a mapped organization nor a mapped team:

```sh
pathwardctl role ls
```

Authentication succeeds and the operation is refused. Unmapped organizations and teams never become roles, so there is no fallback for this account to land on.

Also confirm the fail-closed behaviour: a connector configured with `required_acr` is refused rather than silently ignoring the setting.

## Roll back

```sh
pathwardctl sso rollback github --expected-revision 2 --candidate-revision 1
```

Or disable it, using the local recovery profile first if it is the default:

```sh
pathwardctl sso disable github --expected-revision 2
```

Because upstream logout is not supported, rolling back affects Pathwarden only. Certificates already issued stay valid until expiry; apply a [lock](../access-controls/locks.md) to end them.

## Troubleshooting

**A person's teams are not seen.** Pathwarden reads organizations and teams with `read:user read:org`. Organization membership visibility and application authorization at the organization both affect what is readable.

**`required_acr` was configured and the connector will not activate.** That is the fail-closed behaviour. GitHub provides no verifiable authentication context in this flow; remove the setting.

**Signing out of Pathwarden leaves the GitHub session active.** Expected. Only `local_only` is available, so upstream logout is not attempted.

**A mapped team grants nothing.** The key is `organization/team`, and the local role must already exist. Check both.

**Sign-in works but no role is assigned.** Neither the organization nor the team is mapped. There is no implicit role.

## Next steps

- [Generic OIDC](oidc.md) — for a provider that does supply an authentication context.
- [Logout and recovery](logout-and-recovery.md) — propagation delay and the recovery login.
- [Roles](../access-controls/rbac.md) — what a mapped role grants.
