<!-- doc: guide -->
# Step 3: Manage access

Write a role that grants one application to one identity, then prove it by confirming an allowed request and a denied request.

This follows [Connect a resource](2-connect-a-resource.md).

## How it works

Roles are deny-by-default. A role grants named actions on named resource kinds, narrowed by a label selector. Anything a role does not grant is refused, and a deny in any role the identity holds beats an allow in any other.

Two consequences shape how you test a role:

- An identity holding no role can reach nothing, so a denial on its own proves very little.
- An identity holding two roles, one allowing and one denying the same thing, is denied. Deny precedence is across roles, not within one.

Selectors are matched after trait expansion. An empty selector matches every target of that resource kind, and so does `{"*": "*"}`. A named key set to `"*"` requires that key to be present. `{{external.X}}` and `{{internal.X}}` both resolve the trait `X`, and a trait holding several values matches any one of them. A missing trait never matches a non-literal selector.

Because of that, a role written with a selector on a trait the identity does not carry is a role that grants nothing. That is the usual reason a role appears correct and still denies.

## Prerequisites

- A cluster and an enrolled relay serving at least two registered applications, from [Connect a resource](2-connect-a-resource.md).
- An administrator credential, with `PATHWARDCTL_PROXY_ADDR`, `PATHWARDCTL_CERT`, `PATHWARDCTL_KEY` and `PATHWARDCTL_TRUST` set.
- A second, non-administrator identity to test with. Do not test a role with the administrator credential: an administrator's result tells you nothing about the role.

The complete example roles are in [`examples/wp6/roles/`](../../examples/wp6/roles/). Each file is one `pw_rbac::Role`. The Teleport file alongside them is reference text for comparison, not an input.

## Step 1 Review the example roles

Read the three example roles before creating anything:

```sh
cat examples/wp6/roles/management-read.json
```

`management-read` grants read and list on `role` resources, scoped to `scope={{external.scope}}`, with a separate literal `scope=engineering` rule. Its `scope=production` deny wins over both.

`infrastructure-operator` grants SSH where `os=linux` and the signed `username` trait matches the owner, and Kubernetes read and exec where the cluster is in the identity's `kubernetes_clusters` trait. It sets `require_mfa: true`, so it denies until the certificate carries a fresh MFA marker.

`second-role-scope-deny` exists to demonstrate deny precedence. Held alongside `management-read`, it denies role read and list even though the management allow matches.

## Step 2 Create the role

`role create` has a shorthand for simple allow rules and a `--file` form for a complete role document. Use `--file` for anything with denies, selectors or a session policy:

```sh
pathwardctl role create --file examples/wp6/roles/management-read.json
pathwardctl role ls
```

Roles are held by the shared authority. Do not copy role files to each replica as a separate policy store.

## Step 3 Assign the role to an identity

Assignment happens through the connector's role mapping, not through a command that attaches a role to a user. An unmatched or missing claim maps to no role, and email equality never links accounts.

Any trait a selector depends on must be released through the connector's explicit trait allowlist. A role mapping alone does not release arbitrary claims, and unlisted claims are not released at all. A role whose selector reads `{{external.scope}}` grants nothing unless `scope` is allowlisted.

Until you have configured a connector in [Set up single sign-on](4-set-up-single-sign-on.md), test with a local non-administrator identity instead.

## Step 4 Set the session lifetime

`session_ttl` is in seconds and caps how long an issued certificate lives. The effective cap is the smallest value across every role the identity holds and the global cap, so adding a role can only shorten a session, never extend it. `session_ttl: 0` is invalid.

## Verify

Test both outcomes with the same non-administrator identity against the same relay. Only the access decision should differ between them.

### Allowed

Request the application the role grants, and look for a response that could only have come from the upstream service — a known body, header or banner:

```sh
pathwardctl role ls
```

Run as the identity holding `management-read`, this returns the roles within its scope. A result proves the allow rule matched and the required trait was released.

### Denied

Request the second registered application, which no role grants that identity:

```sh
pathwardctl role rm management-read
```

Run as the same non-administrator identity, this is refused: the role grants read and list, not delete. A refusal proves the grant is bounded by action and not just by resource.

For the deny-precedence case, give the identity `second-role-scope-deny` as well and repeat the allowed check. It is now denied, which shows a deny in a second role overriding a matching allow in the first.

A Ready pod, an issued certificate and an open connection are not evidence for either result. Only the response content and the refusal are.

## Roll back

Remove the role. Identities mapped to it immediately hold nothing from it, though certificates already issued keep their claims until they expire:

```sh
pathwardctl role rm management-read
```

To end access immediately rather than at expiry, apply a lock to the identity. Locks tear down live sessions; removing a role does not.

## Troubleshooting

**The role exists and the identity is still denied.** Check that every trait the selector names is in the connector's trait allowlist. An unreleased trait is a missing trait, and a missing trait does not match a non-literal selector.

**The allow matches but access is still refused.** Look for a deny in any other role the identity holds. Deny precedence is across roles, and `{"*": "*"}` in a deny matches every target of that resource kind, including unlabelled ones.

**`infrastructure-operator` always denies.** It sets `require_mfa: true`, so it denies until the certificate carries a fresh `mfa_verified` marker. Re-authenticate with the multi-factor step-up rather than editing the role.

**Sessions are shorter than the role's `session_ttl`.** The effective cap is the minimum across all the identity's roles and the global cap. Another role or the global setting is lower.

**`role create` rejects the file.** The shorthand and `--file` accept different things. A complete role document with denies or selectors needs `--file`, and the schema is `pw_rbac::Role`: `resources` and `actions` are arrays, `labels` is a map. A Teleport YAML export is not a valid input.

## Next steps

- [Set up single sign-on](4-set-up-single-sign-on.md) maps directory groups to the role you just created.
- [Review audit](5-review-audit.md) confirms both of the above decisions were recorded.
- [Roles](../zero-trust-access/access-controls/rbac.md) covers the full role model and what each example fixture proves.
