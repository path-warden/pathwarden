<!-- doc: guide capability -->
# Roles

> **Status:** Available · [Evidence](../../../crates/rbac/)

Author a role, create it, and prove it with a matching allow and denial.

## How it works

A role grants named actions on named resource kinds, narrowed by a label selector. Evaluation is **deny-by-default with deny precedence**: nothing is granted unless a role grants it, and a deny in any role the identity holds beats an allow in any other.

Selectors match after trait expansion:

| Selector | Matches |
|---|---|
| Empty selector | Every target of that resource kind |
| `{"*": "*"}` | Every target, including one with no labels |
| `{"key": "*"}` | Any target that **has** `key`, whatever the value |
| `{"key": "value"}` | Exact match after trait expansion |
| `{{external.X}}` or `{{internal.X}}` | Resolves the trait `X`; both forms resolve the same trait |

A trait with several values matches if any one matches. A **missing trait does not match a non-literal selector**, which is the single most common reason a correct-looking role grants nothing.

Traits reach a selector only through the connector's explicit trait allowlist. A role mapping does not release arbitrary claims, and an unlisted claim is not released at all. So `scope` and `kubernetes_clusters` must be allowlisted before a selector reading them can match.

Roles are held by the shared authority. Do not copy role documents to replicas as a separate policy store.

The document schema is a native role object: `resources` and `actions` are arrays, `labels` is a map. An export from another access system is not a valid input, and a report calling a foreign role importable is an inventory row rather than reviewed policy.

## Prerequisites

- An administrator credential with the four `PATHWARDCTL_*` values set.
- A **non-administrator** test identity. An administrator's result says nothing about a role.
- A second resource the identity should not reach, so the denial is meaningful.
- The example roles in [`examples/wp6/roles/`](../../../examples/wp6/roles/). Each file is one complete role. The Teleport file beside them is reference text, not an input.

## Step 1 Read the example roles

```sh
cat examples/wp6/roles/management-read.json
```

`management-read` reads and lists `role` resources scoped to `scope={{external.scope}}`, with a separate literal `scope=engineering` rule showing finite authored values. Its `scope=production` deny wins over both.

`infrastructure-operator` grants SSH where `os=linux` and the signed `username` trait matches the owner, and Kubernetes read and exec where the cluster is in the identity's finite `kubernetes_clusters` trait. It sets `require_mfa: true`.

`second-role-scope-deny` exists to demonstrate deny precedence. Held alongside `management-read`, it denies role read and list even though the management allow matches. Its `{"*": "*"}` deny is deliberately scoped to role read and list and never grants anything.

## Step 2 Create the roles

The shorthand handles simple allow rules. Anything with denies, selectors or a session policy needs `--file`:

```sh
pathwardctl role create --file examples/wp6/roles/management-read.json
pathwardctl role ls
```

## Step 3 Release the traits the selectors need

Add every trait a selector reads to the connector's trait allowlist. A role whose selector reads `{{external.scope}}` grants nothing until `scope` is released.

`scope` and `kubernetes_clusters` must come through that allowlist. The `username` used by the owner selector must be a **signed identity trait**, not an arbitrary allowlist entry, and `logins` is the trait the SSH login path checks rather than a general label.

## Step 4 Assign through the role mapping

Assignment happens in the connector's role mapping, not by attaching a role to a user. An unmatched or missing claim maps to no role, and email equality never links accounts.

`management-read` is an evaluator fixture for a scoped management resource. It is not the admin API role catalogue: the roles endpoint requires the literal `admin` role and empty labels.

## Verify

Run the focused evaluator check while iterating, then prove the live path.

```sh
cargo test -p pw-rbac --test wp6_roles
```

This loads the three real role files and exercises the same deny and selector evaluator the prefilter uses: allowed and wrong-target decisions, finite labels and multivalue expansion, the second role's wildcard deny including an unlabelled target, a missing `kubernetes_clusters` trait, approved versus unapproved OS login, cluster selection, and MFA denial and approval.

It is a fixture and evaluator check. It is **not** proof of a live browser, SSH, Kubernetes proxy or credential-renewal path.

### Allowed

As the non-administrator identity holding `management-read`, perform the granted action:

```sh
pathwardctl role ls
```

It returns the roles within scope. That proves the allow matched **and** the required trait was released.

### Denied

As the same identity, attempt an action the role does not grant:

```sh
pathwardctl role rm management-read
```

It is refused: the role grants read and list, not delete. That proves the grant is bounded by action, not only by resource.

Then prove deny precedence. Give the identity `second-role-scope-deny` as well and repeat the allowed check. It is now denied, which shows a deny in a second role overriding a matching allow in the first.

## Roll back

```sh
pathwardctl role rm management-read
```

Removing a role changes what is issued next. Certificates already issued keep their claims until expiry, so revoking a role must be checked through the live authority and new issuance. Deleting a local file is not revocation; apply a [lock](locks.md) to end access now.

## Troubleshooting

**The role exists and the identity is still denied.** Check every trait the selector names is in the trait allowlist. An unreleased trait is a missing trait, and a missing trait never matches a non-literal selector.

**The allow matches but access is refused.** Look for a deny in any other role held. Deny precedence is across roles, and `{"*": "*"}` in a deny matches every target of that kind, including unlabelled ones.

**`infrastructure-operator` always denies.** It sets `require_mfa: true` and denies until the certificate carries a fresh MFA marker. See [MFA and WebAuthn](mfa-and-webauthn.md).

**Sessions are shorter than the role's `session_ttl`.** The effective cap is the minimum across roles and the global cap. `session_ttl: 0` is invalid. See [Session lifetime](session-ttl.md).

**`role create` rejects the file.** A complete document with denies or selectors needs `--file`, and the schema is the native role object. A Teleport YAML export is not valid input.

**Kubernetes access behaves unexpectedly.** The evaluator selects cluster identity and labels; server-side role-to-group impersonation is a **separate forwarding step** and does not evaluate a caller-supplied group list.

## Source expressions that are deliberately not translated

These are not silently accepted. Each needs real work before a spelling is honoured:

| Source expression | Destination status |
|---|---|
| `kubernetes_groups` / `kubernetes_users` | Forwarding injects trusted impersonation headers from a server-side role-to-group map. These are not label selectors, and the evaluator does not read a caller-supplied group list. |
| `where` and predicate expressions | Unsupported. Destination selectors are exact key/value maps after finite trait expansion. |
| Regular-expression and glob label expressions | Unsupported. `*` is only the whole-value or presence wildcard, not a glob. |
| `node_labels`, `app_labels`, `kubernetes_labels` as source fields | Not accepted as destination keys. Author one rule with explicit resources, actions and labels. |
| `readnosecrets` | Unsupported. There is no secret-filtered read action. Do not replace it with broad `read`. |
| Non-boolean MFA options | Unsupported. `require_mfa` is a boolean. |
| Dynamic logins, session and agent forwarding, recording restrictions | Unsupported role options. OS login is an explicit `logins` trait; recording and client controls are separate contracts. |

Do not add unknown actions, wildcard resources or ignored options to make an example look more compatible. Unsupported fields must fail or stay visibly reference-only rather than broadening access.

## Next steps

- [MFA and WebAuthn](mfa-and-webauthn.md) and [Session lifetime](session-ttl.md) — the other role controls.
- [Locks](locks.md) — ending access immediately.
- [Roles and labels](../../core-concepts/roles-and-labels.md) — the model behind this page.
