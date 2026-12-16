<!-- doc: concept -->
# Roles and labels

A role grants named actions on named resource kinds, narrowed by a label selector. Evaluation is deny-by-default with deny precedence, which means the two most common surprises are both predictable once the rules are clear.

## Deny by default, deny precedence

Nothing is granted unless a role grants it. An identity holding no role reaches nothing.

A deny in **any** role the identity holds beats an allow in **any** other role. Precedence is across roles, not within one. An identity holding a role that allows an action and another role that denies it is denied.

Two testing consequences follow directly:

- A denial on its own proves very little, because an identity with no applicable role is denied anyway. A denial is only evidence when paired with an allow that works.
- Adding a role can take access away. It cannot be assumed to only add.

## How selectors match

Selectors are matched after trait expansion:

| Selector | Matches |
|---|---|
| Empty selector | Every target of that resource kind |
| `{"*": "*"}` | Every target, including one with no labels |
| `{"key": "*"}` | Any target that **has** `key`, whatever its value |
| `{"key": "value"}` | Exact match, after trait expansion |
| `{{external.X}}` or `{{internal.X}}` | Resolves the trait `X`; both forms resolve the same trait |

A trait holding several values matches if any one of them matches. A missing trait does **not** match a non-literal selector.

That last rule is the usual reason a role looks correct and still denies. A selector reading `{{external.scope}}` grants nothing when `scope` was never released, because the trait is absent rather than empty.

Traits reach the selector only through the connector's explicit allowlist. A role mapping does not release arbitrary claims, and an unlisted claim is not released at all. So a role can be correct, its mapping can be correct, and access can still be refused because the claim it depends on never arrived.

## Labels describe resources, selectors describe policy

A label is a fact about a resource: this host runs Linux, this application is in the engineering scope. A selector is a statement in a role about which of those facts it accepts.

Keeping the two separate matters when migrating. Pasting a source system's label-matching fields in as destination selector keys produces a rule whose meaning was never reviewed. Author the destination rule with its resource, action and exact labels instead.

## Multi-factor and session lifetime

`require_mfa` on a role denies until the certificate carries a fresh multi-factor marker. Because the marker is bound to the certificate, re-authenticating with the step-up is what satisfies it; a certificate issued earlier does not acquire it.

`session_ttl` is in seconds and caps how long an issued certificate lives. The effective cap is the minimum across every role the identity holds and the global cap. A value of `0` is invalid.

## Where roles live

Roles are held by the shared authority, not as files on each server. Copying role documents to individual replicas does not create a policy store and will drift.

A role document's schema is a native object with `resources` and `actions` as arrays and `labels` as a map. An export from another access system is not a valid role document, and a report that says a foreign role is importable is an inventory row, not a reviewed policy.

## Reading a role honestly

Three questions answer most "why is this denied" and "why is this allowed" cases:

1. Does any role the identity holds grant this action on this resource kind?
2. Does any role the identity holds deny it?
3. Does every trait the matching selector reads actually arrive?

A role that passes the first and fails the third grants nothing. A role that passes the first and second in the wrong order grants nothing either.

## Where to go next

- [Roles](../zero-trust-access/access-controls/rbac.md) covers the role model in operational detail, with the example fixtures and what each proves.
- [Identities](identities.md) covers which actor holds a role.
- [Certificates and trust](certificates-and-trust.md) covers how roles travel in the certificate.
- [Manage access](../get-started/3-manage-access.md) walks through creating and testing a role.
