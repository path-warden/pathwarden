<!-- doc: reference -->
# Role resource

The schema of a role document, as accepted by `pathwardctl role create --file`.

## Shape

A role is a native object. `resources` and `actions` are **arrays**, `labels` is a **map**. An export from another access system is not a valid input.

| Field | Type | Meaning |
|---|---|---|
| `resources` | array | The resource kinds this rule covers |
| `actions` | array | The actions granted or denied on them |
| `labels` | map | The selector, matched after trait expansion |
| `require_mfa` | boolean | Deny until the certificate carries a fresh multi-factor marker |
| `session_ttl` | integer, seconds | Cap on an issued certificate's lifetime. `0` is invalid |

Rules appear under allow and deny. A deny in **any** role the identity holds beats an allow in **any** other.

## Selector semantics

| Selector | Matches |
|---|---|
| Empty | Every target of that resource kind |
| `{"*": "*"}` | Every target, including one with no labels |
| `{"key": "*"}` | Any target that **has** `key`, whatever the value |
| `{"key": "value"}` | Exact match after trait expansion |
| `{{external.X}}` / `{{internal.X}}` | Resolves trait `X`; both forms resolve the same trait |

A trait holding several values matches if any one matches. A **missing trait does not match a non-literal selector** — the most common reason a correct-looking role grants nothing.

## Traits that are not ordinary labels

- `logins` is the trait the SSH login path checks, not a general label.
- `username` used in an owner selector must be a **signed identity trait**, not an arbitrary allowlist entry.
- `kubernetes_clusters` is a finite trait; Kubernetes group impersonation is a separate server-side forwarding step and does not read a caller-supplied group list.

Every trait a selector reads must be in the connector's trait allowlist, or it is absent.

## Not accepted

Regular expressions, globs, `where` predicates, templates and wildcard rewrites are unsupported. `*` is only the whole-value or presence wildcard. There is no secret-filtered read action. Non-boolean multi-factor options, dynamic logins, session and agent forwarding and recording restrictions are not role options.

Unsupported fields fail rather than being ignored, so a role cannot silently grant more than it says.

## Examples

Complete worked examples are in [`examples/wp6/roles/`](../../../examples/wp6/roles/), each one file. [Roles](../../zero-trust-access/access-controls/rbac.md) explains what each proves and how to test it.

## Related

- [Roles](../../zero-trust-access/access-controls/rbac.md) — authoring and verifying a role.
- [Roles and labels](../../core-concepts/roles-and-labels.md) — the model.
- [Session lifetime](../../zero-trust-access/access-controls/session-ttl.md) and [Multi-factor](../../zero-trust-access/access-controls/mfa-and-webauthn.md).
