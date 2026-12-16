<!-- doc: guide -->
# Roles and client checks

These are fresh-install, destination-authored roles. They are not an importer input and do not
require a Teleport cluster or credential. The paired source spelling is
[`examples/wp6/roles/teleport-reference.yaml`](../../../examples/wp6/roles/teleport-reference.yaml); it is
reference text only. The destination role files are
[`examples/wp6/roles/`](../../../examples/wp6/roles/); each file is one complete `pw_rbac::Role`.

## Install

1. Install Pathwarden and configure the destination CA, server endpoint, and a local recovery
   administrator. Keep the CA certificate separate from the administrator private key.
2. Create each role with the native mTLS admin CLI. `role create` is intentionally limited to
   simple allow rules; use the new `--file` form for these complete role documents:

   ```bash
   for role in examples/wp6/roles/{management-read,infrastructure-operator,second-role-scope-deny}.json; do
     pathwardctl \
       --proxy-addr pathwarden.example:443 \
       --cert admin-cert.pem --key admin-key.pem --trust admin-trust.json \
       role create --file "$role"
   done
   ```

   The CLI connects through Pathwarden's mTLS/ALPN client; a generic `curl` request is not a
   supported substitute. Verify with `pathwardctl --proxy-addr pathwarden.example:443 --cert admin-cert.pem --key admin-key.pem --trust admin-trust.json role ls`; do not use the Teleport YAML as
   a Pathwarden request. Roles are held by the shared authority; do not copy role files to each
   replica as an independent policy store.
3. Assign `management-read`, `infrastructure-operator`, or both by the destination SSO role
   mapping. A missing or unmatched claim maps to no role; email equality never links accounts.
   `management-read` is an evaluator fixture for a scoped management resource, not the admin API
   role catalog: the roles endpoint requires the literal `admin` role and empty labels.

The JSON schema is `pw_rbac::Role`: `resources` and `actions` are arrays, and `labels` is a map.
For SSO, `scope` and `kubernetes_clusters` must be released through the connector's explicit trait
allowlist; a role mapping alone does not release arbitrary claims. Unlisted claims are not released.
The `username` value used by this fixture's owner selector must be a signed identity trait (it is
not an arbitrary claim allowlist entry). `logins` is the destination identity trait checked by the
SSH login path, not an arbitrary Teleport label.
The evaluator is deny-by-default and deny-precedence. An empty selector matches every target of the
rule's resource kind, and `{"*": "*"}` also matches every target, including an unlabeled one. A
value `"*"` for a named key requires that key to be present. Other values are exact after trait
expansion. `{{external.X}}` and `{{internal.X}}` both resolve trait key `X`; a trait with several
values matches any one of them. A missing trait does not match a non-literal selector.

## What the fixture proves

- `management-read` is management access only: it reads/lists `role` resources scoped to
  `scope={{external.scope}}`, with a separate literal `scope=engineering` rule showing finite
  authored values. Its `scope=production` deny wins.
- `infrastructure-operator` is infrastructure access only: SSH requires `os=linux` and a signed
  `username=alice` trait matching the owner; Kubernetes read/exec requires a cluster in the finite
  `kubernetes_clusters` trait. The `logins` trait is separately checked by the SSH login path.
- `second-role-scope-deny` demonstrates deny precedence across roles. An identity holding
  `management-read` and this second role remains denied even when the management allow matches.
  Its `{"*": "*"}` deny is deliberately scoped to role read/list and never grants access.
- `require_mfa: true` denies the infrastructure role until the certificate has a fresh MFA marker
  (`mfa_verified`). `session_ttl` is seconds and caps issuance (900 seconds here; the effective
  cap is the minimum across roles and the global cap). `session_ttl: 0` is invalid.
- Teleport `readnosecrets` has no Pathwarden action or secret-filtering equivalent and is omitted
  from the destination role. Do not replace it with broad `read` access.

## Focused evaluator check

The RBAC crate test loads the three actual destination role files with `serde_json`, then uses
`RoleChecker` (the same deny/selector evaluator used by the synchronous prefilter) to exercise:

- allowed and wrong-target management-role decisions;
- exact, authored finite labels and finite multivalue trait expansion;
- denial from the second role's wildcard rule, including an unlabeled target;
- missing `kubernetes_clusters` trait;
- approved `ubuntu` OS login versus an unapproved principal;
- Kubernetes cluster identity/label selection (server-side role-to-group impersonation is a
  separate forwarding step);
- MFA denial/approval; TTL calculation is qualified by the existing effective-session-cap test
  rather than by this pure evaluator.

Run only this focused check while iterating:

```bash
cargo test -p pw-rbac --test wp6_roles
```

This is a fixture/evaluator check, not proof of a live browser, SSH, kube-proxy, or credential
renewal path. A deployment qualification must still exercise fresh browser and OpenSSH clients,
local kube proxy, and a machine credential with the destination CA trust installed and renewal
performed. SFTP is not advertised by this fixture. Revoking a role must be checked through the
live authority and new issuance; deleting a local file is not revocation.

## Deliberate unsupported source expressions

The following Teleport options are not silently translated:

| Source expression | Destination status | Required work before accepting a spelling |
| --- | --- | --- |
| `kubernetes_groups` / `kubernetes_users` | Kubernetes forwarding can inject trusted impersonation headers from a server-side role→group map; these are not label selectors, and `RoleChecker::check_kube_access` does not evaluate a caller-supplied groups list | Configure the server role map and qualify upstream API scope with wrong namespace/verb, exec and port-forward negatives; never treat a Teleport group field as a destination label. |
| Teleport `where` / predicate expressions | Unsupported; destination selectors are exact key/value maps after finite trait expansion | Define a predicate language and evaluation boundary, then add equivalent allow and negative tests for every operator before accepting it. |
| Teleport regex/glob label expressions | Unsupported; `*` is only the documented whole-value/presence wildcard, not a glob or regex | Specify escaping, anchoring and denial semantics, then test matching and non-matching values (including unlabeled targets). |
| Teleport `node_labels`, `app_labels`, `kubernetes_labels` as source fields | Not accepted as destination keys; author one destination `Rule` with explicit `resources`, `actions`, and `labels` | Add a strict parser/diagnostic only if a compatibility authoring boundary is approved; add equivalent allow and missing/unlabeled negative tests. |
| `readnosecrets` | Unsupported; no secret-filtered read action exists | Define a destination secret classification/filter contract, implement it in every client/evaluator path, and add allowed plus negative secret-leak tests. |
| Non-boolean MFA options | Unsupported; destination `require_mfa` is a boolean role field | Define exact option coercion/rejection rules and test true, false, malformed and weaker-factor negatives. |
| Dynamic logins, session forwarding, agent forwarding, recording restrictions | Unsupported role options; OS login is an explicit `logins` trait and recording/client controls are separate contracts | Implement each enforcement path, then add allowed and denied client tests; do not infer these controls from an RBAC label. |

Do not add unknown actions, wildcard resources, or ignored options to make the examples look more
compatible. Unsupported fields must fail or remain visibly reference-only rather than broadening
access.
