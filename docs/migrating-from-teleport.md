# Migrating from Teleport

PathWarden ships a one-shot importer that translates an existing Teleport RBAC configuration into
PathWarden objects, so you do not re-author roles by hand. It is deliberately **honest**: it applies
what maps cleanly and prints exactly what it could not map and why, so you get a precise migration
to-do list instead of a silently-wrong configuration.

The importer works on an **exported file** (offline) — it never connects to your Teleport cluster.

## 1. Export from Teleport

Use `tctl` to dump the resources you want to migrate into one file:

```bash
tctl get roles,users,nodes --format=yaml > teleport-export.yaml
```

Both YAML (default) and `--format=json` exports are accepted. A top-level list and a
`---`-separated document stream both work.

## 2. Preview the translation (dry run)

The importer is **dry-run by default** and needs no cluster connection or admin credentials to
preview:

```bash
pathwardctl import --from-teleport teleport-export.yaml
```

Example output:

```
== roles (importable) ==
  dev (2 allow, 0 deny, session_ttl=14400s, require_mfa)
== users (configure via SSO / role bindings; not created) ==
  alice -> [dev, auditor]
== nodes (labels applied at join; not created) ==
  web1 [env=prod]
== skipped (manual follow-up) ==
  role "dev" / allow rule: unsupported resource "session"
-- summary: 1 role(s), 1 user(s), 1 node(s), 1 field(s) skipped --
```

Read the `skipped` section closely — it is your manual to-do list (§5). You can also pipe an export
in on stdin with `--from-teleport -`.

## 3. Apply the roles

When the preview looks right, create the mapped roles via the admin API:

```bash
pathwardctl --cert admin.pem --key admin-key.pem \
  import --from-teleport teleport-export.yaml --apply
```

`--apply` creates each importable **role**. If one role fails (for example the name already exists),
it is reported and the rest still apply; the command exits non-zero if any role failed. Users and
nodes are never created (§4).

## 4. What the importer does with each kind

| Teleport kind | Action |
|---|---|
| `role` | Translated to a PathWarden role; created with `--apply`. |
| `user` | **Reported only.** A Teleport user export is a role assignment with no password; PathWarden identities come from SSO or join. Configure the reported role assignment in your SSO connector or web-admin, or as a group→role binding. |
| `node` | **Reported only.** PathWarden nodes self-register via a join token and acquire their labels at join time; there is no static node record to create. Use the reported labels when configuring the node's join. |
| anything else | Skipped and listed (e.g. connectors, provision tokens, apps, databases, desktops). |

## 5. Role mapping reference

The tables below match the importer exactly (`bins/pathwardctl/src/teleport_import.rs`).

### Rule resources

| Teleport resource | PathWarden |
|---|---|
| `node` | `node` |
| `app` | `app` |
| `kube_cluster` | `kube_cluster` |
| `role` | `role` |
| `user` | `user` |
| `token` | `token` |
| `lock` | `lock` |
| `access_request` | `access_request` |
| `cert_authority` | `cert_authority` |
| `trusted_cluster` | `cluster` |
| everything else (incl. `*`, `session`, `event`, `db`, `windows_desktop`) | **skipped** |

The `*` wildcard resource is skipped deliberately — silently granting all resources would be unsafe.
Recreate a broad role with explicit PathWarden rules.

### Rule verbs

| Teleport verb | PathWarden action(s) |
|---|---|
| `read`, `readnosecrets` | `read` |
| `list` | `list` |
| `create` | `create` |
| `update` | `write` |
| `delete` | `delete` |
| `*` | `read`, `write`, `list`, `create`, `delete` |
| everything else | **skipped** |

### Options

| Teleport option | PathWarden |
|---|---|
| `max_session_ttl: 8h` | `session_ttl` in seconds (`28800`). |
| `max_session_ttl: 0` (unlimited) | **skipped** — PathWarden has no unlimited sentinel; the role is left uncapped (the global cap still applies). |
| `require_session_mfa: true` | `require_mfa: true` |

### Label-based access

Teleport's `node_labels` / `app_labels` / `kubernetes_labels` become a rule on the matching resource
with a conventional action, **for single-valued matchers only**:

| Teleport field | PathWarden rule |
|---|---|
| `node_labels: {env: prod}` | resource `node`, action `ssh`, label `env=prod` |
| `app_labels: {env: prod}` | resource `app`, action `read`, label `env=prod` |
| `kubernetes_labels: {env: prod}` | resource `kube_cluster`, action `exec`, label `env=prod` |

A **multi-valued or glob-list** matcher (e.g. `env: ['dev','staging']`) cannot be represented by a
single label selector and is skipped — split it into one role per value, or use a `*` matcher if any
value is acceptable.

## 6. SSO connectors and login/routing rules (review only)

The importer also accepts Teleport `oidc`, `saml`, and `github` connector resources and
`login_rule`/`routing_rule` resources. It prints an `equivalent`, `needs-review`, or `unsupported`
classification with reasons, but **never creates or enables imported SSO**. Client secrets,
private keys, and other credentials are never printed or retained; provision replacement
credentials separately. Role mappings and login/routing precedence always require review, and
the importer never broadens a partially translated role.

For example, this is a real offline dry run (no `--cert`, `--key`, or cluster access):

```bash
cat > teleport-sso.yaml <<'YAML'
kind: oidc
metadata: {name: workforce}
spec:
  issuer_url: https://idp.example/issuer
  client_id: teleport-client
  client_secret: DO_NOT_PRINT_THIS
  claims_to_roles: [{claim: groups, value: engineering, roles: [dev]}]
---
kind: github
metadata: {name: github}
spec: {client_id: gh-client, client_secret: DO_NOT_PRINT_THIS}
YAML
pathwardctl import --from-teleport teleport-sso.yaml
```

The output contains connector names and review reasons, never `DO_NOT_PRINT_THIS`. Use the report
to configure PathWarden's SSO connector APIs manually after reviewing role mappings.

## 7. Not translated (recreate manually)

### Ordinary SSO identity cutover

New ordinary SSO logins use a principal of the form `sso:<sha256>`, **not the IdP login name**.
The digest binds the connector, verified issuer, identifier kind and identifier. OIDC defaults to
the signed `sub`; GitHub uses the numeric account ID. Configure `stable_subject_attribute` for
SAML when an immutable attribute is available. An explicitly selected SAML username/NameID
without an immutable ID is an **alias-only** profile: changing that input does not prove
continuity. A different connector name is a different namespace. Managed Okta workforce
bindings and password accounts retain their existing principal conventions.

Before bringing up the new issuer, inventory local/SCIM users, locks, username-based rules,
explicit SSH logins and existing resource ownership. Disable ordinary SSO admission across all
old replicas during cutover; do not run mixed identity writers. Exercise a separate local
administrator first. Existing credentials are not renamed; revoke them explicitly if required.
Recreate reviewed permissions for the new principal: do **not** copy privileges merely because
an email or display name matches. If an old account or lock needs to remain denied, do not
enable the connector until the upstream subject and its new denial have been identified.

`GET /admin/v1/federated-aliases` lists accepted reservations (requires an admin session and
User/List). Match `principal`, `connector`, `issuer` and `alias_only`; several old/new aliases
can belong to one principal. It does not invent history for pre-upgrade logins or list rejected
attempts. A reserved alias cannot be reassigned automatically, even if the IdP recycles it.
Local-account collisions fail closed in either creation order.

To transfer a reserved label, first authenticate the replacement immutable subject under a
distinct label. Verify both reservations and their issuers in the inventory. An admin with
User/Write can `POST /admin/v1/federated-aliases/rebind` with the usual CSRF protection:

| Field | Value from the reviewed inventory |
|---|---|
| `alias`, `expected_principal`, `expected_revision` | The label to move and its current principal and opaque revision |
| `proof_alias`, `expected_new_principal` | The independently authenticated replacement label and its principal |

A stale review or alias-only replacement cannot authorize the transfer. The `sso.alias.rebound`
event records the actor and both principals. Rebinding moves the label, not privileges, issued
credentials or locks. Revoke the old principal and establish any required denial on the new
principal **before** enabling the connector. Never edit reservations directly.

For OIDC, `trait_allowlist: [department]` releases the signed department claim; referring to
it in a role mapping alone does not release it. The protected `username` trait is the local
principal. Review both an allowed and a denied resource operation before rollout.
`credential_ttl_secs` is an explicit per-connector opt-in. Omit it to retain the original
transaction-bound expiry. `cap_by_evidence_expiry` defaults to `true`; set it to `false` only
with a reviewed `credential_ttl_secs` when OIDC ID-token or SAML assertion evidence expiry
should not cap local credentials. `GET /web/auth/connectors` previews both configured values;
it does not predict an individual user's expiry. A SAML authn-session `SessionNotOnOrAfter`,
local session policy and role limits still cap the credential. A larger value neither reopens
an old transaction nor extends a previously issued credential.

## 7. Deployment (Helm) migration

This guide covers RBAC resources. For moving the **deployment** (Helm charts, `values.yaml`, topology)
from Teleport, see the compatibility analysis at
[`deploy/helm/teleport-compatibility-analysis.md`](../deploy/helm/teleport-compatibility-analysis.md).
