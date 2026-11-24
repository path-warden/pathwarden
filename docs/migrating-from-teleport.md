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

## 6. Not translated (recreate manually)

These have no automatic mapping and appear in the `skipped` report or are simply not read:

- `logins`, `kubernetes_groups`, `kubernetes_users` — model these as PathWarden traits/roles.
- `impersonate`, `review_requests`, `request` rules — recreate with explicit PathWarden rules where an
  equivalent exists.
- SSO connectors (`saml`/`oidc`/`github`), provision tokens, apps, and databases — configure directly
  (OIDC via `sso.connectors`; join via a static/dynamic token or the Kubernetes ServiceAccount join).
- The `*` wildcard resource and multi-valued label selectors — see §5.

## 7. Deployment (Helm) migration

This guide covers RBAC resources. For moving the **deployment** (Helm charts, `values.yaml`, topology)
from Teleport, see the compatibility analysis at
[`deploy/helm/teleport-compatibility-analysis.md`](../deploy/helm/teleport-compatibility-analysis.md).
