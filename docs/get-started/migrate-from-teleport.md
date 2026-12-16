<!-- doc: guide -->
# Migrating from Teleport

This is a **fresh, destination-authored migration procedure**. It does not convert a
Teleport installation, copy Teleport credentials, or make a successful login prove
access parity. Keep the Teleport deployment serving its existing users until the
destination has passed the checks for the specific cohort and workload being moved.

The supported starting point is the [non-SSO quickstart](1-deploy-a-cluster.md), [example tree](../../examples/config/README.md),
the [WP6 role and client examples](../zero-trust-access/access-controls/rbac.md), and the [WP9 fresh-install record](../reference/evidence/fresh-install-saml.md).
Use the [protocol boundaries](../reference/teleport-compatibility/configuration-mapping.md) for source/destination
differences and the [WP9 release matrix](../reference/teleport-compatibility/migration-release-boundaries.md) for what this release can qualify. Start with a
standalone cluster and a static HTTP app. SSH and Kubernetes require their own acceptance lane; database
and file-transfer migration are currently unavailable, not merely untested, and must remain on Teleport.
No external pilot or licensed Okta tenant is qualified by this document.

## 1. Inventory the source without treating it as destination policy

Before changing a route or identity, record the source owner, destination owner, IdP
owner, security reviewer, rollback authority, cohort, exact routes, assignments, locks,
recording/retention obligations, and decision deadline. Use redacted identifiers.
Preserve the source default, locks, credentials, audit history, and replay tooling.
Inventory at least:

- humans, local/SCIM accounts, explicit SSH logins, locks, groups, and role assignments;
- nodes, apps, Kubernetes clusters, databases, desktops, labels, and upstream ownership;
- client types and machine consumers, including `tbot` output, bot scopes, renewal and
  local credential directories;
- SSO issuer, connector name, immutable subject/NameID choice, claims released by the
  IdP, callback, MFA expectations, and any account-linking assumptions;
- denies, predicates, regex/glob selectors, `readnosecrets`, session/recording controls,
  access requests, plugins, governance, federation, and other source-only behavior.

Map each item to an explicit PathWarden destination object or mark it **not supported**.
Do not infer equivalence from names, email addresses, labels, or a green health check.
An unsupported dependency blocks that cohort; it is not repaired by a broader role.

## 2. Author an isolated destination

Create a new destination trust domain: DNS/ingress, cluster name, IdP application and
callback, sealing and recovery keys, database/PVC, audit store, client profiles, and
credentials must be independent of Teleport. Never load `.tsh`, Teleport roots, cookies,
recordings, sealing keys, or relay tokens into PathWarden.

For Helm, follow [WP9 fresh install](../reference/evidence/fresh-install-saml.md) from an empty namespace. Use
the example tree for the directly authored server, agent, and SAML shapes; use the chart
examples and WP9's operator-owned copies for Helm values and the external relay ConfigMap:

1. Copy and edit the operator-owned inputs from
   [`examples/config/pathwarden.yaml`](../../examples/config/pathwarden.yaml),
   [`examples/config/agent.yaml`](../../examples/config/agent.yaml), and
   [`examples/config/resources/okta-saml.yaml`](../../examples/config/resources/okta-saml.yaml)
   when running the binaries directly. For Helm, use the standalone cluster values,
   agent values, relay ConfigMap, and SAML resource commands in [WP9](../reference/evidence/fresh-install-saml.md).
   These are PathWarden inputs, not Teleport files or converter inputs.
2. Install the [standalone `pathwarden-cluster` chart](../../deploy/helm/pathwarden-cluster/README.md) from the destination checkout in `chartMode: standalone` with
   persistent storage, stable encryption material, public address, browser TLS, and
   native CA trust. Render and inspect before installing. Verify native ALPN, hostname,
   browser HTTPS, retained state after restart, and a fresh local recovery login.
3. Create roles with `pathwardctl role create --file` from the
   [directly authored role examples](../zero-trust-access/access-controls/rbac.md). Roles live in the shared authority;
   do not copy role files to replicas or use Teleport YAML as a request.
4. Configure SSO only after local recovery works. For Okta, use a new Custom SAML
   application and the [Okta worksheet](../zero-trust-access/sso/okta-saml.md), not the Teleport OIN
   tile or old ACS. Draft, export actual SP metadata, browser-test the named connector,
   and publish exactly the tested revision without making it default.
5. Register the app agent from the same bytes it will mount. Use the
   [`pathwarden-kube-agent` chart](../../deploy/helm/pathwarden-kube-agent/README.md) with
   `roles: app`, an immutable external ConfigMap, a scoped join token, the public CA,
   and a private durable identity volume. The cluster chart owns the authority; the
   agent chart owns only the relay workload.

The two charts are not HA. PostgreSQL, a second pod, or a healthy TCP listener does not
qualify failover or session migration; consult the [WP7 availability boundary](../installation/operations/availability.md)
before claiming HA.

## 3. Re-author roles and denies

Use explicit destination resources/actions/labels and deny-by-default semantics. A role
mapping alone does not release arbitrary SSO claims, and a successful SSO login does not
establish app, SSH, or Kubernetes authorization. Confirm both allowed and denied
operations for every moved permission.

The [paired role examples](../zero-trust-access/access-controls/rbac.md) demonstrate exact labels, finite multivalue
expansion, deny precedence, OS logins, Kubernetes role-to-group mapping, MFA, and TTL.
Important non-mappings are deliberate:

| Teleport construct | Destination treatment |
| --- | --- |
| `node_labels`, `app_labels`, `kubernetes_labels` | Author an explicit destination rule with the resource, action, and exact labels. Do not paste source fields as destination keys. |
| `*` resource, regex/glob, `where`/predicates | Do not broaden. Author finite exact rules and negative tests; otherwise leave the capability on Teleport. |
| `readnosecrets` | No secret-filtered equivalent; never replace it with broad `read`. |
| `kubernetes_groups`/`kubernetes_users` | Configure the server-side role→group map and test upstream namespace, verb, exec, and port-forward denials. Never trust caller-supplied headers. |
| dynamic logins, session/agent forwarding, recording restrictions, non-boolean MFA | Unsupported without a separately qualified destination contract. |

Create only roles that can be enforced. Assign a least-privilege role such as the
[`web-client` example](../../examples/wp6/clients/web-client.json) to the pilot subject;
do not assign `admin` to make a test pass. A second role vetoes access only when its
matching explicit deny applies.

## 4. Register and stage a new Okta relying-party application

Registering a dedicated Okta Custom SAML application only establishes the destination
service provider (SP): its callback, metadata, audience, and signing relationship. It
does not create or operate an IdP/issuer, create a PathWarden connector, or grant a user access.
Separately stage and publish the named PathWarden connector, whose issuer remains the
configured Okta IdP.

Use the named callback `https://<public-host>/web/sso/<name>/callback`. Match the actual
destination SP metadata: issuer/entity ID, audience, ACS, signing policy, metadata signer
pin, request-signing material, and immutable subject attribute. Release only the claims
needed by the reviewed mappings and map literal groups to existing destination roles.
An existing Teleport ACS, OIN assignment, connector secret, or default cannot be reused.

Test three identities in fresh sessions: assigned and mapped, unassigned, and assigned
but unmapped. The mapped identity must obtain only its reviewed role; the unassigned
identity must be rejected by Okta and the assigned-but-unmapped identity by PathWarden.
Verify the destination principal uses connector/issuer/verified subject, not email equality.
Keep an independent local administrator and recovery browser profile. A fixture or
offline SAML result is not live Okta qualification; record tenant evidence separately
using the [WP9 operator record](../reference/evidence/fresh-install-saml.md#operator-record--blank-until-observed).

For an existing ordinary SSO estate, inventory subject stability, aliases, locks and
username rules before enabling the new connector. A different connector is a different
namespace. If a reviewed alias reservation must move, authenticate the replacement
subject first and use the revision-fenced federated-alias rebind API; rebinding moves a
label, not roles, credentials, or locks. Establish the new denial and revoke the old
principal before admission. Never edit reservations directly.

## 5. Move agents, clients, and bots independently

Exercise each client workflow, not merely `whoami`:

- **Browser/device:** use `/web/login` and `pathward login --browser --auth <name>` with
  the destination native CA. Keep separate homes and browser profiles. Do not import
  Teleport cookies or roots.
- **SSH:** provision a real destination SSH listener, OS account, host-key trust, and
  explicit `logins` policy. Verify an OpenSSH command reaches the intended host/user;
  test wrong host, wrong principal, root, expired credential, and SFTP negatives.
- **Kubernetes:** use the separately qualified local `pathward kube` bridge and the
  upstream's own TLS/RBAC. Test identity, groups, namespace/verb, exec and port-forward
  denials. The app agent chart does not qualify Kubernetes access.
- **Machine/bot:** use a separately scoped bot authority and a real consumer. The
  [`connector` example](../../examples/wp6/clients/connector.yaml) is not a `tbot`
  output; `pathwardctl relay create` emits a node/relay token, not a bot token.
  Give every instance a private durable destination directory, native CA, scoped app
  role, and renewal test. Without scoped bot authority, leave the machine on Teleport.

For the supported static app path, register both reviewed upstreams and prove the
allowed response body, not just JWT issuance or readiness. Use
[`check-app-access.py`](../../examples/config/check-app-access.py) or the equivalent
WP9 probe with one user credential: allowed app returns the expected nonsecret marker;
restricted app issuance returns HTTP 403.

## 6. Verify, stage, cut over, and roll back

Before admission, record rendered ownership, versions/digests, trust fingerprints,
role and connector revisions, expected TTLs, assignments, locks, and audit references.
Run the [WP9 evidence cases](../reference/evidence/fresh-install-saml.md#operator-record--blank-until-observed)
and [WP6 client checks](../user-guides/log-in.md#revocation-and-evidence). Require:

1. fresh local recovery and protected admin operation;
2. named mapped login and separate unassigned/unmapped denials;
3. allowed and restricted app decisions with the actual upstream marker;
4. every moved client's positive and negative operation;
5. revocation of a live stream and denial of a new request using the still-unexpired
   credential; local file deletion is not revocation.

Stage one named cohort by changing only its destination assignment/bookmark. Do not
change a global default or DNS for unrelated users. Keep source defaults, locks,
recordings, and recovery access intact. Compare source and destination allow/deny
outcomes and stop on drift; never relax a deny to complete a pilot.

To roll back, follow the [WP9 reversal and retention procedure](../reference/teleport-compatibility/migration-release-boundaries.md#reversal-and-retention)
using an independent destination recovery profile: stop new destination admission and
issuance, withdraw the named assignment/connector, revoke each destination principal,
and observe an existing stream stop plus a fresh denial. Restore only the approved source
route/default and verify source access and expected locks. A disabled connector, changed
bookmark, or Helm rollback alone does not revoke issued credentials. Re-read current
pointers before fenced changes and never overwrite a concurrent owner’s update.
Retain both audit histories, recordings, backups, keys, and source trust until owners
verify no active human, bot, federated, or recovery consumer and sign off on retention.
Retirement is a separate change.

## Optional legacy export inventory (actual migrations only)

If an existing Teleport estate needs an offline inventory, the legacy importer can parse
`tctl get roles,users,nodes --format=yaml` (or JSON/stdin) without cluster access:

```bash
tctl get roles,users,nodes --format=yaml > teleport-export.yaml
pathwardctl import --from-teleport teleport-export.yaml
```

This report is **inventory only**, not the installation path and not proof of equivalent
policy. It reports users as role assignments (never creates identities), nodes as join
label hints (never creates static nodes), and skips unsupported resources/fields. Review
every `skipped`, `needs-review`, and `unsupported` item. Do not use `--apply` for a
fresh install or a cohort cutover, and do not apply a partial role merely because it is
listed as importable. Re-author accepted policy in destination role files, then run the
positive and negative checks above.

The importer intentionally leaves unsafe mappings visible, but its report is not a safe
policy delta: wildcard resources are skipped; `readnosecrets` is translated to ordinary
`read` (it does not preserve secret filtering); and an unsupported or skipped **deny**
can silently broaden access because the destination role loses that veto. List-valued
label matchers, predicates, regex/globs, unsupported verbs/options, session/recording
controls, and source-only resource kinds require manual review or remain unsupported.
Connector reports never enable SSO and never retain client secrets. Treat every apparently
equivalent translation as a candidate inventory row until destination enforcement and
denial evidence are recorded.

For workload identities, use the separate [native issuer migration and verifier cutover](../installation/configuration/server.md#native-workload-issuer-migration). The general importer above does not migrate issuer permissions, CA trust or bot state.

## Boundaries

PathWarden is not a drop-in Teleport catalogue replacement. This guide does not claim
Teleport archive/key import, app-body recording parity, database or desktop access,
SFTP/file-transfer enforcement, dynamic discovery, generic Teleport governance/plugins,
SPIFFE federation, node-wide Workload API delivery, HSM/KMS custody, SCIM synchronization, unsolicited Okta login, or qualified HA.
Keep each excluded dependency on Teleport or obtain its own implementation, owner, and
acceptance evidence before moving that cohort.
