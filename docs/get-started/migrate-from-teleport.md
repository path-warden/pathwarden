<!-- doc: guide -->
# Migrate from Teleport

Move one cohort at a time from Teleport to an independently built Pathwarden destination, proving policy at each stage and keeping a reversal path open.

This is a **fresh, destination-authored migration**. It does not convert a Teleport installation, copy Teleport credentials, or treat a successful login as proof of access parity. Keep Teleport serving its existing users until the destination has passed the checks for the specific cohort and workload being moved.

## How it works

Nothing is imported. You build a separate Pathwarden cluster with its own trust domain, author its policy from scratch, and then move named cohorts onto it. The source cluster keeps running throughout, which is what makes reversal possible.

That shape follows from three constraints:

- **Policy does not convert.** Teleport's label matchers, predicates, regular expressions and `readnosecrets` have no mechanical equivalent. Re-authoring them as explicit destination rules is the only way to know what the result grants.
- **Authentication is not authorization.** A successful single sign-on login proves the connector works. It says nothing about whether the person can reach an application, an SSH host or a Kubernetes cluster.
- **Reversal has to be real.** Withdrawing an assignment, disabling a connector or rolling back a Helm release does not revoke credentials that were already issued. Reversal means revoking principals and observing a live stream stop.

Start with a standalone cluster and a static HTTP application. SSH and Kubernetes each need their own acceptance lane. Database and file-transfer migration are **unavailable**, not merely untested, and must stay on Teleport.

## Prerequisites

- A Pathwarden cluster built by [Deploy a cluster](1-deploy-a-cluster.md), on infrastructure independent of Teleport.
- The [annotated configuration examples](../../examples/config/README.md) and the [role and client examples](../zero-trust-access/access-controls/rbac.md).
- The [fresh-install record](../reference/evidence/fresh-install-saml.md) for the Helm path and its operator evidence form.
- [Protocol boundaries](../reference/teleport-compatibility/configuration-mapping.md) for source and destination differences, and [migration release boundaries](../reference/teleport-compatibility/migration-release-boundaries.md) for what this release can qualify.
- Named owners for the source, the destination, the identity provider, security review and rollback authority, plus a decision deadline.

No external pilot or licensed Okta tenant is qualified by this document. Read the [Boundaries](#boundaries) section before committing to a cohort.

## Step 1 Inventory the source without treating it as destination policy

Before changing a route or an identity, record the source owner, destination owner, identity-provider owner, security reviewer, rollback authority, cohort, exact routes, assignments, locks, recording and retention obligations, and the decision deadline. Use redacted identifiers. Preserve the source default, locks, credentials, audit history and replay tooling.

Inventory at least:

- humans, local and SCIM accounts, explicit SSH logins, locks, groups, and role assignments;
- nodes, applications, Kubernetes clusters, databases, desktops, labels, and upstream ownership;
- client types and machine consumers, including `tbot` output, bot scopes, renewal and local credential directories;
- the single sign-on issuer, connector name, immutable subject or NameID choice, claims released by the provider, callback, multi-factor expectations, and any account-linking assumptions;
- denies, predicates, regular-expression and glob selectors, `readnosecrets`, session and recording controls, access requests, plugins, governance, federation, and other source-only behaviour.

Map each item to an explicit Pathwarden destination object or mark it **not supported**. Do not infer equivalence from names, email addresses, labels or a green health check. An unsupported dependency blocks that cohort; a broader role does not repair it.

## Step 2 Author an isolated destination

Create a new destination trust domain. Its DNS and ingress, cluster name, identity-provider application and callback, sealing and recovery keys, database and volume, audit store, client profiles and credentials must all be independent of Teleport. Never load `.tsh`, Teleport roots, cookies, recordings, sealing keys or relay tokens into Pathwarden.

For Helm, follow the [fresh-install record](../reference/evidence/fresh-install-saml.md) from an empty namespace:

1. Copy and edit the operator-owned inputs from [`examples/config/pathwarden.yaml`](../../examples/config/pathwarden.yaml), [`examples/config/agent.yaml`](../../examples/config/agent.yaml) and [`examples/config/resources/okta-saml.yaml`](../../examples/config/resources/okta-saml.yaml) when running the binaries directly. These are Pathwarden inputs, not Teleport files and not converter inputs.
2. Install the [standalone `pathwarden-cluster` chart](../../deploy/helm/pathwarden-cluster/README.md) from the destination checkout in `chartMode: standalone`, with persistent storage, stable encryption material, a public address, browser TLS and native CA trust. Render and inspect before installing. Verify native ALPN, hostname, browser HTTPS, state retained after a restart, and a fresh local recovery login.
3. Create roles with `pathwardctl role create --file` from the [authored role examples](../zero-trust-access/access-controls/rbac.md). Roles live in the shared authority; do not copy role files to replicas, and do not use Teleport YAML as a request body.
4. Configure single sign-on only after local recovery works. For Okta, use a new Custom SAML application and the [Okta SAML worksheet](../zero-trust-access/sso/okta-saml.md), not the Teleport OIN tile or the old assertion consumer service. Draft, export the actual service-provider metadata, browser-test the named connector, and publish exactly the tested revision without making it the default.
5. Register the application relay from the same bytes it will mount. Use the [`pathwarden-kube-agent` chart](../../deploy/helm/pathwarden-kube-agent/README.md) with `roles: app`, an immutable external ConfigMap, a scoped join token, the public CA and a private durable identity volume. The cluster chart owns the authority; the agent chart owns only the relay workload.

Neither chart is highly available. PostgreSQL, a second pod or a healthy TCP listener does not qualify failover or session migration. Check the [availability boundary](../installation/operations/availability.md) before claiming high availability.

## Step 3 Re-author roles and denies

Use explicit destination resources, actions and labels, with deny-by-default semantics. A role mapping alone does not release arbitrary claims, and a successful login does not establish application, SSH or Kubernetes authorization. Confirm both the allowed and the denied operation for every permission you move.

The [paired role examples](../zero-trust-access/access-controls/rbac.md) demonstrate exact labels, finite multivalue expansion, deny precedence, OS logins, Kubernetes role-to-group mapping, multi-factor requirements and session lifetime. Several non-mappings are deliberate:

| Teleport construct | Destination treatment |
| --- | --- |
| `node_labels`, `app_labels`, `kubernetes_labels` | Author an explicit destination rule with the resource, action and exact labels. Do not paste source fields as destination keys. |
| `*` resource, regular expressions and globs, `where` predicates | Do not broaden. Author finite exact rules with negative tests, or leave the capability on Teleport. |
| `readnosecrets` | There is no secret-filtered equivalent. Never replace it with a broad `read`. |
| `kubernetes_groups` and `kubernetes_users` | Configure the server-side role-to-group map and test upstream namespace, verb, exec and port-forward denials. Never trust caller-supplied headers. |
| Dynamic logins, session and agent forwarding, recording restrictions, non-boolean multi-factor | Unsupported without a separately qualified destination contract. |

Create only roles you can enforce. Assign a least-privilege role such as the [`web-client` example](../../examples/wp6/clients/web-client.json) to the pilot subject. Do not assign `admin` to make a test pass. A second role vetoes access only when its own explicit deny applies.

## Step 4 Register and stage a new Okta relying-party application

Registering a dedicated Okta Custom SAML application establishes only the destination service provider: its callback, metadata, audience and signing relationship. It does not create or operate an issuer, does not create a Pathwarden connector, and does not grant any user access. Stage and publish the named connector separately; its issuer remains the configured Okta provider.

Use the named callback `https://<public-host>/web/sso/<name>/callback`. Match the actual destination metadata: issuer and entity ID, audience, assertion consumer service, signing policy, metadata signer pin, request-signing material and the immutable subject attribute. Release only the claims the reviewed mappings need, and map literal groups to existing destination roles. An existing Teleport assertion consumer service, OIN assignment, connector secret or default cannot be reused.

Test three identities in fresh sessions: assigned and mapped, unassigned, and assigned but unmapped. The mapped identity must obtain only its reviewed role. The unassigned identity must be rejected by Okta, and the assigned-but-unmapped identity by Pathwarden. Verify the destination principal is derived from connector, issuer and verified subject, never from email equality. Keep an independent local administrator and recovery browser profile.

A fixture or offline SAML result is not live Okta qualification. Record tenant evidence separately using the [operator record](../reference/evidence/fresh-install-saml.md#operator-record--blank-until-observed).

For an existing ordinary single sign-on estate, inventory subject stability, aliases, locks and username rules before enabling the new connector. A different connector is a different namespace. If a reviewed alias reservation must move, authenticate the replacement subject first and use the revision-fenced federated-alias rebind API. Rebinding moves a label, not roles, credentials or locks. Establish the new denial and revoke the old principal before admission, and never edit reservations directly.

## Step 5 Move agents, clients and bots independently

Exercise each client workflow, not merely `whoami`:

- **Browser and device.** Use `/web/login` and `pathward login --browser --auth <name>` with the destination native CA. Keep separate home directories and browser profiles. Do not import Teleport cookies or roots.
- **SSH.** Provision a real destination SSH listener, OS account, host-key trust and explicit `logins` policy. Verify an OpenSSH command reaches the intended host and user, then test the wrong host, the wrong principal, root, an expired credential and SFTP as negatives.
- **Kubernetes.** Use the separately qualified local `pathward kube` bridge and the upstream's own TLS and RBAC. Test identity, groups, namespace and verb, exec and port-forward denials. The application relay chart does not qualify Kubernetes access.
- **Machine and bot.** Use a separately scoped bot authority and a real consumer. The [`connector` example](../../examples/wp6/clients/connector.yaml) is not a `tbot` output, and `pathwardctl relay create` emits a node or relay token, not a bot token. Give every instance a private durable destination directory, the native CA, a scoped application role and a renewal test. Without scoped bot authority, leave the machine on Teleport.

For the supported static application path, register both reviewed upstreams and prove the allowed response body, not merely JWT issuance or readiness. Use [`check-app-access.py`](../../examples/config/check-app-access.py) or the equivalent probe with one user credential: the allowed application returns the expected non-secret marker, and issuance for the restricted application returns HTTP 403.

## Step 6 Stage one cohort and cut over

Before admission, record rendered ownership, versions and digests, trust fingerprints, role and connector revisions, expected lifetimes, assignments, locks and audit references.

Stage one named cohort by changing only its destination assignment or bookmark. Do not change a global default or DNS for unrelated users. Keep source defaults, locks, recordings and recovery access intact. Compare source and destination allow and deny outcomes, and stop on drift. Never relax a deny to complete a pilot.

## Verify

Run the [evidence cases](../reference/evidence/fresh-install-saml.md#operator-record--blank-until-observed) and the [client checks](../user-guides/log-in.md#revocation-and-evidence). Both outcomes below must be observed for every permission being moved, on the destination, before admission.

### Allowed

1. A fresh local recovery login, followed by a protected administrative operation.
2. A named mapped login that obtains exactly its reviewed role.
3. The allowed application decision, proven by the actual upstream marker in the response body.
4. Each moved client's positive operation: the OpenSSH command reaching the intended host and user, the Kubernetes verb succeeding in the intended namespace, the bot renewing its credential.

### Denied

1. The unassigned identity rejected by Okta, and the assigned-but-unmapped identity rejected by Pathwarden. These are different failures and both must be seen.
2. The restricted application returning HTTP 403 for the same user credential that succeeded above.
3. Each moved client's negative operation: the wrong SSH host, principal and root; the upstream namespace, verb, exec and port-forward denials.
4. Revocation of a live stream, **and** denial of a new request made with the still-unexpired credential. Deleting a local file is not revocation.

The fourth denial is the one most often skipped. A credential that still validates after you believe you revoked it means the reversal path in the next section does not work.

## Roll back

Follow the [reversal and retention procedure](../reference/teleport-compatibility/migration-release-boundaries.md#reversal-and-retention) using an independent destination recovery profile:

1. Stop new destination admission and issuance.
2. Withdraw the named assignment and connector.
3. Revoke each destination principal.
4. Observe an existing stream stop, and a fresh request denied.
5. Restore only the approved source route or default, then verify source access and the expected locks.

A disabled connector, a changed bookmark or a Helm rollback **alone does not revoke issued credentials**. Re-read current pointers before fenced changes, and never overwrite a concurrent owner's update.

Retain both audit histories, recordings, backups, keys and source trust until the owners confirm there is no active human, bot, federated or recovery consumer, and sign off on retention. Retirement is a separate change.

## Troubleshooting

**Single sign-on succeeds but the person reaches nothing.** Authentication and authorization are separate. Check that the group is mapped to a destination role and that every claim the role's selectors read is in the connector's trait allowlist.

**A role looks equivalent to its Teleport original and denies anyway.** A selector reading a trait the identity does not carry grants nothing. Confirm the trait is released, then check for a deny in any other role the identity holds.

**Revocation appears to work but the credential still functions.** Withdrawing an assignment or disabling a connector does not revoke an issued certificate. Revoke the principal and confirm a live stream stops.

**The importer lists a role as importable but the destination denies.** The report is an inventory, not a policy delta. A skipped or unsupported deny silently broadens access, because the destination role loses that veto.

**Okta rejects the destination metadata.** Pathwarden requires signed metadata, pinned. Re-pin the signed document rather than disabling validation, and confirm you registered the exported service-provider metadata for that exact candidate.

**A cohort passes in a fixture but fails against the tenant.** An offline SAML result is not live qualification. Record tenant evidence separately.

## Next steps

- [Manage access](3-manage-access.md) and [Set up single sign-on](4-set-up-single-sign-on.md) cover the destination-side mechanics in isolation.
- [Capability comparison](../reference/teleport-compatibility/capability-comparison.md) is the component-by-component comparison.
- [Migration release boundaries](../reference/teleport-compatibility/migration-release-boundaries.md) lists the supported authoring profiles and excluded workloads.

## Optional legacy export inventory

For actual migrations only. If an existing Teleport estate needs an offline inventory, the legacy importer parses `tctl get roles,users,nodes --format=yaml` without cluster access:

```sh
tctl get roles,users,nodes --format=yaml > teleport-export.yaml
pathwardctl import --from-teleport teleport-export.yaml
```

This report is **inventory only**. It is not the installation path and not proof of equivalent policy. It reports users as role assignments and never creates identities, reports nodes as join label hints and never creates static nodes, and skips unsupported resources and fields. Review every `skipped`, `needs-review` and `unsupported` item.

Do not use `--apply` for a fresh install or a cohort cutover, and do not apply a partial role merely because it is listed as importable. Re-author accepted policy in destination role files, then run the positive and negative checks above.

The importer leaves unsafe mappings visible on purpose, but its report is not a safe policy delta:

- Wildcard resources are skipped.
- `readnosecrets` is translated to an ordinary `read`, which does **not** preserve secret filtering.
- An unsupported or skipped **deny** can silently broaden access, because the destination role loses that veto.

List-valued label matchers, predicates, regular expressions and globs, unsupported verbs and options, session and recording controls, and source-only resource kinds all require manual review or remain unsupported. Connector reports never enable single sign-on and never retain client secrets. Treat every apparently equivalent translation as a candidate inventory row until destination enforcement and denial evidence are recorded.

For workload identities, use the separate [native issuer migration and verifier cutover](../installation/configuration/server.md#native-workload-issuer-migration). The general importer does not migrate issuer permissions, CA trust or bot state.

## Boundaries

Pathwarden is not a drop-in replacement for the Teleport catalogue. This guide does not claim Teleport archive or key import, application-body recording parity, database or desktop access, SFTP and file-transfer enforcement, dynamic discovery, generic Teleport governance or plugins, SPIFFE federation, node-wide Workload API delivery, HSM or KMS custody, SCIM synchronization, unsolicited Okta login, or qualified high availability.

Keep each excluded dependency on Teleport, or obtain its own implementation, owner and acceptance evidence, before moving that cohort.
