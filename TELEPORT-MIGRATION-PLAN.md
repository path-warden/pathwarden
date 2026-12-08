# Implementation plan: configure a fresh Pathwarden installation the Teleport way

**Deliverable:** a Teleport operator can write the server file, agent file, Okta SAML resource and Helm values by hand, install Pathwarden on an empty cluster, and protect one app. The files themselves are supported inputs. **No converter, migration CLI, source export, migration service or access to a running Teleport cluster.** The existing importer is not part of the install procedure. This is an implementation plan, not a claim that the proposed syntax, charts or qualified integrations ship today.

[Assessment and source pins](TELEPORT-MIGRATION-ASSESSMENT.md) · [approved requirements](canon/teleport-estate-migration/requirements.md) `OKF-1Y83CWJ57YDJ` · [approved design](canon/teleport-estate-migration/design.md) `OKF-P6WZ25ET9J4Z`. The S/H/X identifiers below correspond to the assessment decision register. WP identifiers are local to this plan, not a renumbering of SSO P01–P23.

## Target operator experience

| Operator writes | Intended consumer | Familiar shape and intentional differences |
|---|---|---|
| `pathwarden.yaml` | Server `--config`; cluster chart renders the same schema | Versioned instance settings plus `auth_service` and `proxy_service`. Public names and listener addresses live under their service. The server remains one process; an independently switchable proxy is not implied. |
| `agent.yaml` | Relay `--config`, identically in a Pod or on a host | Instance identity and `app_service.apps[].{name,uri}`. Kubernetes mounts the operator's versioned ConfigMap. Join credential and verified public CA are supplied separately. |
| `resources/okta-saml.yaml` | `pathwardctl` staged SSO file operations | `kind: saml`, `version: v2`, `metadata.name`, `spec`. The resource is not a Helm values block or a daemon service. A new IdP registration, distinct ACS, trusted signer references and explicit publication remain necessary. |
| `cluster-values.yaml`, `agent-values.yaml` | Independent Helm releases | Familiar `clusterName`, `chartMode`, `service.type` on the cluster side; `roles`, `proxyAddr`, `joinParams` on the workload side. Only supported values are valid. The first agent release supports `roles: "app"`, not Teleport's default kube workload. |

Install order: configure DNS, public TLS and persistence → install cluster and verify local recovery login → author the SAML resource, configure Okta, test and publish **by name** → register and install the app agent with its own trust → exercise an allowed and a denied app request → optionally select SSO as default. On bare hosts use the same server and agent documents without Helm. No installation step derives configuration from a legacy estate.

## Work packages and release gates

**Sequence:** WP1 first. WP2–3 (SSO) and WP4–5 (Helm) can proceed in parallel against WP1. WP6 and the applicable WP8 checks gate the first external pilot. WP7 gates **HA**, not single-instance availability. WP8 extensions are independent; WP9 releases only the profiles that passed.

### WP1 — Freeze the directly authored configuration contract

**Owner:** configuration and CLI. **Trace:** D1; REQ-001,003,006; S1/H1/X1.

- Under `examples/config` publish a versioned server, app-agent and resource directory with paired Teleport examples. Specify accepted keys, types, source defaults vs destination defaults, required secrets, conflict rules, and the YAML path in rejection messages. Correct the YAML/TOML and environment-only Helm documentation contradictions noted in the assessment.
- In `crates/config` and the server/relay entry points, dispatch on explicit document version into the existing effective configuration model; reuse its validation and shared relay parser. Keep earlier versioned documents readable. For the new version, reject mixed hierarchies, unsupported service flags and unrecognized fields. Test file vs environment vs persisted policy precedence. Do not pass an entire `teleport.yaml` through or invent switchable services.
- **Exit:** both binaries start from the new example documents; old examples retain their meaning. A mistyped service, duplicate/ambiguous declaration, or unsupported service fails with a file/field diagnostic before serving. The app list and public endpoint resolve identically on a host and under Helm.

### WP2 — Make a Teleport-shaped SAML resource first-class

**Owner:** SSO, auth and administration. **Depends:** WP1. **Trace:** D1–D2; REQ-001–003; S1.

| Proposed operator field | Implementation obligation |
|---|---|
| `kind`, `version`, `metadata.name`, `spec` | Accept the resource as a file in the ordinary draft/test workflow. Parse once to the typed SAML model in `crates/sso`; reuse validation, revision fencing, secret grants and redaction. Reject two owners for the same connector. |
| `spec.entity_descriptor` or `entity_descriptor_url` | Support inline or fetched metadata with explicit signer trust; reject an ambiguous pair and untrusted rotation. Fetching metadata is not approval of its signing key. |
| `spec.issuer`, `service_provider_issuer`, `audience`, `acs` | Distinguish the IdP entity, SP entity, assertion audience and recipient. Extend the internal model wherever one value currently serves two purposes. Match what is published in SP metadata and emitted in AuthnRequest to what is validated at ACS. No redirect or alias for the old ACS. |
| `spec.attributes_to_roles[].{name,value,roles}` | For literal values resolve signed attributes to existing roles; cover multi-value, missing claim and no-match cases. Document NameID, immutable subject, username selection and released traits separately. Reject unsupported expressions rather than interpreting them as literals. |
| Pathwarden-only trust and subject settings | Put destination-only options in one documented extension section; require scoped secret references for private signing/decryption material. Preserve current/next trusted keys, request correlation, signer and time checks. Reject inline private keys and `allow_idp_initiated: true` with a reason and supported tile alternative. |

**Exit:** the hand-written file produces the intended SP metadata and signed request, tests an inactive revision without issuing ordinary credentials, then publishes exactly that revision. Wrong issuer/audience/recipient, an unsolicited or replayed response, unknown signing key, or stale revision fails. Include a case with SP entity ID distinct from audience. Reuse [existing SAML P13](specs/cross-provider-sso-parity/tasks.md); this is a new authoring boundary, not a second SAML verifier.

### WP3 — Publish and qualify the Okta procedure

**Owner:** identity integrations. **Depends:** WP2. **Trace:** D2,D6; REQ-002,003,007; S1/S2.

Provide a printable Okta Custom SAML App worksheet: single sign-on/recipient URL `https://<public-host>/web/sso/<name>/callback`, audience/SP entity ID from the actual destination contract, NameID format/source, group attribute/filter, assignments, IdP metadata and out-of-band pin. Where Okta or a preset couples audience and entity ID, show that supported combination rather than assuming they can differ. Use the published `/web/sso/<name>/login` for a dashboard bookmark. Explain why an existing Teleport OIN assignment is not a configured Pathwarden app. Document managed draft → browser test → publish → named login → optional default; distinguish static configuration, and do not require SCIM, downstream issuance or directory write access.

**Exit:** isolated SAML profile covers named browser and CLI login, real allowed/denied app decisions, role and lifetime, altered assignment, pinned key rollover, expiry, configured logout and local recovery. Record licensed Okta tenant results separately, including binding, actual Okta configuration, evidence date and rollback. If tenant access is unavailable, publish fixture-only status, **not** verified Okta parity.

**WP3 evidence:** [Printable Okta worksheet](docs/okta-saml-worksheet.md) · [offline results and separate licensed-tenant record](docs/okta-saml-qualification.md). Tenant status: **not run**.

### WP4 — Ship `pathwarden-cluster` for fresh installs

**Owner:** deployment and server. **Depends:** WP1. **Trace:** D3–D4; REQ-004,005; H1/H2/H3.

Create `deploy/helm/pathwarden-cluster/{Chart.yaml,values.yaml,values.schema.json,templates/}` with standalone non-dev defaults, one combined server/proxy Deployment, persistent SQLite or explicitly configured PostgreSQL, a Service, and TLS/public-address configuration. Accept `clusterName`, `chartMode: standalone`, and supported `service.type` values directly. Document the supported L4 listener topology; terminate TLS only where the client protocols and ALPN still work. Use existing Secret references for TLS/sealing/backend credentials; no credentials in a rendered ConfigMap or generated development admin claim. Do not accept a cloud chart mode, raw `auth.teleportConfig`, or independent auth/proxy replicas as nominal compatibility. Keep `deploy/helm/pathwarden` and its integration fixture separate.

**Exit:** on an empty namespace, install with documented inputs, resolve the advertised name, verify certificate/ALPN and an actual client operation, restart and retain state, then upgrade and roll back. Schema rejects incompatible modes before install. Inventory mounted material: no workload receives admin private credentials. Reject memory/SQLite with multi-instance settings.

**Implementation:** [standalone cluster chart, values and operator procedure](deploy/helm/pathwarden-cluster/README.md) · [fresh-namespace qualification](deploy/scripts/tests/cluster-install.sh). This release does not authorize HA or provision a cloud load balancer.

### WP5 — Ship `pathwarden-kube-agent` as a separate workload-cluster release

**Owner:** deployment, relay and enrollment. **Depends:** WP1 and the WP4 public endpoint contract. **Trace:** D3–D4; REQ-004,005; H1/H2/X3.

Create a separate chart with its own `Chart.yaml`, default values, schema, templates and upgrade notes. First supported profile: explicitly selected `roles: "app"`, `proxyAddr`, supported `joinParams.method`, per-agent credential Secret, CA-only reference and durable identity. Use the existing immutable ConfigMap name/key contract; show an operator-authored `app_service.apps` document mounted as `/etc/pathwarden/relay.yaml`. Do not render a second app list or infer an enrollment secret from `tokenName`. Check endpoint consistency before enrollment; no silent override. Exclude development provisioning; document explicit relay registration. For multiple agents require separate identities/volumes; copying one identity across replicas is not HA.

**Exit:** install the chart in another namespace/cluster with no server Deployment, reach two registered apps, deny an unassigned user, restart and renew with the same identity, reject a wrong CA, and rotate configuration by changing the immutable ConfigMap reference. Reject kube/db/discovery roles not qualified by WP8. Document machine identity, dedicated proxy, relay tier and operator separately: a bot chart requires credential output/renewal tests; the SSO controller manages connectors only; there is no promise of generic CRD or SPIFFE equivalence.

**Implementation and repeatable checks:** [app-agent installation and upgrade](deploy/helm/pathwarden-kube-agent/README.md),
[render/schema contract](deploy/scripts/tests/kube-agent-chart.sh), and
[live cross-namespace qualification](deploy/scripts/tests/kube-agent-install.sh).

### WP6 — Prove access and client behavior, not just login

**Owner:** access policy and clients. **Depends:** WP2, WP4–5. **Trace:** D1,D5,D6; REQ-003,006,007; X1/X2.

Write paired role and client examples: management vs infrastructure permissions, exact and multivalue labels, wildcard denies, `readnosecrets`, approved OS logins, Kubernetes identities/groups, factor and TTL. Use directly authored destination roles; do not base the fresh installation on partial `--apply`. For each unsupported expression/options family, document the semantic gap and require an equivalent evaluator and explicit negative tests before accepting that spelling. Document fresh browser, SSH/OpenSSH, local kube proxy and machine credentials including trust location and renewal; mark SFTP or unsupported client workflows distinctly.

**Exit:** a multi-role user denied by a second role stays denied; an unlabelled target, missing trait, disallowed OS principal and expired session all fail. An allowed session succeeds only on its intended target. Test revocation of live and new work; local file cleanup is not revocation. No automatic account linking by email or trust of Teleport-issued credentials.

**Implementation and repeatable checks:** [directly authored roles and semantic gaps](docs/wp6-roles.md), [client workflows and trust boundaries](docs/wp6-clients.md), and [`bash test/wp6-access.sh`](test/wp6-access.sh). The gate exercises isolated destination fixtures; it is not live Okta, a production SSH host, or qualification of WP8's Kubernetes deployment profile.

### WP7 — Qualify HA, enrollment and recovery profiles independently

**Owner:** storage, tunnel and recording. **Depends:** WP4–5. **Trace:** D4,D6; REQ-005,007; H2/H3.

Expose `highAvailability` settings only after a shared PostgreSQL profile, a cross-replica relay-routing strategy and live-writer-safe recording recovery are implemented. Prove actual service readiness, not just TCP accept. Add separate production enrollment profiles only when the agent can use and the server can verify the attestation; projected Kubernetes JWT needs verified issuer/audience/subject, rotation, and a wrong-ServiceAccount denial. IAM/CI joins and hardware custody remain explicitly unavailable without their own implementation. Test public CA rotation with an offline agent. Describe backend, sealing-key backup and retention separately; never reuse source tables or object paths.

**Exit:** restore a single-instance backup into isolation and verify authority, app renewal, audit and replay. With two replicas, enter through B for a relay on A; enforce a lock from A on B, start B during a recording on A, then remove one replica. Confirm intact recording and measured recovery within the declared profile's objectives. A failure blocks HA, not an already qualified standalone chart.

**WP7 status:** [Projected-token app enrollment and offline trust](docs/wp7-enrollment.md) and [isolated restore](docs/wp7-restore.md) are qualified separately. The [replica drills](docs/wp7-availability.md) now include a qualification-only two-pod Helm release: access through the non-owner, live revocation, survivor access and original-volume/peer-identity reuse after replacement. The separate PostgreSQL/Docker drill demonstrated audited SSH recording recovery. Recording recovery and client-visible loss have **not** been measured on the hardened Kubernetes release; the production chart still rejects `highAvailability`.

**Remaining Helm HA work:** the isolated recording producer design is approved. Follow the [recording recovery design](canon/ha-replica-forwarding/design.md) and [guest build and host handoff](deploy/README.md#wp7-recording-guest-build-before-host-enrollment) for the two-pod qualification drill. Design approval is not approval of a runtime or evidence that the drill passed.

### WP8 — Close or explicitly exclude the remaining configuration gaps

**Owner:** owners below. **Trace:** D3–D6; REQ-004–007. For each applicable dependency publish a paired example or an explicit unsupported-field diagnostic and explain what implementation would be needed. Do not expose the corresponding chart switch until its test passes.

| Finding / owner | Required implementation or documented boundary | Proof needed to advertise it |
|---|---|---|
| X3 — Kubernetes and discovery / agents | Wire authenticated TLS to a real API server, scoped service-account RBAC, user/group impersonation, and distinct kube-agent mode. Implement a reconcile loop before accepting dynamic resource selectors. | Allowed and denied namespace/verb, exec and port-forward; discovery add/update/delete removes stale access. Static apps do not qualify discovery. |
| X2/X3 — DB and file transfer / protocols | A DB-specific coordinator, authenticated upstream and protocol-level identity/policy are prerequisites for DB values; SSH subsystem authorization and a real transfer endpoint for SFTP. | Native DB client query or file operation plus denial, audit and expiry. Until qualified, document the unavailable workflow; never substitute raw TCP or a successful shell. |
| X4 — history / audit and compliance | Document recorder modes, protocol coverage, retention, truncation, access controls and backup; build resumable SIEM delivery if required. Treat existing archives and keys as externally retained, not native data. | Marked session playback or required event per protocol, storage outage, retention expiry, restored playback and SIEM gap/duplicate reconciliation. |
| X5 — federation / trust | Document both root trust files, single-use enrollment, supported topology and exact role maps. Add chart mounts and lifecycle checks before publishing a federation profile. Other forwarding protocols and regex role maps need independent runtime support. | Wrong/replayed enrollment fails, allowed/denied federated app, reconnect, rotation, revocation on both sides and linked audit. A healthy tunnel alone is insufficient. |
| H1/H2/X5 — machines, governance and controllers / platform | Document separate connector identity/output, scoped SSO CRDs, request/reviewer workflows and optional plugins. Package independently where the underlying workflow exists; list Teleport-only resources, SPIFFE, HSM and plugin dependencies individually rather than accepting unknown values. | Real credential consumer renews; controller reconciles within namespace without publishing an untested revision; required reviewer/notification outcome works, or that profile is explicitly excluded. |

**WP8 implementation in progress:** [agent and protocol exclusions](docs/wp8-protocols.md), [recording and historical archive ownership](docs/wp8-history.md), [federation enrollment and trust boundaries](docs/wp8-federation.md), and [machine identities, controllers and governance](docs/wp8-platform.md). These boundaries are not qualification of the excluded profiles; leave the corresponding chart roles and switches unavailable.

**X5 evidence:** [`test/wp8-federation.sh`](test/wp8-federation.sh) exercises manual enrollment, the first authenticated recovery refresh, and allowed/denied app traffic between two single-instance durable clusters. It does not qualify federation chart mounts, HA, or the remaining lifecycle gates.

### WP9 — Publish fresh-install acceptance and optional pilot runbook

**Owner:** release engineering and operator documentation. **Depends:** WP3–6, applicable WP8 rows; WP7 only for HA or delegated join claims. **Trace:** D1–D6; REQ-001–007; S1/S2/H1/H2/H3/X1–X5.

Give an operator unfamiliar with Pathwarden only the new example tree, chart references and IdP worksheet. Start from empty state. Record files edited, any undocumented step, versions, rendered workload ownership, actual allow/deny outcomes and recovery login. Fail the fresh-install gate if the operator needs an export, field conversion utility, undocumented environment override or manual edit to a generated resource. Publish the supported/unsupported table beside chart and SAML docs; distinguish isolated fixtures from live vendor and production evidence.

For an optional side-by-side pilot, use separate ingress, app registration, stores, keys and credentials. Keep Teleport locks/default and archival access intact. Change one cohort only after named access and denials pass. To reverse: stop destination issuance and admission, revoke and verify teardown, restore only approved routes/defaults, retain both audit trails. Do not retire source trust or recording tools until their owners verify no active consumers and sign off on retention. No production cutover is part of implementing this plan.

**WP9 operator handoff:** [Fresh-install exercise and evidence record](docs/wp9-fresh-install.md) · [supported profiles, optional pilot and reversal](docs/wp9-release.md). The standalone chart accepts a versioned, operator-owned SAML Secret; the [app access probe](examples/config/check-app-access.py) tests restricted issuance and the actual allowed upstream with one credential. **Independent operator acceptance and licensed Okta qualification are not run; no external pilot or production cutover is approved.**
