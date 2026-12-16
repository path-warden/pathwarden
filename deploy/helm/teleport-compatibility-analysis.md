# Pathwarden ↔ Teleport Helm: Drop-in Compatibility Evaluation

**Historical proposal, not the current chart inventory.** For the source-pinned comparison of shipped Helm services, values, config files and Okta setup, see the [protocol boundaries](../../docs/reference/teleport-compatibility/configuration-mapping.md) and [platform boundaries](../../docs/reference/teleport-compatibility/platform-boundaries.md). In particular, do not infer current SAML, PVC or SSO-controller support from the gaps below.

_Can pathwarden's Helm charts be near drop-in replacements for Teleport's, so an existing Teleport
cluster admin switches with minimal `values.yaml` changes? Evaluated against Teleport's
`teleport-cluster`, `teleport-kube-agent`, `tbot`, and `teleport-relay` charts (v19.0.0-prealpha) and
pathwarden's `deploy/helm/pathwarden` chart. Date: 2026-07-06. Analysis only._

## Verdict

**A literal drop-in (reuse a Teleport `values.yaml` unchanged, just swap the chart) is not achievable,
and the current pathwarden chart is very far from it — it is a single-file kind integration chart, not
a production chart.** However, pathwarden's *runtime architecture* is close enough to Teleport's modern
"multiplex" model that a purpose-built **Teleport-shaped pathwarden chart family** can get an admin to a
**small, well-documented set of edits** for the common case (single cluster, TLS-routing on 443, local
or OIDC auth, app + Kubernetes access, static-token join). Several mainstream Teleport deployments —
enterprise, GitOps-via-CRD, cloud-backend (AWS/GCP/Azure), database access, and public-ACME TLS — cannot
migrate without capability work in pathwarden itself or a change to the admin's workflow.

"As close as possible" is therefore a **compatibility-chart + migration-shim** goal, not a
zero-edit goal. Realistic target: **~80% of a standard single-cluster app/kube values file maps
mechanically; the rest is a short, documented delta.**

---

## 1. What "drop-in" actually means here

The admin's migration interface is three things, in priority order:

1. **The `values.yaml` key surface** — the file they already maintain (often in Git). This dominates
   "minimal changes."
2. **Chart/release topology** — how many charts, their names, and which cluster each lands in.
3. **Rendered resources** — Services/Ingress/RBAC/CRDs/PVCs their platform and GitOps tooling depend on.

Three feasibility tiers:

- **Tier 1 — Identity drop-in:** same chart names + same values schema; `helm upgrade` swaps the
  implementation. **Not feasible** (config models, CRDs, TLS, and backends differ fundamentally).
- **Tier 2 — Compatibility chart:** a pathwarden chart that *accepts Teleport's value keys* for the
  supported subset and translates them to pathwarden config. **Feasible for the common subset**; this is
  the recommended target.
- **Tier 3 — Native chart + mapping guide:** pathwarden-native values with a 1:1 migration table.
  **Trivially feasible**, but pushes all the edits onto the admin.

Everything below is about how far Tier 2 can go and where it hits walls.

---

## 2. Topology mapping (charts & workloads)

| Teleport | Role | Pathwarden equivalent | Fit |
|---|---|---|---|
| `teleport-cluster` (auth **Deployment** + proxy **Deployment** via lib + operator subchart + CRDs) | Control plane | `pathwarden` chart's **server** (auth+proxy in **one** process/Deployment) | **Close** — pathwarden's single-process auth+proxy on one 443 listener ≈ Teleport `proxyListenerMode: multiplex`. No operator/CRDs. |
| `teleport-kube-agent` (**StatefulSet**, roles kube/app/db/discovery) | In-cluster access agent | pathwarden **relay** (reverse tunnel, serves apps) | **Partial** — app access maps; kube needs the impersonation RBAC pathwarden's chart lacks; db has no equivalent. |
| `tbot` (Machine ID Deployment) | Workload identity / creds | pathwarden **connector** (bot cert + local forwards) | **Partial** — analogous shape (`token`/`joinMethod`/persistence/outputs), different schema; no SPIFFE. |
| `teleport-relay` (LB Deployment, yamux relay tier) | Scale-out relay tier | pathwarden relay's `proxy_addrs` connect-to-every-instance | **Weak** — different scaling model (no relay group / peering). |

**Structural takeaways.** Teleport is a **two-cluster story** (control plane chart in one cluster,
`teleport-kube-agent` in each workload cluster). Pathwarden's chart bundles server+relay+connector for
local testing. A credible compat family is **two charts**: `pathwarden-cluster` (server) and
`pathwarden-kube-agent` (relay, deployed into workload clusters) — mirroring Teleport's split so an
admin's *two* release pipelines line up.

---

## 3. Control plane — `teleport-cluster` → `pathwarden-cluster` value mapping

Legend: **✅ 1:1** · **🟠 translatable** (chart renders the right pathwarden config) · **🟡 partial**
(subset only) · **🔴 no equivalent** (needs pathwarden feature work or admin drops it).

| Teleport value | Meaning | Pathwarden | Fit |
|---|---|---|---|
| `clusterName` | Cluster FQDN / identity | `cluster_name` / `PATHWARD_CLUSTER_NAME` (also the proxy public addr + SNI) | ✅ |
| `proxyListenerMode: multiplex` | All protocols on 443 (TLS routing) | Pathwarden is **always** single-port-443 ALPN | ✅ (multiplex only) |
| `proxyListenerMode: separate` | Split protocol ports (3023/3026/…) | No split-port mode | 🔴 (ignore; multiplex is the modern default) |
| `chartMode: standalone` | SQLite on a PVC | `dev:false` + SQLite; **chart must add a PVC/StatefulSet** (today it's `emptyDir`) | 🟠 |
| `chartMode: aws/gcp/azure` | DynamoDB/Firestore/AzurePG + S3/GCS/Blob sessions | **Postgres only** (`PATHWARD_PG_URL`); no Dynamo/Firestore; **no session recording to object store** | 🔴 |
| `chartMode: scratch` + `*.teleportConfig` | Raw `teleport.yaml` passthrough | Different config schema (`pw_config` vs `teleport.yaml`) — raw config **does not transfer** | 🔴 |
| `persistence.{enabled,volumeSize,storageClassName}` | Control-plane PVC | Addable in chart (StatefulSet/PVC) | 🟠 |
| `highAvailability.replicaCount` | Scale control plane | Requires `PATHWARD_MULTI_INSTANCE` + Postgres; **SQLite HA impossible** | 🟡 |
| `highAvailability.podDisruptionBudget`, `requireAntiAffinity`, `minReadySeconds` | Standard HA knobs | Pure chart boilerplate — addable | 🟠 |
| `authentication.type: local` | Local users | Local web admin (`PATHWARD_WEB_ADMIN_*`) | 🟡 (no full local user CRUD parity) |
| `authentication.type: oidc` | OIDC SSO | `sso.connectors[]` (OIDC) | 🟠 |
| `authentication.type: github/saml` | GitHub / SAML SSO | None | 🔴 |
| `authentication.secondFactors: [otp, webauthn]` | MFA | WebAuthn only (no OTP; not cert-bound — see parity analysis) | 🟡 |
| `acme` / `tls.existingSecretName` / `certManager` | **Public web TLS** for the proxy | Pathwarden proxy serves a **cluster-CA-issued** cert; **no path to present an admin/ACME/cert-manager web keypair** | 🔴 **(hard blocker — needs pathwarden feature)** |
| `tls.existingCASecretName` | Extra CA trust bundle | `pw-tls` trusts cluster CA; no values hook | 🟡 |
| `enterprise` / `licenseSecretName` | Enterprise tier + license | Pathwarden is single-tier; no license | 🔴 (n/a — drop it) |
| `operator.enabled` + CRDs (`TeleportRole`, `TeleportUser`, connectors, tokens, bots…) | GitOps RBAC-as-CRD | **No operator, no CRDs**; roles via `pathwardctl`/API | 🔴 **(workflow blocker for GitOps shops)** |
| `service.type: LoadBalancer` | Public proxy LB | Chart is ClusterIP/NodePort today; LB is addable | 🟠 |
| `ingress.*` (multiplex only) | Ingress fronting | Addable, but ties into the TLS gap above | 🟡 |
| `sessionRecording` | Session recording sink | Pathwarden has a durable **audit log**, but **no session recording** | 🔴 |
| `log.{level,output,format,extraFields}` | Logging | tracing level/format — partial | 🟡 |
| `extraArgs/extraEnv/extraContainers/initContainers/nodeSelector/affinity/tolerations/topologySpread/priorityClass/annotations/extraLabels` | Pod shaping | None in pathwarden chart today — **all standard Helm boilerplate, straightforward to add** | 🟠 |
| `createProxyToken` + Kubernetes join | Auto token via k8s SA (TokenReview) | **Static shared-secret token only**; no kubernetes/iam/gcp join | 🔴 |

---

## 4. Agent — `teleport-kube-agent` → `pathwarden-kube-agent` (relay) value mapping

| Teleport value | Meaning | Pathwarden | Fit |
|---|---|---|---|
| `proxyAddr` | Proxy endpoint to join | relay `proxy_addr` / `proxy_sni` | ✅ |
| `authToken` / `joinParams.method: token` | Static join token (Secret `auth-token`) | relay `--token` (Secret) | ✅ |
| `joinParams.method: kubernetes/iam/gcp` | Delegated join | None | 🔴 |
| `roles: app` + `apps[]` (name/uri/labels) | App access | relay `apps: [{name, uri}]` | 🟠 (labels→`required_roles` differ) |
| `roles: kube` + `kubeClusterName` | Kube access | Pathwarden **supports** kube impersonation in code, but the chart provides **no impersonation ClusterRole/SA**, and the deploy model differs | 🟡 **(feature exists; RBAC/agent packaging missing)** |
| `roles: db` + `databases[]`/`awsDatabases` | Database access | **No database protocol support** | 🔴 |
| `roles: discovery/jamf` | Auto-discovery / Jamf | None | 🔴 |
| `storage` (identity in a Secret since v12) | Agent identity persistence | Relay/connector write creds to files (emptyDir) | 🟡 |
| `highAvailability.{replicaCount,pdb,antiAffinity}` | Agent HA | Chart boilerplate — addable; relay is stateless-ish | 🟠 |
| `rbac.create` (impersonation ClusterRole + namespaced Role) | K8s RBAC | Chart has **no RBAC**; needed for kube role | 🔴 (addable, but must be built) |
| `labels`, `teleportVersionOverride`, `tls.existingCASecretName`, `caPin`, `insecureSkipProxyTLSVerify` | Misc | Mostly none/partial | 🟡 |
| `teleportConfig` raw passthrough | Escape hatch | Different schema — doesn't transfer | 🔴 |
| scheduling/extra* knobs | Pod shaping | Addable boilerplate | 🟠 |

`tbot`→connector and `teleport-relay`→relay follow the same pattern: the *shape* is analogous
(`proxyAddr`+`token`+identity-persistence), the *schema and feature depth* differ.

---

## 5. The drop-in blockers (what stops Tier-1 and constrains Tier-2)

These are pathwarden **capability/feature** gaps, not just chart authoring:

1. **Public/web TLS.** Teleport's proxy terminates a real web cert via ACME, cert-manager, or an
   admin keypair. Pathwarden's proxy presents a **cluster-CA cert** (browser-untrusted) and exposes **no
   value to load an external keypair** on the web/proxy listener. Any Teleport user with a browser UI or
   `tsh` trust story expects this. → **Requires a pathwarden feature** (serve an admin-provided TLS
   keypair / integrate cert-manager) before web-facing drop-in is credible.
2. **Operator + CRDs.** A large share of production Teleport is managed **GitOps-style via CRDs**
   (`TeleportRole`, `TeleportUser`, `TeleportOIDCConnector`, `TeleportProvisionToken`…). Pathwarden has
   **no operator and no CRDs**; roles/connectors/tokens are `pathwardctl`/API objects. → GitOps admins
   change workflow entirely.
3. **Join methods.** Teleport charts default to **Kubernetes join** (no long-lived secret) and support
   iam/gcp/etc. Pathwarden has **one static shared-secret token**. → Admins relying on delegated join
   must switch to static tokens (and manage that secret).
4. **Backends & session recording.** Teleport's `chartMode` maps to DynamoDB/Firestore/Azure-PG and
   S3/GCS/Blob session recording. Pathwarden supports **SQLite or Postgres** and **no object-store
   session recording**. → `aws`/`gcp`/`azure` values have no target beyond "use Postgres."
5. **Protocol/feature breadth.** No **database access**, no Windows desktop, no SAML/GitHub, no
   discovery/Jamf, no per-session-MFA-in-cert (see the code parity analysis). → Those `roles`/values are
   inapplicable.
6. **Config escape hatch doesn't transfer.** `auth.teleportConfig`/`proxy.teleportConfig` — the universal
   "drop raw config" safety valve — is `teleport.yaml`-shaped and won't apply to pathwarden's config.

---

## 6. Where it's genuinely close (the good news)

- **Single-port-443 ALPN == `proxyListenerMode: multiplex`.** Pathwarden's core ingress *is* the modern
  Teleport model; no split-port emulation needed.
- **Reverse-tunnel agent + static-token join + app access** map cleanly: `proxyAddr`, `authToken`,
  `apps[]` → relay `proxy_addr`/`token`/`apps`.
- **OIDC SSO, RBAC roles, locks, audit log, WebAuthn** all exist — the *concepts* an admin configures are
  present, even if the surface differs.
- **Kubernetes access is architecturally supported** (impersonation is implemented); it "only" needs the
  agent packaging + the impersonation ClusterRole in the chart.
- **All the missing pod-shaping/HA/service/ingress knobs are ordinary Helm boilerplate** — cheap to add.

So for the **common single-cluster case** (multiplex, standalone/Postgres, local or OIDC auth, app + kube
via static token), a compat chart gets the admin to a short delta.

---

## 7. Recommendation

**Target Tier 2: a Teleport-shaped `pathwarden-cluster` + `pathwarden-kube-agent` chart family** that
accepts the *supported subset* of Teleport's value keys and translates them, with a documented migration
guide for the rest. Concretely:

1. **Split the chart** into `pathwarden-cluster` (server) and `pathwarden-kube-agent` (relay), mirroring
   Teleport's two-release topology, plus keep the bundled dev chart for local testing.
2. **Adopt Teleport's value *names* for the mapped subset** so an admin edits values in place:
   `clusterName`, `proxyListenerMode: multiplex`, `chartMode: standalone|postgres`, `persistence.*`,
   `highAvailability.*`, `service.type`, `ingress.*`, `authentication.{type,connectorName}`, `log.*`, the
   full `extra*`/scheduling set; and on the agent `proxyAddr`, `authToken`, `roles`, `kubeClusterName`,
   `apps[]`, `storage.*`, `rbac.create`.
3. **Add the production chart machinery pathwarden's chart lacks:** LoadBalancer + Ingress, PVC/StatefulSet,
   ServiceAccount + the **kube impersonation ClusterRole**, PDB, scheduling/annotation/label passthrough,
   per-component images, real (non-`Never`) pull policy, no baked-in dev secrets.
4. **Fail loudly and specifically on unsupported keys** (`enterprise`, `authentication.type: saml/github`,
   `operator.enabled`, `roles: db/desktop`, `chartMode: aws/gcp/azure`, `acme`) with a message pointing at
   the migration doc — this is what keeps "minimal changes" honest instead of silently mis-deploying.
5. **Close the two capability blockers that gate real adoption** (independ*of* Helm): (a) let the proxy
   **serve an admin-provided TLS keypair / cert-manager secret**; (b) decide whether to offer a minimal
   **CRD/operator** or an explicit "roles are managed via API/GitOps-of-pathwardctl" story.

### The realistic "minimal admin change" list (common case, after the compat chart exists)

An admin moving a standard app+kube Teleport deployment would:
- Point Helm at the pathwarden chart repo and rename the release/image (unavoidable).
- Keep `clusterName`, `proxyListenerMode: multiplex`, `persistence`, `highAvailability`, `service`,
  `ingress`, `log`, scheduling knobs **as-is**.
- Change the **backend** line (`chartMode: aws` → `chartMode: postgres` + a `PATHWARD_PG_URL`), or accept
  standalone SQLite.
- Change the **TLS** line (ACME/cert-manager → provide a keypair Secret **once pathwarden supports it**).
- Convert **CRD-managed roles/connectors** to pathwarden API objects (one-time), or drop the operator.
- On agents: keep `proxyAddr`/`authToken`/`roles: kube,app`/`kubeClusterName`/`apps`; **remove `db` and
  delegated `joinParams`**.

That is a **handful of edits plus a one-time RBAC/TLS conversion** for the supported subset — genuinely
"minimal" — while enterprise/CRD/cloud-backend/db deployments remain out of scope until the underlying
features land.

---

## 8. Effort & risk snapshot

| Work | Effort | Risk |
|---|---|---|
| Split + productionize charts (LB/Ingress/PVC/RBAC/PDB/scheduling) | Medium | Low — standard Helm |
| Teleport-value-name shim + validation/fail-closed on unsupported keys | Medium | Low |
| Kube-agent chart + impersonation ClusterRole | Low–Medium | Low (impersonation code exists) |
| Proxy serves admin/cert-manager TLS keypair (**pathwarden feature**) | Medium | Medium — new serving path |
| CRD/operator for GitOps RBAC (**pathwarden feature**) | High | High — large new subsystem |
| Cloud backends / session recording / db access | High | Out of current scope |

**Bottom line:** aim for a compatibility chart that makes the *common* case a short, documented delta,
be explicit about the unsupported surface, and treat public-TLS and (optionally) a CRD/operator as the
two feature investments that most widen how many Teleport admins can switch with minimal changes.
