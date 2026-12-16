<!-- doc: reference -->
# PathWarden vs Teleport

This is a component comparison, not a deployment approval. Start with the [supported profiles and exclusions](migration-release-boundaries.md) when deciding which workloads can move. In particular, the Helm workload chart enrolls **app** relays; installing it in Kubernetes does not give users access to the Kubernetes API.

## Legend

- ✅ present and usable in v1.0
- 🟡 partial — usable but with a documented limitation
- ❌ not in v1.0 (roadmap or another product's lane)

## Capability matrix

| Capability | PathWarden v1.0 | Teleport | Notes |
|---|---|---|---|
| SSH access (cert-based) | ✅ | ✅ | Short-lived SSH certs, source-IP pinning, immediate lock teardown. |
| Kubernetes access | ✅ | ✅ | API-server proxy mapping roles to impersonation (`services/kube`). |
| HTTP/TCP app access | ✅ | ✅ | Per-request JWT injection for HTTP upstreams; TCP forwarding. |
| Database access (protocol-aware) | ❌ | ✅ | Out of scope for v1.0; strong v1.1 candidate (Postgres first). |
| Desktop (RDP/VNC) | ❌ | ✅ | Not planned. |
| Session recording + playback | ✅ | ✅ | Durable recorder (`crates/recording`) with web-console playback. |
| Short-lived certs / identity-native | ✅ | ✅ | Certificates *are* identity; no bearer secrets in request bodies. |
| RBAC + locks + live teardown | ✅ | ✅ | Deny-by-default rules, label selectors; a `lock` tears down live sessions. |
| Audit log (durable, searchable) | ✅ | ✅ | Backend-persisted event stream. |
| SSO: OIDC | ✅ | ✅ | Connector-based OIDC login. |
| SSO: SAML | ✅ | ✅ (ent) | Native solicited SAML with pinned signed metadata and strict response validation; see [saml.md](../../zero-trust-access/sso/saml.md). |
| MFA / WebAuthn login | ✅ | ✅ | WebAuthn registration + verification. |
| Per-session MFA (cert-embedded) | ✅ | ✅ | Fresh WebAuthn step-up stamps an MFA claim into the issued cert. |
| Machine identity | ✅ | ✅ | Bounded "bot" identity with credential theft-lock. |
| Delegated join (secretless) | 🟡 | ✅ (16+ methods) | Kubernetes ServiceAccount JWT join ships; AWS IAM and others are roadmap. |
| Multi-cluster federation (root/leaf) | 🟡 | ✅ | Root administers leaves; live admin transport is still being completed. |
| HA / multi-instance | 🟡 | ✅ | Standalone is the supported Helm deployment. Two-pod PostgreSQL [qualification](../../installation/operations/availability.md) covers new app traffic after pod loss, not node loss, uninterrupted streams or production HA. |
| Signed agent auto-upgrade | 🟡 | ✅ | Signing + version machinery ship; the OS apply-loop is being completed. |
| Access requests / JIT approval | ❌ | ✅ | No request-and-approve workflow in v1.0 (the RBAC model reserves the resource kind only). |
| Ephemeral compute (Pathways) | ✅ | ❌ | Firecracker/qemu/kata-backed ephemeral targets — a PathWarden-only capability. |
| Web admin console | ✅ | ✅ | Browser console for roles, relays, recordings, and federation. |
| HSM/KMS CA keys | ❌ | ✅ (ent) | CA keys are sealed at rest; no HSM/KMS integration in v1.0. |

## Where PathWarden is ahead

- **Per-session MFA** is a differentiator only Teleport otherwise offers: a role can require a fresh
  WebAuthn step-up, and the verified factor is stamped into the short-lived certificate itself.
- **Ephemeral compute (Pathways)** has no equivalent in Teleport or the OSS alternatives.
- **Credential theft-lock** on machine identity, and **root/leaf federation**, are Teleport-tier
  features unusual at PathWarden's size.

## Where PathWarden is behind (and honest about it)

- **No database or desktop access.** If protocol-aware DB access is your primary need today, Teleport
  (or a DB-specific tool) is the better fit for now.
- **SAML interoperability is intentionally narrow.** Native SAML requires pinned signed metadata and
  solicited HTTP-POST responses; unsigned metadata and proprietary IdP lifecycle features are not
  accepted.
- **Delegated join is one method.** Kubernetes ServiceAccount JWT only; other secretless joins
  (AWS IAM, TPM, CI OIDC) are roadmap.
- **Access requests / JIT approval** are not implemented.

## Migrating

Use the [fresh-destination migration guide](../../get-started/migrate-from-teleport.md). Keep Teleport serving until the destination demonstrates the same required allows, denials, recovery and audit behavior for the chosen cohort. A legacy import report can help inventory role names, but may omit predicates and denies; it does not establish policy parity.

## A note on trust

PathWarden is early and, at v1.0, has not undergone an external security audit (see
[`threat-model.md`](../../identity-governance-and-security/security/threat-model.md) for the self-assessment and residual risks). The codebase is
built fail-closed, with deny-by-default RBAC, no `unsafe`, and no `unwrap`/`panic` in production paths.
Evaluate accordingly.
