<!-- doc: reference -->
# Capability status

Every Pathwarden capability appears below with the state it is actually in, what backs that claim, and where it is documented. Nothing is listed as available because it is planned or partly built.

## What the labels mean

| Label | Meaning |
|---|---|
| Available | Usable in production, with tests or recorded qualification evidence behind it. |
| Qualified offline | Verified against recorded fixtures or an offline acceptance run, not against a live third-party service. |
| Preview | Usable, with a documented limitation that stops it from being production-ready for every case. |
| Not available | Not implemented. Either on the roadmap or deliberately out of scope. |

A label describes the state of the implementation. It does not promise that the capability fits your environment, which is what an evaluation is for.

## Access

| Capability | Status | Evidence | Documentation |
|---|---|---|---|
| SSH access with short-lived certificates | Available | [`services/ssh`](../../services/ssh/) | [Log in](../user-guides/log-in.md) |
| Kubernetes API access | Available | [`services/kube`](../../services/kube/) | [Log in](../user-guides/log-in.md) |
| HTTP and TCP application access | Available | [`services/app`](../../services/app/) | [Zero Trust Access](../zero-trust-access/index.md) |
| Ephemeral compute (Pathways) | Available | [`crates/pathways`](../../crates/pathways/) | [Zero Trust Access](../zero-trust-access/index.md) |
| Protocol-aware database access | Not available | — | [Databases](../zero-trust-access/enroll-resources/databases.md) |
| Remote desktop access | Not available | — | [Desktop access](../reference/desktop-access.md) |

## Identity and policy

| Capability | Status | Evidence | Documentation |
|---|---|---|---|
| Short-lived certificates as the credential | Available | [`crates/ca`](../../crates/ca/) | [How it works](how-it-works.md) |
| Role-based access control, deny by default | Available | [`crates/rbac`](../../crates/rbac/) | [Roles](../zero-trust-access/access-controls/rbac.md) |
| Locks with live session teardown | Available | [`crates/locks`](../../crates/locks/) | [Access controls](../zero-trust-access/access-controls/index.md) |
| Multi-factor authentication with WebAuthn | Available | [`crates/webauthn`](../../crates/webauthn/) | [Access controls](../zero-trust-access/access-controls/index.md) |
| Per-session multi-factor stamped into the certificate | Available | [`crates/webauthn`](../../crates/webauthn/) | [Access controls](../zero-trust-access/access-controls/index.md) |
| Approval workflows for just-in-time elevation | Not available | — | [Capability comparison](../reference/teleport-compatibility/capability-comparison.md) |
| Certificate authority keys in an HSM or KMS | Not available | — | [Threat model](../identity-governance-and-security/security/threat-model.md) |

## Single sign-on

| Capability | Status | Evidence | Documentation |
|---|---|---|---|
| OIDC connectors | Available | [`crates/sso`](../../crates/sso/) | [Single sign-on](../zero-trust-access/sso/index.md) |
| SAML connectors with pinned signed metadata | Available | [`crates/sso`](../../crates/sso/) | [SAML and OIDC providers](../zero-trust-access/sso/saml.md) |
| Okta workforce operations | Qualified offline | [Okta offline acceptance](../reference/evidence/okta-offline-acceptance.md) | [Okta](../zero-trust-access/sso/okta.md) |
| Okta solicited SAML | Qualified offline | [Okta SAML qualification](../reference/evidence/okta-saml-qualification.md) | [Okta SAML worksheet](../zero-trust-access/sso/okta-saml.md) |

## Workloads and machines

| Capability | Status | Evidence | Documentation |
|---|---|---|---|
| Bounded machine identities with theft-lock | Available | [`crates/identity`](../../crates/identity/) | [Workload Identity](../workload-identity/index.md) |
| Native workload issuer, X.509 and JWT credentials | Available | [Workload issuer qualification](../../test/native-workload-issuer/evidence.md) | [Workload Identity](../workload-identity/index.md) |
| Kubernetes ServiceAccount join | Available | [`crates/join`](../../crates/join/) | [Kubernetes ServiceAccount join](../workload-identity/kubernetes-serviceaccount-join.md) |
| Secretless join by other methods, such as AWS IAM | Not available | — | [Platform boundaries](../reference/teleport-compatibility/platform-boundaries.md) |

## Operations and audit

| Capability | Status | Evidence | Documentation |
|---|---|---|---|
| Durable, searchable audit log | Available | [`crates/audit`](../../crates/audit/) | [Zero Trust Access](../zero-trust-access/index.md) |
| Session recording and playback | Available | [`crates/recording`](../../crates/recording/) | [Recording history](../reference/teleport-compatibility/recording-history.md) |
| Web administration console | Available | [`services/webadmin`](../../services/webadmin/) | [Server configuration](../installation/configuration/server.md) |
| Multi-cluster federation, root and leaf | Preview | [`crates/federation`](../../crates/federation/) | [Federation](../zero-trust-access/federation.md) |
| High availability across multiple instances | Preview | [Two-pod qualification](../installation/operations/availability.md) | [Availability](../installation/operations/availability.md) |
| Signed agent auto-upgrade | Preview | [`crates/upgrade`](../../crates/upgrade/) | [Versioning and skew](../reference/versioning-and-skew.md) |

## Two absences worth reading in full

**Protocol-aware database access** is labelled Not available because no database session can be carried end to end: every connection offering the database proxy protocol is rejected and dropped. A good deal of machinery does exist, though — a validated and audited resource definition model, an administrative surface, a fail-closed admission sequence, a PostgreSQL v3 frame parser and a per-session credential issuer. None of it is reachable by a caller. [Databases](../zero-trust-access/enroll-resources/databases.md) records exactly what is built and what is not, so an evaluation is not misled in either direction.

**Remote desktop access** does not exist at all: no protocol code, no client, no relay support. The repository's `bins/pathward-desktop` directory is **not** a remote desktop client; it is an unshipped graphical wrapper around the ordinary client's login and approval flows. [Desktop access](../reference/desktop-access.md) states both facts.

## Reading the Preview rows

Three capabilities are labeled Preview, and the limitation matters in each case:

- **Federation** administers leaf clusters from a root, but the live administrative transport is still being completed.
- **High availability** has been qualified for new application traffic after the loss of a pod. It does not cover node loss, uninterrupted existing streams, or production high availability.
- **Agent auto-upgrade** ships the signing and version machinery; the apply loop on the host is still being completed.

## No external security audit

At this stage Pathwarden has not had an external security audit. The [threat model](../identity-governance-and-security/security/threat-model.md) records the self-assessment, the trust boundaries and the residual risks. Weigh that alongside the table above.
