# PathWarden Documentation

Start with the installation or migration guide below. For a deployment decision, use the release boundaries and evidence for your workload, not just the presence of a CLI command.

| Document | What it covers |
|---|---|
| [Install from scratch](./quickstart.md) | Install the standalone control plane, verify trust, enroll an app relay and check access. No Teleport deployment or IdP is required. |
| [Install a TCP connector](../deploy/helm/pathwarden-connector/README.md) | Connect selected consumer pods to multiple relay-hosted applications, or use a loopback-only sidecar. |
| [Issue a workload identity](./admin-guide.md#native-workload-issuer-migration) | Enroll a Kubernetes workload, authorize a direct mTLS or JWT request, and verify a denial before cutover. Separate from connector TCP forwarding. |
| [Install with Okta SAML](./wp9-fresh-install.md) | Add a new named SAML registration, verify recovery and test an allowed app and a denied app with the same identity. |
| [Admin guide](./admin-guide.md) | Server configuration, roles, join methods, SSO, recording, session controls. |
| [PathWarden vs Teleport](./pathwarden-vs-teleport.md) | Honest, verified capability comparison for teams evaluating a switch. |
| [Teleport competitive evaluation](./teleport-competitive-evaluation.md) | Source-grounded architecture, capability, security, resilience, and competitive-gap analysis of the current working tree. |
| [Migrate from Teleport](./migrating-from-teleport.md) | Inventory a cohort, configure a separate destination, prove its policy, cut over and reverse. The legacy importer is optional inventory tooling. |
| [Migration release boundaries](./wp9-release.md) | Supported authoring profiles, excluded workloads, go/no-go checks and source retention. |
| [Availability and restore](./wp7-availability.md) | What pod-loss testing proves, what it does not, and where to find the standalone restore procedure. |
| [SAML and SSO](./saml.md) | Configure native OIDC, Okta OIDC, GitHub OAuth and SAML login. |
| [SSO provider parity with Teleport](./teleport-sso-provider-parity.md) | Provider coverage, authorization differences, Okta workforce operations, qualification limits and migration priorities. |
| [Cross-provider SSO implementation plan](../specs/cross-provider-sso-parity/tasks.md) | Sequenced parity work, migration and rollback, per-provider qualification and separate workforce/issuer releases. |
| [Threat model](./threat-model.md) | Assets, trust boundaries, mitigations, and residual risks (v1.0 self-assessment). |
| [Load & soak validation](./load-soak.md) | The load/soak harness, its measurement matrix and thresholds, and how to run it against Postgres-HA. |
| [Versioning & upgrade policy](./versioning.md) | What MAJOR/MINOR/PATCH mean per surface, the supported skew, and how the auto-upgrade path enforces it. |

## Deeper references

- [`../ARCHITECTURE.md`](../ARCHITECTURE.md) — system design, component catalog, and key flows.
- [`../README.md`](../README.md) — project overview and why PathWarden exists.
- Component `DESIGN.md` files — per-crate/service implementation detail.
