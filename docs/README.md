# PathWarden Documentation

The v1.0 documentation set. Every document here that makes a concrete claim about the software — a CLI
flag, a `PATHWARD_*` variable, or an auth API route — is guarded by an automated drift-check test, so
these pages stay honest as the code evolves.

| Document | What it covers |
|---|---|
| [Quickstart](./quickstart.md) | Get a cluster running and reach one resource — single binary or Helm. |
| [Admin guide](./admin-guide.md) | Server configuration, roles, join methods, SSO, recording, session controls. |
| [PathWarden vs Teleport](./pathwarden-vs-teleport.md) | Honest, verified capability comparison for teams evaluating a switch. |
| [Teleport competitive evaluation](./teleport-competitive-evaluation.md) | Source-grounded architecture, capability, security, resilience, and competitive-gap analysis of the current working tree. |
| [Migrating from Teleport](./migrating-from-teleport.md) | Import an existing Teleport RBAC config with `pathwardctl import`. |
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
