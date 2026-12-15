---
schema_version: 1
id: OKF-8N89ZZ9ZMDV9
type: design
---

# SSO and Client Resilience Design

## Context

The current binaries own orchestration that belongs in reusable modules. `bins/connector` schedules bot renewal, application credential issuance, and listener tasks directly. `bins/relay` performs one-time bootstrap before handing each tunnel to `pw_tunnel::run_reconnecting`. The OIDC implementation splits HTTP, verification, connector construction, and callback orchestration between `pw_sso` and `pw_webadmin`, while a second opaque connector representation is stored by `pw_adminops` but never activated by the login runtime.

## User Need

Operators need relay and connector processes to recover safely from an ordinary Pathwarden server restart without manual restarts, while permanent identity failures remain terminal. Administrators need standards-based SSO that is fail-closed, diagnosable, auditable, and interoperable with Okta OIDC, GitHub OAuth, SAML providers, and provider-delegated MFA.

## Design

This design places policy-heavy state machines behind three deep module interfaces:

1. `pw_connector::CredentialSupervisor` owns connector credential lifecycle.
2. `pw_tunnel::RelaySupervisor` owns relay identity, topology, and tunnel lifecycle.
3. `pw_sso::ProviderRegistry` owns connector validation, activation, protocol dispatch, and authentication outcomes.

The binaries remain adapters: parse process configuration, construct dependencies, start one supervisor, expose health, and translate terminal outcomes into exit status. Tests exercise the same interfaces as production callers.

## Constraints

- Preserve the connector generation-lock and server-side relay-pruning invariants in governing Canon.
- Preserve immutable ConfigMap rollout for relay configuration; DNS refresh is not configuration reload.
- Keep join tokens and SSO secrets outside secret-free configuration, view, audit, metric, and diagnostic projections.
- Do not replay application streams interrupted by server failure.
- Use explicit claim, team, or attribute mappings to existing roles; no raw-provider-value fallback.
- Keep binaries thin and place lifecycle policy in shared deep modules.
- Use no compatibility aliases for replaced connector resources, callback routes, or role-mapping behavior.
- Treat proprietary Duo APIs and Okta workforce synchronization as out of scope.

## Rationale

TODO

## Alternatives

TODO

## Accessibility

TODO

## Style Guidance

TODO

## Open Questions

TODO

## Related Requirements

- OKF-KH91573Y4CQB
- OKF-PTQZ2GNGT7Y7
- OKF-Q0G2YJMGWPPW
- OKF-WRJ7BBR19ECH

