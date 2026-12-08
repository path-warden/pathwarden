# Admin Web Ui

## Concepts (6)

- [[remaining-work]] · Concept, admin, web, remaining, work, authentication, login
  This document is a centralized, code-grounded audit of everything in the admin-web-ui feature that is still incomplete: unbuilt phases, stubs, placeholders, hardcoded values, and logic that the...

- [[remaining-work-tasks]] · Concept, admin, web, remaining, work, tasks, task
  per-backend Pathway counts, relay/host churn, provisioning latency histogram); extend MetricsSnapshot and to_prometheus, with tests - [ ] 13.2 Surface the new series in the dashboard

- [[code-review-feedback-2026-06-26-06-52-27]] · API Reference, admin, web, code, review, feedback, 2026
  The admin-web-ui implementation is large, cohesive, and well-tested, with the high-risk pieces (dynamic RBAC store, runtime config handle, proxy ingress bridge) cleanly isolated and flag-gated.

- [[design]] · API Reference, admin, web, design, document, overview, goals
  It surfaces live cluster state (relays, host agents, Pathways VMs, SSO connectors), lets admins view/create/edit permissions (roles) and users/groups, exposes auth/proxy configuration for inspection...

- [[tasks]] · API Reference, admin, web, tasks, implementation, plan
  - References: Requirement 15.2, 16.1 - [x] 1.1 Write failing config test asserting the flag parses and defaults to false - [x] 1.2 Add the field and a ProxyConfig::adminuienabled accessor; clippy...

- [[requirements]] · Concept, admin, web, requirements, document, introduction, scope
  It surfaces live cluster state (connected relays, host agents, Pathways VMs, SSO connectors), lets administrators view and manage permissions (roles) and users/groups, exposes the auth/proxy service...

