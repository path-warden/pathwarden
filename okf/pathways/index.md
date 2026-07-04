# Pathways

## Concepts (4)

- [[code-review-feedback-2026-06-25-11-20-17]] · API Reference, pathways, code, review, feedback, 2026, summary
  - The egress policy core (classify/domainmatches) is a pure function with a strong boundary test set — including the near-miss look-alike (evil-example.com vs example.com) and the...

- [[design]] · API Reference, pathways, design, document, overview, requirements, coverage
  Mirrors bins/relay/src/main.rs: fetch CA → join (token, role pathways-host) → spawn inventory heartbeat (Resource{kind:"pathwayshost", labels, spec:caps}) → open the outbound mTLS tunnel and...

- [[tasks]] · Concept, pathways, tasks, implementation, plan
  - [x] 8.2 Define Orchestrator struct (backends, store, rbac, locks, audit, registry, delegator, pool, hosts, policy, cluster, readinesstimeout) and PathwayPolicy resolution (most-permissive union of...

- [[requirements]] · Concept, pathways, requirements, document, introduction, scope, summary
  The central engineering goal is a generalized backend abstraction: one orchestration/lifecycle core that is backend-agnostic, plus thin, per-system adapters that encapsulate the specifics of each...

