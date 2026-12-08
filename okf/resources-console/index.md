# Resources Console

## Concepts (4)

- [[code-review-feedback-2026-06-30-13-34-22]] · Concept, resources, console, code, review, feedback, 2026
  The resources-console feature is well-structured and faithfully implements the spec: a shared pw-adminops core with two thin front doors, a dynamic node-token store with strong tests, and a complete...

- [[design]] · API Reference, resources, console, design, document, overview, architecture
  Introducing a nested group touches shared layout used by every page; mitigation is keeping child hrefs pointed at existing routes (minimal blast radius) and verifying active-state highlighting for...

- [[tasks]] · Documentation Page, resources, console, tasks, implementation, plan
  - [x] 8.5 adminops::federation::{minttoken,listremote,listtrusted,deleteremote,deletetrusted}; rewired both (webadmin keeps the online projection + enriched mint response); folded the duplicated...

- [[requirements]] · API Reference, resources, console, requirements, document, introduction
  WHEN operations are unified THEN existing externally-observable behavior (HTTP status codes, response shapes consumed by the SPA, CLI output) SHALL be preserved unless a deliberate convergence is...

