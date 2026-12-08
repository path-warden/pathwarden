# Pathwarden Rust Port

## Concepts (4)

- [[design]] · Concept, pathwarden, rust, port, design, document, pathward
  custom OIDs, rotation dual-trust, TTL caps), rbac (deny precedence, trait interpolation, default roles), join (ordered checks, single-use atomicity, restart restore, rate-limit window), identity...

- [[tasks]] · Concept, pathwarden, rust, port, tasks, implementation, plan
  References: Requirement 11, 13, 14, 16 - [x] 21.3 Security rationales encoded as unit tests across crates (TTL silent cap, RPID port-strip, login-token consume-on-read, sign-count replay, two-step...

- [[architecture]] · README, pathwarden, rust, port, architecture, rationale, breakdown
  Known limitations carried over (from SECURITY.md): WebAuthn attestation not verified; SSH/Kube not browser-accessible (HTTP apps only); SCIM bearer token is long-lived (store in a secret manager);...

- [[requirements]] · Concept, pathwarden, rust, port, requirements, document, pathward
  User Story: As a cluster operator, I want all external traffic to enter through one TLS port demultiplexed by ALPN, so that I open exactly one inbound firewall rule and never expose the auth service...

