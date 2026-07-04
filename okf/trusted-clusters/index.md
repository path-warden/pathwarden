# Trusted Clusters

## Concepts (4)

- [[code-review-feedback-2026-06-29-16-07-38]] · API Reference, trusted, clusters, code, review, feedback, 2026
  Method: five parallel domain reviewers (federation core, auth API, proxy, webadmin+SPA, server-bin/ CLIs/Helm), each with the project's hard constraints and the requirements' acceptance criteria.

- [[design]] · API Reference, trusted, clusters, design, document, root, leaf
  Reading the code revealed that the current CA is fully ephemeral regardless of PATHWARDENCRYPTIONKEY: CertAuthority::new() always calls generatetlsca / generatejwtca / generatesshca, and nothing...

- [[tasks]] · API Reference, trusted, clusters, tasks, implementation, plan, root
  Tasks are sequenced so the durable-storage + persistent-CA foundation (Requirement 14) lands first, then the pure/testable federation core, then the networked handshake and tunnel, then request-time...

- [[requirements]] · API Reference, trusted, clusters, requirements, document, introduction, glossary
  WHEN a root admin opens the console THEN the system SHALL provide a view listing remote clusters (leaves) with name, enabled state, tunnel status (online/offline), and last-seen time.

