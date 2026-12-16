<!-- doc: landing -->
# Core Concepts

The ideas the guides rely on. These pages explain how Pathwarden works and why; they contain no procedures. Where they touch on the implementation, the [architecture guide](../../ARCHITECTURE.md) is the authoritative source.

- [Architecture](architecture.md) — the control plane and data plane, the single ALPN-routed port, and the reverse tunnel.
- [Identities](identities.md) — users, bots, relays and connectors, and the three-hop chain that gives a workload a credential.
- [Certificates and trust](certificates-and-trust.md) — the credential classes, what the certificate carries, key sealing, and how trust is established.
- [Roles and labels](roles-and-labels.md) — deny-by-default evaluation, deny precedence, selectors and traits.
- [Joining](joining.md) — how an actor obtains its first certificate, including the secretless Kubernetes path.
- [Sessions and revocation](sessions-and-revocation.md) — why expiry and revocation differ, and what a lock proves.
- [Pathways](pathways.md) — ephemeral virtualized targets created on demand.
- [Federation](federation.md) — a root cluster administering leaf clusters.
- [Glossary](glossary.md) — definitions for the terms used as section and page titles.
