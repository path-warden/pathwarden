<!-- doc: concept -->
# Federation

Federation connects a root cluster to one or more leaf clusters, so a caller admitted at the root can reach an application served in a leaf.

> [!NOTE]
> Federation is labelled Preview. Root-administers-leaf works and application traffic forwards, but the live administrative transport is still being completed, and this is not a qualified migration profile. [Capability status](../introduction/capability-status.md) records the current state.

## Root and leaf

The relationship is deliberately asymmetric. The root administers the leaf; the leaf does not administer the root, and leaves do not administer each other.

Each cluster keeps its own identity. Root and leaf are separately initialized, with distinct sealing keys, distinct administrator identities and durable storage of their own. They are not two halves of one cluster, and a leaf is not a replica.

Single sign-on stays leaf-local. A leaf authenticates its own users through its own connectors, so federation is about forwarding authorized access, not about centralizing authentication.

## How a connection crosses

Routing is carried in the certificate, in the same way application routing is. An extension names the target leaf cluster, so the root can decide where a connection belongs from the credential alone, without consulting the leaf first.

Relays stay cluster-scoped. A relay serves resources in its own cluster; it does not register across the boundary. The cross-cluster hop happens between root and leaf, not between a root and a leaf's relay.

## Joining a leaf to a root

A leaf joins using a token the root mints, and the two administrator roles must stay separate. The token command runs with the root administrator profile; the join command runs with the leaf administrator profile. Reusing a leaf identity as root administrator collapses the asymmetry the model depends on.

Trust in the root is established the same way trust in any cluster is established: by obtaining and fingerprinting the root's public authority material independently, before using the join token. The join response is not a source of the pin. Two authority files are involved and they do different jobs — one verifies the root's ordinary TLS endpoint, the other pins its recovery authority — so both are obtained and checked separately.

No root private material is ever copied to a leaf.

## Two administrative identities, not one

Because the root administers the leaf, an operator ends up holding two administrator profiles. Keeping them distinct is what makes the boundary real: a mistake made with the leaf profile cannot reach the root, and an incident in a leaf does not hand over root authority.

An empty relationship list before the first join is the expected state, not a symptom.

## What federation is not

It is not high availability. A leaf is not a standby for the root, and losing the root does not fail over to a leaf.

It is not a shared policy store. Each cluster holds its own roles, and a role in the root does not appear in a leaf.

It is not a trust shortcut. A leaf that has joined a root is still a separate trust domain with its own authority, and credentials from one are not credentials in the other.

## Where to go next

- [Federation](../zero-trust-access/federation.md) is the operator runbook with the exact procedure.
- [Certificates and trust](certificates-and-trust.md) covers the routing extension and trust establishment.
- [Architecture](architecture.md) covers the single-port ingress that both clusters present.
