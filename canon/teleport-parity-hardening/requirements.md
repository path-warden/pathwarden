---
schema_version: 1
id: OKF-PTQZ2GNGT7Y7
type: requirement
---

# Requirements Document

## Problem

A comparative analysis of pathwarden against Teleport (`specs/security-and-scale-hardening/teleport-parity-analysis.md`,
2026-07-06) confirmed that pathwarden is a faithful reduced-scope reimplementation of Teleport's
access-proxy model, but surfaced a small set of **security-material** and **housekeeping** gaps that are
defects rather than deliberate scope reductions. The prior `security-and-scale-hardening` spec explicitly
deferred these as "a separate roadmap" and listed them under Out of Scope. This spec is that roadmap,
narrowed to the items the analysis classifies as genuine gaps worth closing for parity.

Five findings are in scope:

1. **Generation counter + theft-lock** on renewable/bot certificates (the analysis's single highest-impact
   gap; surfaced independently in both the cert-issuance and connector analyses).
2. **Dead-tunnel pruning** in the relay pool (a real bug: crashed relays remain selectable in production).
3. **OID arc collision** — pathwarden's custom certificate extensions squat the `1.3.9999.1.x` arc to which
   Teleport already assigns different meanings.
4. **Ephemeral-CA-key-when-unset** — a missing seal key silently produces an ephemeral key, which is a
   production foot-gun.
5. **Reverse-tunnel SSH role inversion** — pathwarden's inner SSH roles are inverted vs Teleport (relay is
   the SSH server, proxy is the SSH client, inner auth `none`). This is a firm requirement to match
   Teleport: the relay/agent SHALL be the SSH client and the cluster proxy SHALL be the SSH server, with
   the inner SSH layer authenticated. (Note: the transport-level firewall-traversal property is already
   satisfied today — relays dial strictly outbound — so this item is scoped to the SSH role/authentication
   inversion, not the network direction, which does not change.)

### Priority tiers

- **Must-have (P0):** Requirement 1 (generation counter + theft-lock) and Requirement 2 (dead-tunnel
  pruning) — the two findings with direct security/availability impact.
- **Should-have (P1):** Requirement 4 (fail-closed CA seal key), a small change that removes a silent
  prod foot-gun; and Requirement 5 (reverse-tunnel SSH inversion), a firm architectural-parity requirement.
- **Nice-to-have (P2):** Requirement 3 (OID arc) — harmless while certs never cross systems, but worth
  fixing to keep certificates unambiguously interpretable and to stop squatting another vendor's arc.

### Out of scope (deliberately deferred)

The remaining "security-material" and "breadth" items from the analysis are **not** in this spec and remain
a later roadmap: cert-embedded per-session MFA / device trust; coordinated (phased) CA rotation with
key retirement; in-cert impersonator attribution; delegated/attestation join methods; HSM/KMS CA keys;
connection resumption, proxy peering, and the inventory control stream; SPIFFE/workload identity;
dedicated DB/IdP/OpenSSH-host CA classes; identity-complete SSH certs; and per-role TTL. These are
recognized as valuable but are larger efforts with their own risk profiles.

## Requirements

### Requirement 1 — Renewable/bot certificate generation counter and theft-lock (P0)

#### User Story: As a cluster operator, I want every renewable and bot certificate to carry a monotonic generation counter that the server compare-and-swaps on each renewal, so that a stolen or cloned credential renewed from a second location is detected and the affected bot is locked automatically — rather than a captured cert being renewable indefinitely and undetected until expiry or a manual lock.

#### Acceptance Criteria

[REQ-001] WHEN a renewable or bot certificate is issued THEN the system SHALL embed a monotonic generation counter value in the certificate identity.
[REQ-002] WHEN a bot's first credential is issued at join time THEN the system SHALL establish an initial stored generation and a durable bot-instance identity, and SHALL bind subsequent renewals to that identity.
[REQ-003] WHEN a renewable/bot certificate is presented for renewal THEN the system SHALL compare the certificate's embedded generation against the server-stored generation for that bot identity, and SHALL reject the renewal if the presented generation is not equal to the stored value.
[REQ-004] WHEN a renewal is accepted THEN the system SHALL atomically compare-and-swap the stored generation to the next value and issue the renewed certificate carrying that incremented generation, such that two concurrent renewals presenting the same generation result in at most one success.
[REQ-005] WHEN a generation mismatch is detected on renewal (a certificate renewed from a stale or cloned generation) THEN the system SHALL create a lock targeting the affected bot identity that fails closed for that identity's subsequent access and renewals, AND SHALL emit a durable audit event recording the suspected credential theft, including the bot identity and the observed vs expected generation.
[REQ-006] IF the stored generation for a bot identity cannot be read or written during a renewal THEN the system SHALL fail closed and deny the renewal rather than issue a certificate.
[REQ-007] WHEN a non-renewable certificate is issued (for example a standard user certificate or an impersonated certificate) THEN the system SHALL NOT require, embed, or increment a generation counter for it.
[REQ-008] WHEN the bot allow-list check (`permitted_roles`) already denies a renewal THEN the generation logic SHALL NOT weaken that check; both gates SHALL apply and either failing SHALL deny the renewal.

### Requirement 2 — Dead relay tunnels must be pruned from the routable pool (P0)

#### User Story: As an operator, I want a crashed or disconnected relay to be removed from the routable pool promptly, so that a user connection is never routed to a dead relay and left to fail at dial time.

#### Acceptance Criteria

[REQ-009] WHEN a relay's tunnel connection closes or its underlying transport fails THEN the system SHALL remove that relay's entry from the routable pool so it can no longer be selected, on the real production registration path (not only in tests or the Pathways path).
[REQ-010] WHEN target-aware selection (`relay_for_target`) runs THEN it SHALL return only relays whose tunnel is currently live for the requested target.
[REQ-011] WHEN a relay entry has not been confirmed live within a bounded staleness window THEN the system SHALL exclude it from selection AND evict it from the pool.
[REQ-012] WHEN selection dials a chosen relay and the tunnel is found dead at that moment THEN the system SHALL evict that entry and SHALL either select another live relay advertising the same target or return a clear "no live relay for target" error, without hanging on the dead handle.
[REQ-013] WHEN a previously pruned relay reconnects and re-registers THEN the system SHALL restore it as a live, selectable entry with its advertised targets.
[REQ-014] WHEN a relay entry is evicted THEN the system SHALL release the associated tunnel/transport resources so evicted relays do not leak connections or memory.

### Requirement 3 — Custom certificate extensions must use a non-colliding OID arc (P2)

#### User Story: As a maintainer, I want pathwarden's custom certificate extensions to live on a private enterprise arc that does not collide with Teleport's assigned meanings, so certificates are unambiguously interpretable and pathwarden does not squat another vendor's Private Enterprise Number.

#### Acceptance Criteria

[REQ-015] WHEN pathwarden encodes custom identity extensions (roles, traits, pinned-IP, bot, renewable, route, and the new generation counter) THEN it SHALL use a distinct private OID arc that does not overlap with the `1.3.9999.x` meanings Teleport assigns.
[REQ-016] WHEN a certificate is issued under the new arc and later parsed THEN the round-trip of every identity extension SHALL succeed and yield the original values.
[REQ-017] WHEN identity extensions are defined THEN the OID arc and every extension OID SHALL be declared in exactly one place and referenced by all encode and decode sites (a single source of truth), so encoder and decoder cannot drift.
[REQ-018] WHEN identity extensions are decoded THEN the system SHALL accept certificates issued under the previous arc for the duration of a defined grace window not shorter than the maximum certificate TTL, so an in-place cutover does not break unexpired in-flight certificates.
[REQ-019] WHEN the grace window has elapsed THEN the system MAY drop old-arc decoding, and the removal SHALL be a single documented change at the single source of truth.

### Requirement 4 — CA seal key must fail closed instead of defaulting to an ephemeral key (P1)

#### User Story: As a security engineer, I want the CA to refuse to start with an ephemeral seal key in production, so CA private-key material is never sealed under a key that vanishes on restart — which would silently render the persisted CA undecryptable (or unprotected) after any restart.

#### Acceptance Criteria

[REQ-020] WHEN the CA seal-key source (`PATHWARD_ENCRYPTION_KEY`) is unset AND no explicit insecure/development opt-in is configured THEN the system SHALL fail closed at startup with a clear error, rather than generate an ephemeral key.
[REQ-021] WHEN an explicit development/insecure opt-in is configured AND the seal-key source is unset THEN the system MAY use an ephemeral key AND SHALL emit a prominent startup warning stating that CA material is not durably protected and will not survive a restart.
[REQ-022] WHEN the seal key changes such that previously sealed CA material can no longer be decrypted THEN the system SHALL continue to fail closed rather than silently regenerate or overwrite the CA.
[REQ-023] WHEN determining production-vs-development behavior THEN the system SHALL derive it from explicit configuration only, such that the default (no opt-in, no key) is the safe fail-closed path.
[REQ-024] WHEN the system fails closed for a missing seal key THEN the error message SHALL name the missing configuration and the opt-in that would permit insecure operation, so the failure is actionable.

### Requirement 5 — Reverse-tunnel inner SSH roles must match Teleport, with an authenticated inner layer (P1, firm)

#### User Story: As a security architect, I want the reverse tunnel's inner SSH roles to match Teleport — the relay/agent is the SSH **client** and the cluster proxy is the SSH **server** — with the inner SSH layer authenticated, so the topology is Teleport-faithful and the cluster cryptographically authenticates the agent at the SSH layer rather than relying solely on the outer mTLS handshake.

#### Scope note: The relay already establishes the tunnel with a strictly **outbound** connection, so the firewall-traversal property (no inbound port on the relay) already holds and SHALL be preserved unchanged. This requirement inverts only the inner SSH client/server roles and the inner authentication — not the network direction. The connector is explicitly out of scope: it runs no reverse SSH tunnel (it is an outbound credential agent plus local forwarder) and requires no change.

#### Acceptance Criteria

[REQ-025] WHEN a relay establishes its reverse tunnel THEN the relay SHALL act as the inner SSH client and the cluster proxy SHALL act as the inner SSH server, layered over the relay's existing outbound mTLS connection.
[REQ-026] WHEN the proxy needs to deliver a user or connector request to a relay THEN the proxy (as SSH server) SHALL open a channel toward the relay (as SSH client) and SHALL write the per-request routing/cert header on that channel, preserving the existing per-channel verify-and-bridge behavior.
[REQ-027] WHEN the inner SSH transport is established THEN the cluster proxy SHALL authenticate the relay at the SSH layer (the relay presenting an SSH key or certificate identity) and SHALL reject a relay that fails inner-SSH authentication, so inner SSH auth is no longer `none`.
[REQ-028] WHEN the outer mTLS handshake has already authenticated the relay THEN the relay's inner SSH-layer identity SHALL correspond to that same mTLS/cluster identity, so the two authentication layers cannot assert different identities for the same tunnel.
[REQ-029] WHEN the roles are inverted THEN every existing tunnel behavior SHALL be preserved: target-aware pool registration and selection (Requirement 2), per-channel cert-header verification and bridging, the raw-channel path for in-VM SSH and host-agent RPC, and reconnect-with-backoff.
[REQ-030] WHEN the inversion is complete THEN the relay's outbound connection SHALL remain the only network-initiated connection, and the change SHALL NOT introduce any requirement for the cluster to open an inbound connection to the relay (no inbound port on the relay side).
[REQ-031] WHEN a relay tunnel closes under the inverted roles THEN the dead-tunnel eviction and pruning behavior of Requirement 2 SHALL apply identically.
[REQ-032] WHEN the federation leaf tunnel and the Pathways host-agent tunnel share the same tunnel mechanism THEN they SHALL adopt the inverted roles consistently, with no mixed client/server orientation across tunnel kinds.

## Success Metrics

TODO

## Risks

TODO

## Assumptions

TODO

