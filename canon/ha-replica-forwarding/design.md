---
schema_version: 1
id: OKF-KPA951W2CJSJ
type: design
---

# Same-cluster replica forwarding

## Context

WP7 of the approved migration design `OKF-P6WZ25ET9J4Z` (D4), requirements `OKF-1Y83CWJ57YDJ` (REQ-004,005,007): clients may enter replica B when their destination relay has exactly one live connection, owned by A. Replicas share PostgreSQL authority, not sockets. DNS affinity, multiple connections from each relay and remote-cluster federation do not meet this requirement.

## User Need

The operator needs one advertised endpoint for the combined service. Choosing a different healthy ingress replica must not change which reviewed apps a user can reach or weaken a lock or recording obligation.

## Design

Use an explicit same-cluster, mutually authenticated replica channel with a distinct peer protocol and identity. An operator authorizes individual peer endpoints and identities. A user, relay, federated leaf, unlisted peer or merely shared cluster CA cannot authorize a peer hop. Fence the selected owner of the live relay connection; a database record alone is never a usable connection.

B authenticates the caller and authorizes forwarding for the exact requested destination. A verifies the original signed identity and enforces current target, role, lock and session authority before opening its local relay channel. Never accept caller-asserted roles or a peer's decoded identity in place of original evidence. Bind forwarded requests to their authenticated source, expiry and target. Bound the handshake and framing and allow at most one hop. A owns the physical channel. Revocation, peer loss and expiry terminate work; do not acknowledge remote teardown merely because a local socket closed.

## Constraints

Keep the default listener and standalone chart unchanged without explicit peer configuration. Do not advertise Helm HA until a two-replica PostgreSQL drill demonstrates access through B to the A-only relay, live lock and withdrawal, safe recording recovery, replica loss, and verifiable replay including the measured recovery/loss boundary. Issuer rollover and enrollment are separate gates.

**Two-pod Helm profile (WP7, D4).**

Opt in to exactly two separately named one-replica workloads with shared PostgreSQL, one TCP client Service, two dedicated peer Services, distinct retained state volumes, and separate operator-provisioned peer Secrets. A replacement must never mount the other replica's key. Keep standalone as the default. Per-replica Service addressing must survive pod IP changes; address resolution never substitutes for certificate verification and pinning.

Qualify in disposable Kubernetes: within 30 seconds of owner loss, the survivor must serve an authorized user and deny a revoked user. Within 30 seconds, export the interrupted recording on the survivor with its audit receipt and no lost, duplicated or reordered pre-crash committed bytes. Measure any difference from the client transcript separately. The replacement must become Ready with its original volume and peer identity within 120 seconds. These are lab acceptance thresholds, not service guarantees.

Until an approved recording producer is available to exercise the unchanged non-root chart, stage only the access, revocation, and replacement portion under an explicit qualification-only switch. Keep operator-facing `highAvailability` unsupported. Separate Docker recording evidence cannot close the Kubernetes recording gate.

**Approved recording producer.** Preserve Pathways design `OKF-Y9X8NDQN0XK3` and recording design `OKF-MRSGWVS9TB65` / requirements `OKF-GG8HGZYMT2FK`. Design approval is not runtime attestation.

Provision a **new disposable external Pathways host** and a real guest containing the release `pathway-agent`. Run the SSH workload inside that guest. Pod A terminates the guest's authenticated reverse recording channel and owns the durable recording writer; B runs the ordinary recovery worker. No pod gains OS-login privileges. This reuses an existing recording source rather than creating a new class of principal allowed to submit transcripts.

The important distinction is where the command runs and where the write commits. `services/ssh` captures plaintext output at the SSH handler; the guest's `ForwardingRecorder` sends it through its auxiliary channel. `register_guest_tunnel` in `services/proxy` authorizes the guest tunnel. `RecordingTerminator` in `bins/pathward-server/src/main.rs` then feeds A's policy/lease-backed recorder. Killing only the guest exercises tunnel disconnect, not writer recovery. Killing only an app relay produces no recording. A sibling SSH server with its own writer would test the sibling, not A.

**Provision and independently qualify the producer.**

1. Allocate a dedicated, disposable KVM-capable host outside the control pods. Build and pin the actual host, agent, server, guest kernel and minimal root filesystem to immutable versions/digests. Put the fixed workload in the guest image: emit numbered ASCII records containing a per-run nonce and sequence number, then hold the session open. Do not emit credentials or accept an operator-supplied shell fragment. Keep the guest off the public ingress; permit only the reviewed control/guest traffic. Do not mount Kubernetes, host, database, or signing credentials in it.
2. Provision the dedicated `pathways-host` service with its protected configuration, signed catalog, persistent ownership journal, and restricted KVM/TAP/cgroup access as specified in [the host deployment](../../deploy/README.md#qualified-pathways-deployment). Create new isolated enrollment authority; do not reuse a production token, volume or uncertain allocation. Pin the runtime identity and executable/configuration fingerprints using the existing inspection mechanism.
3. Keep production admission closed. Run the existing isolated qualification workflow for the exact candidate, including the required host/journal/guest checks. Preserve the receipts and outstanding allocation inventory. The independent operator/reviewer, not the WP7 script, verifies the matrix and authorizes/signs the resulting profile/record for the intended deployment. A successful guest boot, a catalog signature, or an isolation probe reporting `unqualified` is not this approval. If evidence cannot match the *actual* A/B configurations, stop: do not copy records between different digests or use development mode to avoid verification. This is a prerequisite project if the host has not already passed qualification.
4. For the WP7 namespace, the proposed chart inputs are references to protected, versioned admission materials, not private keys or arbitrary env overrides. Reuse the existing qualified remote-profile mount and loader conventions from `deploy/helm/pathwarden`; those values are **not** currently inputs to `pathwarden-cluster`. Use remote admission, require the authenticated tunnel, enable strict session recording on both replicas, and verify runtime admission before creating the guest. Bind host enrollment to this disposable cluster. The management/private signing keys stay outside the control pods. No mock backend, `--pathways-qualify` on serving replicas, SSH listener in a control pod, direct frame injection or database writes by the test.

**Crash experiment and evidence contract.**

| Step | Observation required for a pass |
|---|---|
| Establish the writer | Only A is serving. Through normal authenticated Pathway creation and scoped SSH issuance, start the workload and independently capture its stdout at the SSH client (no PTY transformations). Correlate one active recording with that guest, user, session ID and nonce. Verify a nonempty committed prefix through the authenticated recording stream, not guest logs. A recording-disabled or unauthorized session cannot count. |
| Join B during the session | Bring B to Ready while A still owns the writer. Read the same session via B's authenticated interface. Request a second numbered output burst and verify new committed bytes; this distinguishes a live writer from a stale `active` index. Up to a defined output barrier, quiesce the producer without closing SSH. Snapshot the ordered committed bytes from B before the fault; capture and drain the independent client stream through disconnect. Use sufficient output to exercise multiple durable chunks; do not assume each SSH write is a commit. |
| Remove A, not its storage | Use a disposable-cluster runtime fault that abruptly kills the actual server container, with A prevented from returning until checks finish. Record A's pod UID/container ID and evidence of termination, and B's UID before and after. Start the monotonic timer **before** requesting the fault. A graceful scale-down, clean SSH exit, or a third recovering writer is not this crash. No privileged probe or fault hook in the release pods. |
| Verify on B | Target B explicitly using verified TLS. Before the **same 30 s deadline**, observe the session marked `interrupted`, authenticate an authorized export, receive it in full, and retrieve a **new** export audit event for this session and reviewer. Record the prior audit cursor or baseline; a stream-view event or stale export must not satisfy the check. Require an independent unauthorized reviewer to be denied. Timeouts, status-only checks and unauthenticated storage reads are failures. |
| Compare bytes | For the controlled ASCII workload let `P` be the pre-fault committed output, `R` the recovered exported output events in order, and `C` the independently captured client output through disconnect. Require `P` to be a prefix of `R`, and `R` to be a prefix of `C` for this barrier-controlled drill. Compare exact bytes, not lengths alone. Record all three lengths/digests and `len(C) - len(R)`; any divergence, omission inside `P`, duplicate or reorder fails. If a run observes persisted output not delivered to the client, preserve and report that divergence separately; do not report a negative or invented loss. Zero observed tail is a measurement, not a buffering guarantee. |
| Finish | Retain sanitized evidence of run identity, deployed image/profile versions, owner/survivor identities, fault kind, monotonic timings, state transition, receipt identifier and byte comparisons. No SSH keys, cookies, credentials or raw session content in release artifacts. Also retain the existing shared-Service allow/deny (30 s) and replacement identity/volume (120 s) checks on the same profile. Delete the guest via authenticated lifecycle and obtain the exact Absent receipt before releasing host storage; quarantine uncertain state. |

Implementation should extend `deploy/scripts/tests/cluster-ha-install.py` rather than replace its independent access and replacement checks. Reuse the real recording/export protocol exercised by `test/wp7-recorded-server.py`, not its root container or fixture identity privileges. Separate the client transcript, authenticated committed snapshot, and survivor's audit response: a producer's self-reported success is none of those observations.

Allocate a host and independent qualification reviewer. Only a matching signed runtime can furnish Kubernetes recovery evidence. Review that evidence and the existing WP7 gates before chart promotion. This design makes no claims about node loss, PostgreSQL failover, session migration, or general multi-replica Pathways availability.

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

- OKF-1Y83CWJ57YDJ
- OKF-GG8HGZYMT2FK

