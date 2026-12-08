---
schema_version: 1
id: OKF-765QEJJMF2T2
type: requirement
---

# Immediate Security and Resilience Hardening Requirements

## Problem

The [Pathwarden–Teleport evaluation](../../docs/teleport-competitive-evaluation.md) found that existing security primitives do not consistently enforce their intended guarantees on executable request paths. An isolated loopback test reproduced unauthenticated web-session creation with administrator authority. Other findings are source-grounded rather than runtime reproductions: spoofable direct-Auth identity assertions, credential-scope amplification, incorrect SSH OS identity, incomplete app assertions/upstream TLS, incomplete federated authorization, stale policy after watch interruption, misleading service success/readiness, and unsafe Pathways lifecycle/isolation claims.

The immediate enhancement is to make the existing access product safe to expose and truthful under failure. More protocols, clients, and integrations cannot compensate for these defects. This specification turns the evaluation's P0 gates and their security-integrity dependencies into measurable requirements. It does not claim those requirements are implemented or verified.

### Authority and approval boundary

The user approved these requirements and their authority resolutions in this conversation. Project this approved workflow document into Canon and pass the authority gate before design. The user also explicitly requested design and tasks documents together: both remain review drafts, and the tasks are conditional on approval of the design. Neither that request nor requirements approval authorizes implementation of an unapproved design.

Local `REQ-xxx` identifiers below belong to this requirements document; references to other documents always name their artifact ID or linked document. Existing Canon remains binding except for the exact precedence and narrow amendments approved in **Approved authority resolutions**. No entire artifact is replaced. Preserve these relationships during projection and retrieve the resulting governing artifact before design.

### Scope and priority

**P0 — release blockers for currently exposed access surfaces:** Auth/session trust and containment; credential non-amplification; SSH principals and OS identity; app assertions and upstream transport; federation verification and leaf-local authorization; policy/watch/lock consistency; supervised failures; credential expiry and readiness; durable security events; production Pathways isolation and lifecycle.

**P1 — same hardening programme, not catalogue expansion:** WebAuthn ceremony/replay, join identity binding, account revocation, CA rotation retirement, and recorder failure recovery. These remain release gates for any enabled feature that depends on them. Their priority does not permit knowingly unsafe MFA, joins, rotation, or recording to remain advertised as secure.

Pathways requirements apply to each backend's advertised capabilities, with Firecracker as the existing reference backend. Mock support remains necessary for deterministic tests. Rejecting unsupported capabilities is containment, not completion of an existing requirement to implement them. Production Pathways qualification includes a real reference-backend deployment; a feature flag or mock-only run cannot close that workstream.

### Out of scope

- Database/desktop engines, broad cloud join methods, general reverse-tunneled SSH node expansion, JIT/access requests, device trust, and new client/IaC products.
- New Kubernetes resource-policy features, full SAML/SCIM protocol conformance, new identity providers, and provider-specific synchronization. Existing paths still participate in session authorization and revocation requirements.
- A complete updater, backup/restore product, HSM/KMS integration, or performance/uptime claims.
- Transparent replay of interrupted application streams, compatibility aliases for removed unsafe paths, or a second authentication/policy framework beside existing modules.
- Changes to approved connector retry counts/delays or immutable external-relay configuration rollout semantics.

### Security and failure model

Untrusted callers include unauthenticated clients, ordinary authenticated users, copied public certificates without their private keys, scoped/expired/non-renewable identities, clients supplying reserved headers, and a compromised guest attempting to cross its owner/runtime boundary. A federation peer is authenticated independently from the end-user identity it forwards; authenticated transport alone does not grant the forwarded user unrestricted leaf access.

Failure coverage includes backend errors, stalled/lost/duplicated watch notifications, replica disagreement, process failure at persistence boundaries, lost responses, credential expiry during outage, hypervisor/host-agent loss, audit/recording storage failure, and CA rotation interrupted by a restart. A hostile control-plane administrator, stolen CA signing key, or compromised hypervisor host is not made harmless by these requirements; containment and recovery documentation describes those remaining trust boundaries.

Safety takes precedence over availability when authentication, authorization freshness, required audit durability, or isolation cannot be established. Readiness is distinct from process liveness. A successful reconnect means an authenticated tunnel or a new connection works again, not that an interrupted byte stream was replayed.

## Requirements

### Auth boundary, sessions, and credential authority — P0

- [REQ-001] WHEN an authenticated or privileged Auth operation is invoked through any reachable listener THEN Pathwarden MUST authorize it using an identity bound to verified private-key possession or a cryptographically authenticated assertion from the designated trusted proxy.
- [REQ-002] WHEN a web session is created or renewed THEN Pathwarden MUST derive its subject, roles, traits, authentication/MFA context, connector identity, and lifetime from a completed authorized authentication flow and current server policy rather than caller-asserted authority.
- [REQ-003] WHEN a caller reads, lists, renews, or revokes web sessions THEN Pathwarden MUST restrict the operation to the caller's authorized subject and administrative scope.
- [REQ-004] WHEN the remediation is activated for a deployment that could have accepted the unauthenticated session-mint path THEN Pathwarden MUST invalidate all pre-remediation web sessions before accepting protected traffic.
- [REQ-005] WHEN an authenticated identity requests a derived credential THEN Pathwarden MUST constrain the result to that identity's verified resource, cluster, role, trait, MFA, and delegation authority under current server policy.
- [REQ-006] WHEN credential issuance uses a non-renewable or lifetime-bounded delegated identity THEN Pathwarden MUST preserve its non-renewability and absolute authority expiry regardless of the caller's operation name or `renew` value.
- [REQ-007] WHEN an SSH user or host certificate is issued THEN Pathwarden MUST authorize every requested principal against the permitted login/target or enrolled host identity respectively.

### SSH process isolation and application transport — P0

- [REQ-008] WHEN SSH launches an authorized exec, shell, PTY, or supported subsystem THEN the process MUST run with the resolved target account's UID, primary/supplementary groups, home, and authorized shell/environment on both ordinary SSH and Pathways guest paths.
- [REQ-009] WHEN target-account resolution or any required privilege transition fails THEN SSH MUST reject the operation before executing user-controlled code.
- [REQ-010] WHEN an authenticated HTTP application request reaches its upstream THEN Pathwarden MUST supply a nonempty cluster-signed assertion bound to the verified user, target app/audience, session, and effective credential lifetime.
- [REQ-011] WHEN the app relay constructs upstream identity or forwarding headers THEN Pathwarden MUST replace all client-supplied reserved-header values with trusted values under the existing branded-header contract.
- [REQ-012] WHEN an application upstream uses an `https://` URL THEN Pathwarden MUST establish certificate-chain- and hostname-verified TLS without plaintext or insecure-verification fallback.
- [REQ-013] WHEN an application request uses framing, streaming, or an upgrade feature THEN Pathwarden MUST either handle it according to the declared protocol support contract or reject it before ambiguous/partial forwarding.

### Federation containment — P0

- [REQ-014] WHEN a leaf receives a forwarded user certificate THEN it MUST verify the certificate's signature, chain, validity, intended cluster/resource, and identity constraints against its currently authorized root-user trust set before accepting the payload identity.
- [REQ-015] WHEN a federated request targets a supported leaf resource THEN the leaf MUST apply its local trust mapping, target policy, required roles/MFA, locks, limits, expiry, and audit admission independently of root-side admission.
- [REQ-016] WHEN federation receives an unsupported or inconsistent route, ALPN, or resource-kind combination THEN it MUST reject the request before opening a target connection.

### Backend watches, authorization freshness, and revocation — P0

- [REQ-017] WHEN a backend watcher loses events, overflows, disconnects, or cannot establish continuity THEN it MUST expose a loss-of-continuity condition to every affected consumer rather than silently resume an apparently complete stream.
- [REQ-018] WHEN a consumer starts or recovers its watch THEN it MUST restore a consistent authoritative view without a subscription/snapshot race before using that view for security decisions.
- [REQ-019] WHEN a backend mutation commits but notification delivery is uncertain THEN Pathwarden MUST preserve an unambiguous mutation outcome and a recoverable change identity without inventing changes for rows that were not mutated.
- [REQ-020] WHEN a request depends on role, policy, CA, lock, or revocation state whose freshness cannot be established THEN Pathwarden MUST deny that authorization decision until authoritative freshness is restored.
- [REQ-021] WHEN a lock is committed for an identity THEN Pathwarden MUST revoke the applicable browser sessions and terminate applicable live sessions under the existing immediate-revocation contract across all serving replicas.
- [REQ-022] WHEN a live session's required lock or authorization monitor loses continuity or exits unexpectedly THEN Pathwarden MUST terminate the affected session instead of allowing it to continue unmonitored.

### Supervisor, readiness, and credential lifetime — P0

- [REQ-023] WHEN a critical service fails or exits unexpectedly THEN the supervising process MUST report a nonzero causal failure after bounded shutdown of its owned work.
- [REQ-024] WHEN an authority-maintenance or serving background task is started THEN it MUST remain owned by a supervisor that observes its completion and propagates critical failure into service health.
- [REQ-025] WHEN the required authority state, authenticated connectivity, or usable credential lifetime is unavailable THEN the affected serving component MUST report unready without representing an ordinary recoverable outage as healthy service.
- [REQ-026] WHEN a credential reaches its effective expiry or an earlier configured safety cutoff THEN Pathwarden MUST prevent further credential use and terminate access that depends on its continued validity.
- [REQ-027] WHEN clients recover from transient outages THEN their retry and recovery behavior MUST preserve the governing attempt counts, timing, fatal-error classifications, cancellation, and fleet-desynchronization contracts without rejoining around a revocation or generation failure.

### Existing identity ceremony and lifecycle integrity — P1

- [REQ-028] WHEN WebAuthn authentication or per-session MFA succeeds THEN Pathwarden MUST validate user presence and the applicable user-verification policy in addition to the existing origin, RP, challenge, signature, and credential checks.
- [REQ-029] WHEN concurrent or replayed WebAuthn assertions target one ceremony THEN Pathwarden MUST commit at most one successful ceremony result with a concurrency-safe credential-counter transition.
- [REQ-030] WHEN enrollment is requested THEN Pathwarden MUST bind the recognized join method and token kind to exactly one authorized identity kind/name without unknown-method fallback or ambiguous bot/node selection.
- [REQ-031] WHEN an existing account-management path deactivates or deletes a user THEN Pathwarden MUST deny further authentication and invalidate the user's applicable sessions and access under the same lifecycle-revocation guarantees as a user lock.

### CA rotation and durable security evidence — P0/P1

- [REQ-032] WHEN CA rotation changes signing or verification authority THEN Pathwarden MUST durably commit the transition before exposing the new authoritative state to dependent components.
- [REQ-033] WHEN a CA rotation's approved overlap ends THEN Pathwarden MUST retire the old key from active signing and authentication trust without retaining it as an indefinite acceptance path.
- [REQ-034] WHEN CA authority changes THEN all dependent server/client verifiers and signers MUST converge to the authorized phase across replicas and restart recovery before reporting that phase ready.
- [REQ-035] WHEN a security audit event is accepted for persistence THEN its identity MUST prevent one event from overwriting another across replicas, same-timestamp concurrency, retries, and process restarts.
- [REQ-036] WHEN a security-sensitive success cannot be durably audited THEN Pathwarden MUST withhold that success until the required event has durable acceptance rather than return success after a warning or in-memory-only enqueue.
- [REQ-037] WHEN session-recording persistence or close fails THEN the recorder MUST retain responsibility for unacknowledged data until retry succeeds or an explicit unrecoverable recording failure is reported.
- [REQ-038] WHILE a recording contains pending data THEN the recorder MUST enforce its time/size flush and bounded-capacity failure contract independently of additional session writes.

### Production Pathways containment and lifecycle — P0

- [REQ-039] WHEN Pathways is enabled in a production deployment THEN its selected backend and host-agent configuration MUST match an explicitly qualified real-runtime capability profile rather than silently use mock or no-tunnel behaviour.
- [REQ-040] WHEN a Pathways host or guest bootstraps trust THEN it MUST authenticate the configured control-plane trust anchor without unattended trust-on-first-use or inherited unrelated credentials.
- [REQ-041] WHEN a Pathway provisions an image and writable storage THEN it MUST enforce an authorized verified image source with private per-runtime writable state that cannot alias another owner's state or an arbitrary host path.
- [REQ-042] WHEN a real Pathway becomes ready THEN its guest MUST have a working outbound access tunnel using only the intended short-lived, owner/runtime-bound delegated identity.
- [REQ-043] WHEN restricted egress is requested THEN Pathways MUST enforce the allowed destinations over the real guest data path, including DNS and every enabled IP family, without a fail-open route when enforcement fails.
- [REQ-044] WHEN Pathways admits a create or policy update THEN it MUST enforce the current owner-scoped policy and lock state on that executable admission path.
- [REQ-045] WHEN concurrent creates compete for owner, cluster, or host capacity THEN Pathways MUST reserve capacity consistently so accepted allocations never exceed the configured limits.
- [REQ-046] WHEN provisioning is retried or interrupted by process/host failure or a lost response THEN Pathways MUST preserve durable runtime ownership and operation identity sufficient to reconcile the outcome without duplicate or cross-owner allocation.
- [REQ-047] WHEN destruction cannot be positively verified THEN Pathways MUST retain durable cleanup responsibility and the corresponding access revocation until the actual runtime and owned host resources are confirmed destroyed.
- [REQ-048] WHEN a Pathways control operation stalls or its caller cancels THEN Pathways MUST bound that operation without losing cleanup ownership or blocking unrelated runtimes' maintenance indefinitely.

### Release evidence and operator contract — P0

- [REQ-049] WHEN a hardening workstream is declared complete THEN its acceptance evidence MUST exercise the actual supported request/process/data path, including denial, positive compatibility, concurrency, and relevant fault recovery rather than only isolated helpers or mocks.
- [REQ-050] WHEN a hardened configuration is released THEN its operator documentation MUST accurately state enabled capabilities, trust/privilege boundaries, failure and recovery behaviour, upgrade/session invalidation impact, and residual unqualified guarantees.

## Success Metrics

### Acceptance scenarios and traceability

These scenarios define completion evidence for the requirements, not an implementation task list. Test cases retain the requirement identifiers. Deterministic failure injection is preferred where it exposes the contract; real networking, processes, TLS and hypervisor paths are required where a mock would bypass the boundary being proved. No production system or live user credentials are required for security reproduction.

| Scenario | Requirements | Required observable evidence |
|---|---|---|
| A01 — Public and direct Auth boundary | REQ-001–004 | Against a fresh isolated server, the formerly successful unauthenticated admin-session mint is denied. Repeat through public Auth ALPN and the direct listener with spoofed verified-cert/source-IP headers, a copied certificate without key possession, an ordinary user certificate, and a malformed body. None creates a privileged session or exposes another user's session. Completed local and existing SSO/MFA flows still reach only their authorized resources. Pre-remediation cookies fail after cutover. |
| A02 — Credential attenuation and principal authorization | REQ-005–007 | Attempt TLS/JWT/SSH reissue using restricted app/cluster/Pathway identities, `renew:false`, missing/alternate purpose, longer TTL, increased roles/traits, and arbitrary host/user principals. All unauthorized widening denies. Valid bot-generation renewal and allowed bot→impersonate→app issuance still succeed. Child credentials cannot outlive a non-renewable authority. |
| A03 — Real SSH OS identity | REQ-008–009 | On an isolated host with two nonprivileged accounts, exec, shell/PTY, and each supported subsystem report the requested UID, groups, home and environment. A root-only fixture and another user's private fixture remain inaccessible. Inject lookup/group/UID transition failure and prove no command starts. Repeat the relevant path through the real Pathway guest agent. |
| A04 — App assertion and transport | REQ-010–013 | A real upstream validates the assertion signature, audience, app/session/identity and expiry. Forged/duplicate reserved headers do not survive. Trusted HTTPS succeeds; unknown CA, hostname mismatch, expired cert, and TLS failure deny without plaintext retry. Framing-conflict, chunked, keep-alive, streaming and upgrade cases either interoperate as declared or fail before ambiguous forwarding. Idle/slow peers cannot grow memory or wait indefinitely. |
| A05 — Federation trust and policy | REQ-014–016 | Two isolated clusters accept an authorized routed app session, including approved CA overlap. Forged/expired/wrong-root/wrong-target payloads deny despite authenticated tunnel transport. Leaf-local role denial, lock, expiry, MFA/limit requirement and audit failure cannot be bypassed. Non-app ALPN fails closed while it remains unsupported. |
| A06 — Watch gap, event race and replica recovery | REQ-017–020 | Overflow a memory/SQLite consumer; interrupt PostgreSQL LISTEN across two server processes; race subscription with create/update/delete and TTL refresh. Each lost-continuity condition is observable, each consumer resynchronizes, and no stale role/CA/lock state is used while freshness is unknown. A committed write with failed notification remains identifiable and recoverable. A failed conditional TTL delete emits no deletion of a refreshed row. |
| A07 — Revocation and monitor continuity | REQ-020–022, REQ-031 | Use an existing browser/admin cookie and live app/SSH/Kubernetes session; lock or deactivate the user on the other replica. Subsequent validation after mutation completion denies, and affected streams stop without waiting for cert expiry. Race lock creation with session establishment. Close/fail the monitor and verify no monitored session survives as healthy. Repeat enabled federation/Pathways paths. |
| A08 — Critical process failure | REQ-023–025 | Cause a serving child and an authority-maintenance task to fail/panic/exit unexpectedly. The actual process reports failed health and exits nonzero where required, with causal diagnostics and bounded owned-task shutdown. Normal signal shutdown succeeds. Recoverable dependency outage makes readiness false without an unconditional restart loop. |
| A09 — Expiry and bounded recovery | REQ-025–027 | Advance controlled time across per-app and bot renewal, safety cutoff and expiry during an Auth outage. No attempt or stream uses expired authority. Required retry timing/count, fatal no-rejoin policy, per-app independence, cancellation and fleet staggering hold. Restart the server with valid durable state and confirm relay/new connector traffic recovers without changing client PIDs, where the existing contract permits recovery. |
| A10 — MFA replay and join binding | REQ-028–030 | Signed assertions with required UP/UV flags absent deny. With healthy storage, simultaneous valid identical assertions routed to different replicas produce exactly one successful ceremony; faults never produce more than one. Failure between validation and commit cannot resurrect it or regress the credential counter. Existing counter checks remain enforced. Unknown methods, wrong token kinds, dual bot/node fields, allow-list mismatches and consumed single-use tokens deny; valid enrolled kinds and authorized unexpired ServiceAccount JWT reuse succeed. |
| A11 — Rotation commit and retirement | REQ-032–034 | Inject failure before/after durable phase commits and restart different replicas. Each exposes only a committed trust phase. Old and new keys work only during authorized overlap; after retirement old credentials fail at TLS, browser/app JWT, SSH, Kubernetes and federation verifiers as applicable, including a leaf disconnected during rotation. Reconnection obtains current trust through an authenticated recovery path rather than stale-CA-only acceptance. Historical verification does not re-enable authentication. |
| A12 — Audit and recording faults | REQ-035–038 | Concurrent same-millisecond events from multiple restarted writers are independently retrievable; retries do not overwrite unrelated history. Fail the audit sink during credential/session/trust/role/Pathways mutations: no unqualified audited success escapes and lock denial remains effective. Fail recorder flush/close, recover retained data and compare ordered bytes; complete close succeeds only after durable acknowledgement. An idle pending buffer flushes at the two-second interval. Strict mode refuses/ends access on recorder failure; best-effort continues with interrupted metadata and failure audit, never false completeness; disabled mode preserves no-op behaviour. Capacity exhaustion and unrecoverable loss are explicit, secret-safe failures. |
| A13 — Real host-agent and guest identity | REQ-039–042 | Start the documented Firecracker reference deployment on a real microVM-capable host. Missing required devices/privileges, unsafe trust bootstrap and mock-in-production configuration fail clearly. Create reaches an authenticated outbound guest tunnel with the intended delegated identity. At the highest permitted guest privilege, attempts to access host/control-plane resources or another owner's filesystems, devices, processes, credentials and traffic fail. No renewable bot/user private credential is present in the guest, and writes do not mutate a shared base image or another guest's private layer. |
| A14 — Egress, live policy and quotas | REQ-043–045 | From a real guest, allowed destinations succeed and denied DNS/direct-IP/IPv4/IPv6/alternate-protocol routes fail. Kill the interceptor and verify no bypass. Concurrent cross-replica creates respect owner/cluster/host capacity. Change policy or lock the owner during admission; no runtime becomes ready with unauthorized authority. |
| A15 — Crash, orphan and cleanup ownership | REQ-045–048 | Crash before/after provision, persistence, readiness and destroy acknowledgement; lose a response; disconnect/restart a host; reuse a client request; concurrently create/delete. No duplicate allocation, cross-owner identifier reuse or lost cleanup responsibility results. Guest/session credentials are revoked on termination even while cleanup is pending. After host recovery, reconcile and prove runtime/process/disk/network cleanup and safe quota release. A stalled host does not block unrelated expiry/cleanup. |
| A16 — Release qualification | REQ-049–050 | Record exact build/config/backend/topology, requirement mapping and actual command/output evidence. Run applicable existing contracts and the new regression scenarios. Docs distinguish real qualified support, explicit unsupported capability, test-only mock, and residual risk. Unrun hardware or multi-process cases remain failed/unqualified release gates, not inferred passes. |

For timing-sensitive cases, use the existing requirement's bound where specified. Where no bound exists, the approved design defines a finite externally testable deadline before implementation; tests cannot rely on unbounded eventual assertions. Immediate revocation, expiry and fail-closed freshness are safety invariants, not values that may be relaxed through a tuning default.

## Risks

The approved requirements intentionally change failure behaviour: unauditable security-sensitive successes are denied, stale authorization fails closed, critical service failure becomes nonzero, all pre-remediation web sessions are invalidated, and production Pathways rejects unqualified capability profiles. These are explicit approved safety choices, not hidden implementation defaults.

- **Availability cost:** strict authorization freshness, mandatory security audit, and operator-selected strict recording can interrupt sessions during an outage. Readiness and diagnostics distinguish this from process liveness. Default best-effort transcript recording remains explicit and never masquerades as complete evidence.
- **Deployment cost:** correct OS-user execution and real host networking require explicit privileges and supported host topology. Running everything as the daemon user or using a mock cannot count as implementation.
- **Incident scope:** the reproduced session flaw may have enabled further administrative changes in an exposed deployment. This specification requires session containment and recovery guidance, not an unsupported promise that upgrading alone repairs compromise.
- **Distributed correctness:** revocation, generation/replay protection, quotas and rotation depend on backend atomicity and recovery semantics. SQLite-only unit tests cannot establish PostgreSQL multi-process behaviour.
- **Compatibility:** successful authorized local/SSO login, bot delegation, rotation overlap, supported app protocols, and existing connector recovery remain positive regression gates. Preserving those contracts never permits retaining the unauthenticated authority path.

### Completion and next approval

Requirements approval is recorded above. After successful Pyra projection/gate, design can choose the transport trust mechanism, watch/reconciliation representation, durable audit boundary, rotation coordination, and runtime ownership mechanisms within these approved constraints. The separately requested design and tasks documents remain drafts until reviewed; implementation remains blocked on design approval and its successful projection/gate.

## Assumptions

### Requirement interpretation

REQ-001 covers public Auth ALPN, a directly reachable Auth listener, admin APIs, and service-to-service use. An asserted username, role, source address, certificate blob, or `x-pathward-verified-cert` header is not proof by itself. Preserve the existing verified source-IP and issuance wire contracts while closing the trust boundary; network placement alone is not authorization. Explicitly public login/bootstrap endpoints remain possible, but do not grant authority without their own approved verification.

REQ-005 preserves the approved bot → impersonated identity → app credential flow: the server-side delegation grant authorizes that transition, not a naive subset test against the literal `bot` role. Legitimately renewable bot identities may extend their expiry only through the existing authorized renewal/generation contract. A user-controlled flag cannot turn a scoped or non-renewable identity into such an identity. Deliberately authorized impersonation remains distinct from arbitrary session minting.

REQ-004 addresses session containment, not proof that an exposed installation was uncompromised. Operator recovery also assesses issued credentials, users/roles, join tokens, connectors, and trust changes; session invalidation alone cannot undo those consequences.

The transport contract distinguishes explicit `http://` from `https://`. It includes body framing, chunked encoding, conflicting length/transfer headers, streaming, WebSocket upgrades, keep-alive boundaries, finite handshake/header/idle deadlines, and bounded buffering. HTTP/2 or another unsupported feature can be explicitly rejected; silent interpretation as ordinary HTTP/1.1 is not acceptable. This requirement does not expand the advertised protocol catalogue.

Rotation overlap remains supported for active trusted roots. A successful root-tunnel handshake does not substitute for end-user verification. Direct and federated requests to the same leaf resource have equivalent target-side enforcement.

REQ-021 retains synchronous web-session revocation and denial of subsequent validation after lock completion; it does not introduce a cache grace period. It covers admin cookies, ordinary app/SSH/Kubernetes streams, and supported federation/Pathways paths. Establishing monitoring before the authoritative check closes the check/subscribe race. A role edit or deletion on another replica cannot leave a reusable stale grant; recovery applies the current state, not an obsolete replay over a newer snapshot.

Multi-instance PostgreSQL remains required where already governed. Memory and SQLite retain their existing single-instance restrictions. Reset/reconciliation is required even for a supported single-instance backend when its local consumer lags. No implementation mechanism such as an outbox or revision protocol is selected at this requirements stage.

REQ-024 includes SSO transaction maintenance, policy/CA/lock watchers, recording flush/retention, remote trust refresh, relay/leaf maintenance, and Pathways cleanup when enabled. Normal signal shutdown remains distinguishable from a service failure. Supervision does not require restarting every failed task indefinitely.

The approved SSO/client requirements retain connector bot retries at 1, 2, 4, 8, 16, 32, and 60 seconds with termination after the seventh failed attempt, and per-app retry independence and bounds. Jitter is not permission to alter that exact bot schedule. The proposed authority resolution retains full jitter for relay reconnect and scopes fleet staggering outside the fixed bot retry intervals. Application refresh begins no later than the existing 30-second-before-expiry requirement; an outage does not extend credential validity. Immutable ConfigMap rollout remains unchanged. Normal bounded shutdown retains the core requirement's configured/default 30-second limit.

REQ-029 preserves the existing credential-counter validation contract; atomic replay protection cannot regress an already committed counter. Cross-replica races and crashes between validation and persistence are part of the contract. This scope does not add attestation verification or full SCIM conformance. Join hardening preserves single-use consumption where required, renewable-instance identity, generation CAS, and theft-lock semantics. Kubernetes ServiceAccount JWTs retain their governed expiry-bounded reuse for legitimate pod restart/rejoin; they do not inherit secret-token single-use semantics.

CA overlap honours existing active-key compatibility. Retiring an authentication key does not require destroying public verification material needed to inspect historical recordings; archived verification material does not grant current access. Retirement gates cover TLS clients/servers, browser JWTs, app JWTs, SSH, Kubernetes, and federation where enabled. HSM custody is outside this scope.

REQ-036 applies to successful session admission, credential/delegation issuance, trust changes, role/lock changes, and Pathways create/delete transitions. Revocation and emergency denial remain fail-closed during an audit outage: an unavailable audit sink cannot force continued access or undo a lock. If safety takes effect without durable event acceptance, report failure/degraded health rather than an unqualified successful administrative operation, and recover the event without exposing secrets. Diagnostic/non-security event policy remains separate from required security evidence.

REQ-037/038 do not claim infinite buffering or losslessness after arbitrary machine/storage destruction. Successful flush/close means all relevant data is durably acknowledged. Faults cannot silently discard a buffer, release the last retry owner, or report successful close. Buffer exhaustion is visible and stops a session that requires recording. The existing two-second flush interval is exercised as a real deadline during an otherwise idle session, not merely checked on its next write.

Recording enablement and failure policy remain governed by `OKF-GG8HGZYMT2FK` REQ-013 and REQ-020–023/037: disabled recording performs no transcript writes; default `best-effort` permits the session to continue with an interrupted recording and a failure audit event; `strict` refuses initial I/O or terminates on recording failure. A no-op sink cannot satisfy an enabled strict-recording claim. Mandatory security audit events under REQ-036 are distinct from transcript bytes. There is no silent change to the default recording policy, and no claim that an interrupted best-effort recording is complete.

REQ-039 requires a supported control-plane/host-agent/guest topology with enforced KVM/TUN/device, mount, privilege, process, and network boundaries. Its qualification profile includes isolation from host/control-plane resources and other owners' filesystems, devices, processes, credentials and traffic, tested at the highest guest privilege the product permits. A container chart launching a mock is test evidence only. The existing general backend abstraction and mock conformance support remain required; no new backend-specific orchestration branch is prescribed.

REQ-040/042 include actual guest credential delivery and consumption for the supported adapter, no owner private key or renewable bot credential in the guest, authenticated access on both proxy and guest sides, and no public inbound guest listener. Unsupported bootstrap or isolation capabilities reject creation before allocating resources; they do not advertise a ready runtime.

REQ-043 preserves the governed transparent userspace interception and proxy-side app credential injection. Tests include direct IP, DNS rebinding/resolution changes, IPv4/IPv6, alternate enabled protocols, and interceptor failure. An unsupported IP family/protocol is blocked, not left outside enforcement. A backend lacking the required primitive rejects restricted mode as already required; qualification still includes a real restricted-egress implementation on the reference backend.

REQ-047 distinguishes forced removal of a user-visible record from confirmed destruction. Existing force-after-deadline semantics do not erase durable orphan ownership, permit active delegated credentials, or allow unsafe runtime/host identifier reuse. Host absence, timeout, and disconnected transport are uncertainty, not a successful destroy acknowledgement. Reconciliation after host return or operator recovery proves the remaining resource is gone. Quota accounting includes in-flight and cleanup-pending allocations until their reservation can be safely released.

### Governing relationships and compatibility

| Governing authority | Relationship to this draft |
|---|---|
| [`OKF-WRJ7BBR19ECH`](../../canon/pathwarden-rust-port/requirements.md) — core requirements | Retain verified issuance, delegation, locks/browser revocation, connector lifecycle, SSH/app behaviour, storage and audit contracts. Particularly REQ-017, REQ-025, REQ-028, REQ-031–052, REQ-061–065, REQ-073, REQ-076–080, REQ-095–100, REQ-104 and REQ-109–114. |
| [`OKF-AN1FZXARVXEV`](../../canon/security-and-scale-hardening/requirements.md) — security and scale hardening | Closes data-path gaps in cryptographic identity/possession and trusted headers (REQ-001–010), credential endpoint authorization (REQ-011–015), live locks (REQ-016–020), app assertions (REQ-021–025), durable append-only audit (REQ-026–030), and cross-instance recovery (REQ-031–034). |
| [`OKF-PTQZ2GNGT7Y7`](../../canon/teleport-parity-hardening/requirements.md) — parity hardening | Preserve renewable-instance generation/CAS/theft locks (REQ-001–008), live-tunnel pruning/recovery (REQ-009–014), and identity-extension migration compatibility (REQ-015–018). Scope hardening does not redefine ordinary bot rotation as prohibited non-renewable reissue. |
| [`OKF-F2ZZCR9QD17V`](../../canon/pathways/requirements.md) — Pathways | Makes create/ready/delete, ownership, actual backend capability, guest tunnel/delegation, transparent egress, quota, and teardown guarantees executable. REQ-001–016, REQ-035–055 are central. Force-after-deadline record handling in REQ-004 does not mean that an unreachable host confirmed destruction. |
| [`OKF-Q0G2YJMGWPPW`](../../canon/external-relay-config/requirements.md) — external relay configuration | Retain immutable external configuration/rollout semantics; this draft adds no live file watcher. |
| [`OKF-KH91573Y4CQB`](../../canon/sso-and-client-resilience/requirements.md) — [approved SSO/client workflow](../sso-and-client-resilience/requirements.md) | Retain REQ-001–010 retry/credential contracts, REQ-011–027 relay/restart behaviour, REQ-028–045 fail-closed identity resolution, and REQ-049–050 health/diagnostic guarantees. New session-boundary enforcement preserves successful existing authentication flows. |
| [`OKF-1JMDBJ6XZKN9`](../../canon/per-session-mfa-and-ttl/requirements.md) — MFA/TTL | Preserve issuance-bound MFA claims, rejected reused/expired ceremonies, role-required MFA and TTL enforcement under REQ-133–148. REQ-028/029 here tighten flags and concurrent consumption, not MFA scope. |
| [`OKF-YKP5C6BYEN42`](../../canon/kubernetes-serviceaccount-join/requirements.md) — ServiceAccount join | Retain REQ-153–168 verification, subject binding, configured method/roles, limits and secret-safe audit; the stated exclusion of single-use SA JWT semantics remains intact. |
| [`OKF-3D7JQP4Y01GK`](../../canon/trusted-clusters/requirements.md) — federation | Retain root/leaf trust direction, root-user validation and local role mapping (REQ-022–037), two-sided audit/revocation, overlap (REQ-052–056), fail-closed trust (REQ-067–076), and production persistent keys (REQ-079–085), subject only to the approved offline-retirement amendment below. |
| [`OKF-GG8HGZYMT2FK`](../../canon/session-recording/requirements.md) — session recording | Preserve durable chunks/index, transcript enablement and best-effort/strict failure policy, especially REQ-001–023 and REQ-037. Fixing dropped buffers is not permission to change recording defaults. |
| [`OKF-FD2GT3K98NQY`](../../canon/load-soak-validation/requirements.md) — measurement | Retain real-binary and explicit HA evidence/no-fallback requirements REQ-234–248; unmeasured qualification stays unmeasured. |
| [`OKF-7WG4WXYFMBFN`](../../canon/kubernetes-integration-testing/requirements.md) — integration | Preserve real Pathwarden processes, isolated environments, bounded readiness, immutable images, safe cleanup and evidence requirements. A privileged hypervisor-host boundary does not weaken the control-plane/relay/container security defaults. |

The evaluation is problem evidence, not governing authority. The named Canon artifacts were retrieved through Pyra for this draft; their requirement frontmatter does not provide a lifecycle status, so no approval/completion is inferred from unchecked or checked implementation tasks.

### Approved authority resolutions

The user approved these exact interpretations and narrow amendments together with REQ-001–050. No entire artifact is replaced; unrelated requirements remain binding. Projection records this document as the governing clarification while retaining literal source IDs and clause scopes.

| Conflict or ambiguity | Approved resolution and affected requirements |
|---|---|
| Core `OKF-WRJ7BBR19ECH` REQ-034 describes Bearer certificate authentication; `OKF-AN1FZXARVXEV` REQ-003/004 requires private-key possession and trusted proxy assertions. | Retain the required wire metadata where applicable, but declare it insufficient to authenticate on its own. The possession/proxy constraint governs all listeners under REQ-001. No certificate-only compatibility bypass remains. |
| Core `OKF-WRJ7BBR19ECH` REQ-015 permits an ephemeral CA-key default; `OKF-PTQZ2GNGT7Y7` REQ-020–024 and `OKF-3D7JQP4Y01GK` REQ-079–085 require persistent production keys and explicit dev opt-in. | Preserve the existing stricter production behaviour and narrowly displace the older default; no new ephemeral-key fallback under REQ-032–034/040. Development remains explicit and cannot enable federation with ephemeral keys. |
| Core `OKF-WRJ7BBR19ECH` REQ-087 permits raw OIDC-group role fallback; approved `OKF-KH91573Y4CQB` REQ-029/030 denies unmatched/empty mappings. | Retain explicit mapping and denial, narrowly displacing raw-group fallback. Positive login compatibility in REQ-002/A01 never means restoring the insecure fallback. |
| Core `OKF-WRJ7BBR19ECH` REQ-110 allows audit ring-buffer overflow loss; `OKF-AN1FZXARVXEV` REQ-026–030 requires durable append-only audit. | Durable security evidence takes precedence. REQ-035/036 explicitly withholds security-sensitive success without durable acceptance; diagnostic buffering is not an audit durability substitute. Safety actions still deny/revoke during storage failure and report their incomplete administrative/audit outcome. |
| `OKF-3D7JQP4Y01GK` REQ-055 allows an offline leaf to trust a stored CA until reconnect; REQ-033 here requires bounded retirement. | Approved narrow amendment: offline trust does not survive the authorized retirement bound. A disconnected leaf denies when current trust validity cannot be established, and authenticated trust recovery is required before resuming. Keep overlap in REQ-054 and public-key-only propagation in REQ-056. This deliberately trades offline availability for retired-key containment. |
| Core `OKF-WRJ7BBR19ECH` REQ-058 specifies relay ±10% jitter; approved `OKF-KH91573Y4CQB` REQ-011 specifies full jitter. | Retain the dedicated full-jitter relay contract, narrowly displacing the old relay distribution. Preserve the literal connector bot delays in `OKF-KH91573Y4CQB` REQ-001; REQ-027 fleet staggering does not jitter those fixed intervals. |
| Core SSH recording language and `OKF-F2ZZCR9QD17V` REQ-078 no-op behaviour can be read as conflicting with `OKF-GG8HGZYMT2FK` recording enablement/strictness. | Retain the explicit recording artifact's disabled/best-effort/strict modes without changing defaults. No-op remains valid when recording is disabled, not proof of enabled strict recording. REQ-037/038 require truthful data ownership and outcome in each mode; security audit remains separate. |
| `OKF-F2ZZCR9QD17V` REQ-004 permits force-after-deadline removal while REQ-065 retains failed-cleanup ownership until reclamation or operator force. | Force is explicit operator action, never an inferred acknowledgement from timeout or host absence. REQ-047 retains durable cleanup responsibility even after forced removal of a visible record; this strengthening is approved. |

Two adjacent constraints are retained rather than silently resolved through a different design. First, `OKF-AN1FZXARVXEV` REQ-060 requires destination-local certificate reissuance while `OKF-3D7JQP4Y01GK` REQ-030/033 requires root-issued identity validation: both remain applicable, and REQ-014–016 here does not repeal either step. A design that omits the destination reissuance needs a separate explicit authority amendment. Second, the core DynamoDB watcher fallback in `OKF-WRJ7BBR19ECH` REQ-098 cannot satisfy a multi-instance freshness claim under `OKF-AN1FZXARVXEV` REQ-031/036. This spec neither removes that single-process fallback nor expands supported backend scope.

## Related Requirements

- OKF-1JMDBJ6XZKN9
- OKF-3D7JQP4Y01GK
- OKF-7WG4WXYFMBFN
- OKF-AN1FZXARVXEV
- OKF-F2ZZCR9QD17V
- OKF-FD2GT3K98NQY
- OKF-GG8HGZYMT2FK
- OKF-KH91573Y4CQB
- OKF-PTQZ2GNGT7Y7
- OKF-Q0G2YJMGWPPW
- OKF-WRJ7BBR19ECH
- OKF-YKP5C6BYEN42

