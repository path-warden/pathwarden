---
schema_version: 1
id: OKF-GV1NPDETQFF1
type: design
---

# Immediate Security and Resilience Hardening Design

## Context

- Governing [approved workflow requirements](requirements.md) and [Canonical requirements](../../canon/immediate-security-and-resilience-hardening/requirements.md): `OKF-765QEJJMF2T2`.
- Companion [implementation tasks](tasks.md); source findings and prior reproduction: [Pathwarden–Teleport evaluation](../../docs/teleport-competitive-evaluation.md).
- Existing governing designs: core `OKF-NSD3GGT2AGZN`, security/scale `OKF-4EGQH211W18E`, SSO/client resilience `OKF-8N89ZZ9ZMDV9`, federation `OKF-0ZZEGVMX6TP7`, session recording `OKF-MRSGWVS9TB65`, Pathways `OKF-Y9X8NDQN0XK3`.

The approved requirements' eight narrow authority resolutions apply. This document does not wholesale supersede older artifacts or cancel compatible inherited requirements. Local REQ identifiers and A01–A16 always mean the new governing artifact unless another Canon ID is named. Architecture and implementation choices below are proposed; source-grounded descriptions identify existing migration seams, not completed fixes.

## User Need

Implement all 50 approved requirements and acceptance scenarios A01–A16 in `OKF-765QEJJMF2T2`, preserving compatible inherited authority. The required outcome is verified identity and authorization, recoverable authoritative state, bounded supervised lifecycle, durable evidence, and real qualified Pathways isolation—not compilation-only or mock-only success.

## Design

The hardening closes authority gaps end to end: verified ingress → fresh policy and conditional admission → scoped credential or owned runtime → guarded live use → durable evidence and cleanup. Each boundary has one owner. A successful outer request cannot conceal a stale authority cache, dead guard, failed audit write or uncertain physical runtime.

<a id="d00"></a>

### D00 — Integration, approval and safe cutover

All interfaces and state transitions in this document describe the approved implementation target, not capabilities already verified in the working tree. Existing symbols/files are migration targets; newly named types are additions in those modules unless explicitly marked as a new helper. Requirements `OKF-765QEJJMF2T2` and this design are approved; local REQ numbers and A01–A16 refer to those requirements.

The design chooses one authoritative backend conditional-write seam, one authenticated caller context, and one owned live-session guard. Authentication, policy, signing, audit, recording and runtime adapters retain distinct responsibilities. No handler can turn raw request roles into authenticated authority, no watcher can declare itself current merely because it reconnected, and no hypervisor RPC timeout can erase ownership of a possibly running guest.

Cross-workstream rules:

1. **Authoritative decisions, cached acceleration only.** Every new admission validates the current dependency revisions against the durable authority. Immutable policy/CA views accelerate evaluation but cannot alone prove that no unseen update exists. A conditional-write conflict requires fresh evaluation, not repeating a stale authorized result.
2. **Atomicity stops at the backend seam.** A backend batch can atomically change challenge/counter state, session/revocation state, audit intent or quota records. It cannot atomically sign a certificate, transmit a response, launch a process or destroy a guest. Those operations retain a stable operation ID and durable outcome ownership; uncertain completion is reconciled, not retried under a new identity.
3. **Evidence is a distinct admission gate.** Required security audit acceptance is durable before success is returned. Transcript recording remains disabled/best-effort/strict according to its existing explicit policy. Best-effort transcript failure never means best-effort authentication, authorization, revocation or security audit.
4. **Cancellation has an owner.** Every serving stream and authority-maintenance task has a parent, a cancellation path, a terminal result and a finite shutdown bound. The live-session monitor has a 1-second heartbeat and a 3-second dead-peer detection bound. Explicit loss invalidates immediately; these numbers are not an authorization-cache lease or a grace period for a known lock.
5. **Time is authority, not just scheduling.** Refresh lead time does not shorten or extend a credential's authenticated validity. In particular, 30 seconds is the existing application-refresh lead, not a universal early access cutoff. All access ends at the effective expiry or an explicitly configured stricter cutoff; deadline composition takes the earliest applicable session, parent, target, trust and delegation limit.
6. **No silent production fallback.** Unknown identity, stale authority, an incompatible writer, unavailable required audit durability, absent guest tunnel, unqualified image or unenforced restricted egress rejects or degrades the affected path. Choosing another live relay for the same authorized target remains valid; choosing a mock, wrong target or direct-network bypass does not.

#### Cutover sequence

This is a coordinated security/storage/wire-protocol cutover, not a mixed-version rolling upgrade. Before any migration changes durable authority, operators quiesce ingress and prevent old writers and signers from reconnecting: stop every old control-plane/relay/connector/host-agent process that can write or serve the migrated state and revoke its backend access where process shutdown alone cannot be proven. A schema marker cannot fence an old binary that never checks it. Migration verifies exclusive ownership, preserves durable CA keys and cluster identity, and retains evidence of the pre-cutover state under the existing operational procedures; this does not create a new backup/restore product.

Apply the new backend schema and state migrations before starting new serving processes. Invalidate all prior web sessions and establish the new session generation. Convert existing in-flight Pathways to the new ownership model or quarantine them as cleanup-pending; do not adopt an unexplained guest as a ready owned runtime. Every enabled signer/verifier/host joins the new protocol epoch before readiness. Updated clients recover through their approved authenticated renewal/rejoin rules; non-renewable or revoked credentials receive no exception. Explicitly reauthenticate browser users.

Reopen ingress only after the Auth negative smoke, positive local/SSO login, credential attenuation and lock tests pass against the deployed configuration, authority watchers are synchronized, and each enabled production runtime profile is qualified. If any prerequisite fails, remain unready with ingress closed. Do not restore the vulnerable binary as an automatic rollback; recovery uses the hardened binary or an explicitly contained offline restore procedure. An interrupted migration resumes idempotently from its durable phase; it never silently returns to legacy session issuance, unversioned notifications or mock Pathways.

The task graph permits implementation of independent modules in parallel, not piecemeal exposure of unsafe paths. Passing a library test does not authorize reopening the corresponding public route. Every changed consumer and test fixture migrates in the owning task; dead representations, duplicate policy checks and unsafe fallback paths are removed rather than retained as aliases.

<a id="d01"></a>

### D01 — Shared state, admission, and recoverable watches

#### Existing seam and proposed interface

The current `Backend` interface in `crates/backend/src/lib.rs` exposes single-key `create`, `put`, `get`, `delete`, `delete_range`, `get_range`, `compare_and_swap`, and an unpositioned `watch`. Memory (`crates/backend/src/memory.rs`) and SQLite (`crates/backend-sqlite/src/lib.rs`) use local broadcast channels; Postgres (`crates/backend-pg/src/lib.rs`) uses a sequence and `LISTEN/NOTIFY`. These are useful adapters but the current watcher has no cursor, snapshot, or continuity state.

Proposed additions to the same seam (names are proposed, not implementation claims):

```rust
pub struct Batch {
    pub operation_id: String,
    pub checks: Vec<Condition>,
    pub writes: Vec<Mutation>,
}
pub enum Condition {
    Absent { key: String },
    Present { key: String },
    Revision { key: String, revision: String },
}
pub enum Mutation {
    Put(Item),
    Delete { key: String, expected_revision: Option<String> },
}
pub struct BatchReceipt {
    pub operation_id: String,
    pub commit_revision: String,
    pub mutations: Vec<MutationReceipt>,
}
```

`Backend::conditional_batch(Batch) -> Result<BatchReceipt>` is one atomic transaction. It evaluates all checks against one serializable point, then applies every mutation or none. A failed check returns a typed conflict (not a generic SQL error), performs no writes, and emits no events. `operation_id` is supplied in the `Batch`, durably deduplicated, and returned unchanged in the receipt; replay of the same operation returns the original receipt, while reuse with different content is a conflict. The backend assigns a globally unique commit revision and each mutation receipt includes key, resulting revision, and whether the row was created, replaced, or deleted. Expiry is evaluated at the transaction point. Conditional expiry deletion must check the row revision, so a sweeper cannot delete a refreshed row.

This is deliberately not an arbitrary SQL interface: callers express a small, typed set of predicates and mutations. Existing single-key methods remain for operations that need no coupled invariant. Identity generation/CAS, lock creation plus revocation markers, session admission races, CA phase changes, quota reservation, and Pathways operation records use the batch. Adapters must preserve all-or-nothing behavior and emit only committed mutations.

A proposed cursor is an opaque backend-owned `(generation, sequence)` value. It is not a timestamp and must not be fabricated by consumers. A `Snapshot` contains sorted live items, the snapshot revision, and the next cursor. A positioned subscription is:

```rust
Backend::subscribe_after(
    prefix: &str,
    cursor: Option<ChangeCursor>,
) -> Result<PositionedWatch>

pub struct PositionedWatch {
    pub snapshot: Option<Snapshot>,
    pub events: Box<dyn Watcher>,
}
```

The backend establishes the subscription position and captures the snapshot in one serialized operation. `subscribe_after(None)` returns a snapshot plus a tail beginning at its watermark. `subscribe_after(Some(cursor))` replays after that cursor and returns `snapshot: None`; if the cursor is outside retained history it returns typed `HistoryUnavailable`, and the caller retries with `None`. Events after the position are replayed before or alongside live notifications, with duplicate delivery allowed but never omission. Each event has key, operation ID, commit revision, and event sequence; deletes carry the deleted row revision when known. A prefix cursor includes a backend watermark for excluded-key activity, so consumers never infer loss merely because events for another prefix were absent. `Watcher::next` returns `Event`, `ContinuityLost { last_cursor, reason }`, or closed. A buffer overflow, `LISTEN` disconnect, malformed notification, generation mismatch, backend shutdown, or inability to prove ordering is a continuity loss, not an empty stream. The watcher closes after reporting it, forcing reset.

Memory uses a bounded in-process append log (10,000 events or 64 MiB, whichever comes first) plus cursor and snapshot lock. SQLite persists a change log in the same transaction as `kv`; its broadcast is only a wakeup and replay reads the durable log. Postgres writes `kv` and change-log rows in one transaction, uses `NOTIFY` only as a wakeup, and replays by cursor after reconnect. Every Postgres mutation, including legacy single-key methods, takes a transaction-held singleton revision-row lock before assigning the revision and writing the change row. This serializes mutation commit order and cursor order (at the cost of write concurrency) rather than incorrectly treating sequence allocation order as commit order. Memory and SQLite use their equivalent mutation lock. Durable change-log retention has hard 24-hour or 1 GiB caps; it does not wait forever for dead consumers. A cursor older than either cap returns `HistoryUnavailable`, requiring a fresh snapshot. The proposed in-flight batch/change buffers are bounded at 1 MiB per batch and 1024 events per request; exceeding either limit is a bad-parameter error, never an unbounded allocation. This removes uncertainty where a committed write can be invisible because notification delivery failed.

#### Cache and authority protocol

A watcher-backed policy/role/CA/lock cache has states `Uninitialized`, `Consistent(cursor, revision, observed_at)`, `Recovering`, and `Invalid`. Only `Consistent` may answer non-authoritative display or prefilter questions, never final admission. On startup or loss it marks itself invalid immediately, cancels dependent monitors, and requests `subscribe_after`. Reset installs the returned snapshot atomically, records the cursor, then drains replay events in order. An event with a revision older than the snapshot is ignored as a duplicate; an unexpected gap, generation, or malformed transition invalidates again. A successful reset is not inferred from reconnect alone.

A final authorization performs an authoritative `get` or `conditional_batch` check on every admission immediately before commitment; it never treats a cache as the answer. For an admission racing a lock, it first establishes a monitor subscription, then performs the authoritative check and commits the session/resource only if the lock and policy revisions remain acceptable. This ordering closes the check/subscribe race. A role edit or deletion on another replica cannot leave a reusable stale grant because the admission checks the current row and the batch binds any grant write to the expected revision. If backend access fails, the answer is deny/unready, not cache fallback. A cache may be marked stale after 3 seconds without a heartbeat only as dead-peer detection; this is not an authorization lease and does not make a cache authoritative. Every admission still reads authoritative state.

#### Locks and SessionGuard
`crates/locks/src/lib.rs` already specifies fail-closed lock reads and notes that web revocation is orchestrated above the crate. The proposed `SessionGuard` is defined once at `crates/session/src/guard.rs` and exported by `crates/session/src/lib.rs`; it is a small owner module at the live-session integration seam, not a new authorization engine. The concrete adapters in `services/app/src`, `services/ssh/src`, `services/kube/src`, and `services/proxy/src` consume this one guard and do not fork its semantics. It owns one session's cancellation token, absolute source expiry, safety cutoff, lock/policy monitor, and resource cleanup handle. Construction requires an immutable validated `AuthContext` from the verified transport/auth-flow module and a monitor established before the authoritative admission check.

`SessionGuard::admit(context, authority_revision, expiry, monitor) -> Result<Guard>` validates expiry and stores the non-extendable deadline. `Guard::run_until_cancelled` races resource work against cancellation, expiry cutoff, monitor events, and monitor closure. A lock event, policy invalidation, continuity loss, monitor task exit, or backend error cancels first and returns a typed revocation/continuity error. A monitor cannot disappear silently: its owner joins it, and `Drop` cancels the live resource. At expiry or safety cutoff no new use is permitted and the live stream is terminated. There is no configurable grace that permits stale authority.

Lock mutation uses `conditional_batch`: write the lock row and a lock-generation/revocation marker in one commit, with an operation ID. After durable commit, the origin synchronously invokes local session cancellation and publishes the committed marker through the backend change log. Every serving replica's lock cache and active guard monitor consume the marker; if notification is lost, cursor recovery finds it. Browser sessions are deleted (or generation-invalidated) synchronously as part of the same authoritative lock workflow, and `SessionManager::validate` rechecks the backend record. If audit durability is required for the administrative success, the operation is not reported successful until the mandatory audit event is accepted; emergency denial still proceeds and reports degraded/incomplete audit state.

Cross-replica cancellation is bounded by the positioned watch path, not a best-effort broadcast. The monitor heartbeat is 1 second; a 3-second continuity deadline detects a dead peer only. Explicit continuity loss invalidates immediately. A serving replica that cannot establish continuity within 3 seconds invalidates dependent guards and refuses new admission. Administrative lock success requires synchronous browser-session invalidation and cancellation acknowledgements from serving replicas, or demonstrated fencing that has stopped their guards. If acknowledgements fail, the lock remains committed but the operation returns degraded/error rather than unqualified success. These bounds never extend credential or session expiry.

#### Transaction and cursor invariants

The operation identity ledger is part of each adapter's durable namespace and is protected by the same atomicity as its mutation. If the process crashes after commit and before response, a retry looks up the operation identity and obtains the original receipt. If it crashes before commit, no receipt exists and retry may execute. A backend must distinguish these cases; returning an invented “probably committed” result violates REQ-019. Unresolved operations and compact terminal receipts remain durable; automatic receipt eviction is outside this hardening. Never confuse bounded change-log retention with permission to forget a previously executed operation ID.


Positioning semantics are similarly strict. `subscribe_after(None)` first reserves a position, then snapshots all matching live keys at that position. A writer committed after the reserved position is either present in replay or delivered live, never neither. A writer before the position is reflected in the snapshot. Consumers apply events idempotently by `(operation_id, key, revision)` and preserve a last-applied cursor durably when their own restart model requires it. A cursor is advanced only after the cache transition succeeds; advancing first could hide an event after a crash. If a snapshot cannot be decoded completely, the cache stays Invalid and reports an authority error.

The change log is not an authorization database and does not replace authoritative reads. It exists to make loss and recovery explicit. A consumer may use a consistent cache to avoid expensive recomputation, but the final decision's backend transaction must re-check lock, role, policy, generation, and expiry predicates. This is particularly important when a role change and an admission occur concurrently: a stale cache can produce a false prefilter, but it cannot produce a committed grant because the conditional batch conflicts.

#### Lock linearization and monitor lifecycle

The linearization point for a lock is the successful conditional batch commit. Before that point, no serving replica may treat the lock as committed; after it, every authoritative check must deny. The administrative operation's “success” point is later: browser records must be invalidated synchronously and live-serving replicas must acknowledge guard cancellation, or a fencing mechanism must prove that their guards cannot use the old grant. This intentionally distinguishes security state from operator acknowledgement. A partition can therefore leave the identity locked while reporting an incomplete operation, rather than weakening the lock to make the command appear successful.

An active guard registers its monitor lease before admission and renews the monitor heartbeat every second. The monitor observes lock generation, subject revocation, policy generation, and authority continuity. It does not grant authority and has no ability to extend expiry. The monitor's three-second deadline is only a failure detector: no heartbeat within that interval causes immediate cancellation and invalidation. Explicit loss is acted on without waiting. A guard's `Drop` path cancels the owned stream and arranges bounded join; it never silently detaches a task. Cancellation acknowledgement identifies the guard/session operation, not a process-wide boolean, so a replica can prove each affected stream stopped.

Web records and live guards are intentionally separate resources. Deleting a `/web_sessions/<id>` record makes subsequent token validation fail, while the guard cancellation stops already-running protocol streams. Both are needed: record deletion handles requests arriving after lock commit, and guard cancellation handles bytes already in flight. A session establishment that races lock commit either sees the lock in its authoritative predicate or conflicts with the revocation generation. The old token's claims are not trusted as current roles or lock state.

A monitor heartbeat is accepted only after a fresh authoritative backend watermark round-trip for its enrolled serving generation; a local timer echo cannot establish continuity. Generation keys cover set-valued locks and roles so insertion races are fenced. Administrative cancellation waits at most 5 seconds before returning the committed operation with an incomplete acknowledgment result. Removing an unresponsive replica from a membership list is not physical fencing; absent cancellation proof, it cannot satisfy the success barrier.

<a id="d02"></a>

### D02 — Auth/session trust and credential authority

**Current seam and defect.** `services/auth/src/handlers.rs::create_web_session` accepts a body-only `WebSessionReq`, while `AuthState.web_sessions` is a backend-backed `pw_websession::SessionManager`; that route is mounted beside certificate-authenticated routes in `services/auth/src/lib.rs`. This is the reproduced authority mint path. `pw_identity::identity_from_trusted_header` is valid only when `services/proxy/src/auth_proxy.rs::handle_auth_conn` has terminated mTLS, stripped inbound `X-Pathward-Verified-Cert` and `X-Pathward-Client-IP`, and injected the CA-verified certificate and peer IP. A direct Auth listener cannot treat those headers as proof. The design keeps public login/bootstrap reachable, but makes it an authentication-flow output rather than an authority input.

Introduce the **proposed** immutable `AuthContext` in `crates/identity/src/lib.rs`; it contains verified subject, roles, traits, connector identity, authentication strength/MFA facts, source binding, credential expiry, and a flow/transaction identifier, with no public constructor from HTTP JSON. A verified mTLS transport adapter constructs it from possession-checked TLS state; the proxy adapter constructs it from the proxy's already-authenticated mTLS connection and its stripped metadata, then the flow module resolves current user/account/role/lock policy. The private Rust constructor is not itself proof at an HTTP boundary: only TLS state or a server-verified, single-use backend flow grant may create the context. Every privileged handler consumes this value, never `username`, `roles`, `traits`, TTL, connector, or MFA fields from a caller body.

The direct listener must not become a second trust framework. It either requires client certificate authentication in the listener's TLS config and passes the verified certificate object to the same adapter, or is disabled for privileged traffic. It must not accept a copied PEM/DER, source-IP header, or bearer as proof. The public login endpoints (`login_tokens`, SSO/OIDC transaction completion, local/MFA flow) may run without a pre-existing client certificate, but only their completed transaction records can authorize session issuance. `crates/sso/src/transaction.rs::LoginTransactionStore` remains the single-use state machine: bind state, redirect/nonce/PKCE and connector identity, then atomically consume the transaction and derive claims from the verified IdP result plus explicit `pw_sso::map_roles`; empty/unmatched mapping denies. A browser cannot choose the subject, roles, connector, lifetime, or MFA result.

The existing `crates/websession/src/lib.rs::SessionManager` owns the proposed `SessionAuthority` methods directly; no second wrapper module is introduced. Its `issue` accepts only `AuthContext` and a server-side policy result. The local/SSO flow is the producer: after verified connector claims and atomic `LoginTransactionStore` consumption, it writes a single-use backend grant/context that the session endpoint consumes; no public body can mint one. It resolves roles/traits and connector from current authoritative state, clamps lifetime to credential effective expiry, policy caps, and MFA scope, and persists the session before returning its cookie. `renew` re-reads the record and current account/policy, never trusts JWT claims or a client `renew` flag, and cannot revive a deleted/deactivated account. `get/revoke` require the caller's context and either same subject or an admin scope; arbitrary session IDs are not a lookup oracle. Session validation keeps signature filtering followed by authoritative backend record lookup, and additionally checks a deployment cutover generation stored in backend. On activating the remediation, atomically increment the generation and revoke/delete all existing session records before protected traffic is admitted; each replica refuses a stale generation. This invalidates every old cookie, not only the process that saw the migration.

The proxy→Auth hop uses only the existing authenticated mTLS channel and stripped/reinjected metadata; no second signed-token or envelope protocol is introduced. The direct TLS adapter binds identity to the authenticated connection. Reject malformed framing and expired authentication-flow deadlines; idempotent operation retries follow D01 rather than inventing a new transport nonce protocol. The direct listener is either the same combined server's in-process authority at startup or a separately mTLS-authenticated endpoint; there is no plaintext bypass. Remote join/bootstrap reaches the existing public proxy and receives its scoped identity before any direct privileged listener use. Network location is not authorization.

All success paths that create/renew sessions, issue credentials, alter locks/roles, or change trust call the durable audit acceptance interface before returning success. This is separate from transcript recording. The operation ID is stable across retries and response loss, and audit failure withholds unqualified success while denial/revocation remains effective. Existing bot retry schedules and SSO transaction semantics remain unchanged. No raw private key or certificate blob is accepted as an Auth proof.

All multi-key security transitions use the shared **proposed** backend interface `conditional_batch(Batch { operation_id, checks, writes }) -> BatchReceipt { operation_id, commit_revision, mutations }`, where checks are `Absent`, `Present`, or `Revision` and writes are conditional `Put`/`Delete`; a failed check commits nothing or emits notifications. Watch consumers use `subscribe_after(prefix, cursor)` to establish subscription and snapshot atomically, then consume events carrying commit ID/revision. Overflow, disconnect, or gap emits `ContinuityLost`, invalidates the cache immediately, and requires a fresh authoritative snapshot before admission. A cache lease is never freshness proof.

The session flow has an explicit producer/consumer split. The public browser endpoint receives only a transaction handle; SSO callback verification consumes that handle, validates issuer/audience/nonce and connector mapping, checks the account and lock state, and stores a one-use grant containing the server-derived `AuthContext` facts and a grant expiry. The session endpoint consumes the grant and writes the generation-bound session, issuance receipt and audit intent in the same conditional batch, checking grant expiry and current account/policy revisions. A response loss is resolved by operation ID, not by accepting the caller's replayed claims. Local login uses the same producer shape, with a server-controlled verifier replacing the external connector. This keeps public login available without granting it session mint authority.

Direct Auth startup is ordered to avoid a bootstrap cycle: a combined server constructs its in-process verifier/authority from durable local CA and backend state before binding the direct listener; a separately deployed Auth process binds only an mTLS listener whose client CA and service identity are already configured. A new remote node or leaf contacts the existing public proxy, completes the governed join, receives a scoped identity, and only then uses the direct endpoint. Readiness is false until the listener's trust bundle, backend freshness, and cutover generation are loaded. There is no startup interval in which plaintext headers can mint authority.

Direct Auth privileged traffic is TLS-only when enabled. For the combined-server deployment, the proxy→Auth adapter calls the same verified authority in process and does not expose a private plaintext HTTP bypass. For separated deployment, the adapter uses explicitly enrolled proxy-service mTLS; only that role may carry forwarded end-user metadata. An ordinary node/bot/user certificate cannot impersonate a proxy. Login grants are bound to the initiating browser transaction/session, expire after 60 seconds, are single-use, and require the existing CSRF/redirect/nonce checks; possession of a guessed grant ID is not authentication.

<a id="d03"></a>

### D03 — Credential attenuation, MFA ceremony, joins, and account lifecycle

`services/auth/src/handlers.rs` already has the right broad credential families: `issue_tls`, `issue_ssh`, `issue_jwt_app`, bot impersonation, app-scoped issuance, delegated Pathways issuance, and MFA issuance. The design makes their common policy gate deep rather than duplicating checks. The **proposed** `CredentialAuthority::derive(parent: AuthContext, request: DerivationRequest)` resolves authoritative account, role, resource, cluster, app, delegation grant, lock, MFA scope, and remaining lifetime, then emits a typed issuance request to `pw_ca::Issuer`. `DerivationRequest` does not contain an override for subject or authority; requested roles/traits/principals are attenuation requests and are accepted only when explicitly permitted by the server-side grant. For a non-renewable or bounded parent, `child_expiry <= min(parent_expiry, policy_expiry, requested_cap)` and `renewable=false` regardless of endpoint name or `renew` input.

Preserve the approved bot transition: renewable bot certificate plus matching bot record and generation/instance state may produce an impersonated non-renewable identity, and only that identity may produce an app credential. A literal subset check is insufficient: the bot record's delegation grant authorizes bot→impersonated→app, while current lock and policy checks remain authoritative. Every issuance binds resource/cluster/app/session/audience and MFA claims to the CA-signed child. `pw_ca::TlsCertReq`, `SshUserReq`, and `JwtAppReq` remain the implementation adapters, but callers cannot populate them until the authority gate returns a validated request. Audit acceptance is part of issuance transaction outcome; a lost response is reconciled by stable operation ID and never causes a second unconstrained mint.

For WebAuthn, retain `pw_webauthn::verify_assertion` checks for RP ID, origin, challenge, type, signature, and counter, and add required UP and configured UV checks from authenticator flags. The **proposed** manager operation `verify_and_consume(user, challenge, response, ceremony_id)` performs cryptographic verification and one backend atomic conditional batch: challenge exists, is unexpired, unused, and belongs to the user; credential counter equals the expected prior value (with the existing both-zero exception); then mark challenge consumed and advance the counter. A failed conditional commit returns a generic replay/concurrency denial and never issues MFA. Validation may happen redundantly on replicas, but only one commit can win. Failure after validation and before commit leaves no consumed challenge/counter mutation; failure after commit is reconciled by ceremony ID and cannot roll the counter back. MFA issuance creates a same-subject, non-renewable certificate with lifetime capped by the parent and policy and `mfa_verified=true`; the ordinary path never receives that marker. `services/auth` challenge/verify handlers use authenticated flow subject, not body username, except explicitly public challenge bootstrap where no authority is granted.

Join hardening centralizes method/type/name binding in `pw_join::Validator`. `JoinCtx` becomes a typed **proposed** `JoinTarget` with exactly one kind (`node`, `bot`, `relay`, `trusted_cluster`, or `kubernetes_service_account`) and one canonical name. Static token validation and dynamic `NodeTokenStore::consume` must reject absent, dual, or mismatched node/bot fields before single-use consumption; no unknown-method fallback. `K8sJoinToken::validate` retains structural JWK algorithm selection, issuer/audience/expiry and allowlisted `system:serviceaccount:<ns>:<name>` binding, producing a node-kind grant and auditable subject. The bootstrap path is dependency-safe: trust bootstrap uses the configured root trust anchor and a narrowly scoped join credential, establishes the control-plane identity, then obtains ordinary renewable identity; it never requires an already-issued user session or creates an Auth↔join cycle. Join operation identity and single-use consumption are durable and idempotently reconciled.

Credential derivation records the parent operation, policy revision, requested purpose, and resulting effective expiry. A child request that names a different cluster, resource, app, or audience is not “close enough” merely because its roles are a subset: the grant must name that exact destination. Traits are copied only from the verified parent or an explicit server mapping; callers cannot add labels that alter RBAC interpolation. The CA's active-key overlap is a verifier concern, not permission to extend a credential. Rotation or trust recovery therefore cannot make an already expired child usable.

MFA transaction errors are deliberately asymmetric. Before the conditional batch commits, a backend outage leaves the challenge and counter untouched but returns denial/unavailable without a certificate. After a successful commit, a lost response is looked up by ceremony/operation ID; the same committed result may be returned only to the authenticated same-subject flow and only while its bounded credential remains valid. A conflicting assertion can never consume a second result. Audit acceptance is required for the security-sensitive success, while an audit outage does not undo an already committed lock or permit access to continue.

Account deletion/deactivation is routed through the same lifecycle revocation module as locks. The **proposed** `AccountLifecycle::deactivate` atomically marks the account unusable and writes a revocation generation/tombstone; after commit, all authenticators, session validation, issuance, app/SSH/Kubernetes streams, and federation leaf admissions consult that authoritative state. Browser sessions are deleted/revoked synchronously, and live monitors terminate streams. A race between authentication and deactivation is resolved by the backend conditional admission/revocation batch: no new session can commit after the deactivation revision. Existing lock semantics and bot theft locks remain intact.

Deactivation also covers credentials that do not have a browser record. The authoritative generation is checked by app JWT issuance, SSH certificate issuance, Kubernetes join reuse, federation local reissuance, and Pathways delegated issuance; existing streams consult the guard. A stale replica may still answer a read, but it cannot commit an admission whose expected account revision is older than the tombstone. This is a fencing rule, not an eventual cache convention. Emergency denial is allowed to proceed when audit storage is unavailable, with the incomplete administrative outcome reported and reconciled later.

The proposed derivation implementation lives in `services/auth/src/credential_authority.rs`. `AccountLifecycle` belongs to the existing Auth/account-management integration, consuming D01 revocation primitives. Kubernetes service-account is a join method, not a second simultaneous node identity: method validation yields exactly one node-kind target grant.

<a id="d04"></a>

### D04 — SSH principals and OS execution

`services/ssh/src/lib.rs`/`DESIGN.md` correctly validates SSH certificate signature, CA, validity, type, and requested login principal. `services/auth/src/handlers.rs::issue_ssh` currently accepts arbitrary body principals after only caller lock checking; host issuance has the analogous issue. The issuance gate must authorize each requested user principal against the resolved account's allowed login targets, and each host principal against the enrolled node identity and host-principal policy. Empty user principals default only to the verified account name; an empty/alternate host principal is not an implicit wildcard. The resulting SSH certificate is issued through `SshUserReq`/`SshHostReq` only after all requested principals pass, with TTL bounded by parent and policy. A copied certificate still fails signature/key-possession verification at SSH transport.

The **proposed** `OsIdentityResolver` is a narrow deep module in `services/ssh/src/lib.rs` with `resolve(login) -> ResolvedAccount` and `prepare_exec(resolved, command) -> PreparedCommand`. It performs canonical account lookup, rejects unknown/root-disallowed accounts, obtains UID, primary and supplementary groups, home, authorized shell, and a constrained environment, and returns an owned immutable launch plan. The launch plan invokes `/usr/bin/setpriv` with explicit `--reuid <uid> --regid <gid> --groups <gid-list> --reset-env`, clears inherited ambient/inheritable capabilities with `--ambient-caps=-all --inh-caps=-all`, and invokes an absolute `/usr/bin/env -i` after transition to install only account-approved `HOME`, `SHELL`, `USER`, `LOGNAME`, a fixed `PATH`, and a validated `TERM` for PTY use; the command is passed as an argument to the authorized shell, never interpolated into a privileged wrapper. `setpriv` is the selected Linux privilege boundary (`/usr/bin/setpriv --help` documents `--reuid`, `--regid`, `--groups`, and `--reset-env`). Missing binary, unsupported platform, lookup failure, or nonzero launcher setup denies rather than silently running as the daemon. The resolver verifies the account home and shell before launch and checks the child's reported status.

The actual Pathways guest entrypoint is `bins/pathway-agent/src/main.rs`, which calls `pw_ssh::server::serve_ssh`/`serve_ssh_recording`; the shared `services/ssh` implementation supplies the resolver and setpriv launch plan inside the guest, with guest-local account policy and no host/control-plane identity leakage. A guest image without `/usr/bin/setpriv` or the required account database fails closed, but the authorized positive path is implemented wherever the guest image supplies that standard util-linux binary.

Principal authorization is checked twice for different reasons: issuance proves the caller is allowed to request the principal, while SSH transport proves possession of the issued key and validates the requested login against the certificate's principal list. Neither layer treats a username supplied in a channel request as sufficient. The launch plan's immutable environment allowlist prevents client-provided `PATH`, loader variables, or alternate shell values from escaping account policy. A failed setpriv invocation, home directory change, shell validation, or child setup aborts before user command execution, and the error is auditable without exposing command secrets.

Resolve supplementary groups with the safe account-database API, and use `--clear-groups` when the authorized supplementary set is empty. Start the launcher with a cleared environment; never inherit loader variables, daemon credentials or open privileged descriptors. The account-owned launch command changes into the resolved home before executing any user command; a failed chdir aborts. Exec, shell, PTY and supported subsystems share this path. The session owner terminates and reaps the entire child process group on cancellation, not just its immediate shell. The [util-linux setpriv contract](https://man7.org/linux/man-pages/man1/setpriv.1.html) specifies that failed privilege setup does not run the target program (exit 127); qualifying images must include this non-setuid launcher and its required account data. Additional sandbox/no-new-privileges policy is not silently imposed on otherwise authorized OS accounts.

Before user execution, create a dedicated child session/process group with `setsid` (and attach the PTY as its controlling terminal when applicable). Retain the exact PGID under the session owner, distinct from the daemon's group. Session/group setup failure aborts before user code. Cancellation signals that group and reaps owned children without signaling the daemon or another session. Qualification includes shell-spawned grandchildren and PTY/subsystem paths; sharing the daemon process group is never an acceptable fallback.

<a id="d05"></a>

### D05 — Application JWT, TLS, HTTP framing, and live sessions

`services/app/src/relay.rs` re-verifies app certificates and derives `RouteToApp`; the current `AppBridge` stores one static `app_jwt`. Replace it with an `AppAssertionProvider` fed by verified proxy admission, not a user-side key. Proxy app admission terminates and verifies end-user TLS or consumes the validated browser-session flow, then calls Auth over proxy→Auth mTLS with stripped verified caller context and the exact app/session grant. Auth derives and signs a scoped ES256 JWT; the proxy passes it over the authenticated target tunnel to `AppBridge`. The relay never receives a CA private key, claims user-key possession or accepts a client JWT as authority. Generate exactly one fresh assertion per HTTP request, with verified subject, roles/traits, app, audience, session ID, issuer, iat/exp and expiry bounded by the credential/session. Upstream validators verify signature and all audience/app/session/expiry bindings.

Use Hyper's decoded HTTP/1.1 streaming body and backpressure path, as already used by workspace proxy/auth dependencies, rather than extending byte-by-byte parsing. The supported contract is HTTP/1.1 with `Content-Length` or decoded chunked bodies, bounded to 64 KiB headers and a configurable body limit defaulting to 64 MiB, with 64 KiB read/write buffers and 60-second idle timeout. Conflicting `Content-Length`, `Transfer-Encoding` plus length, malformed initial framing, oversized headers/body declarations, HTTP/2 prefaces, and `CONNECT` or upgrade/WebSocket requests are rejected before upstream connection/request headers are sent. Header parse/connection timeout is 10 seconds, TLS/connect timeout 10 seconds, response-header timeout 30 seconds, and total operation deadline defaults to 15 minutes and is additionally bounded by the session/credential lifetime. For a malformed chunk discovered after decoded bytes were forwarded, close both client/upstream sides, record the operation ID, and refuse any next request on that connection; do not claim zero bytes were forwarded or attempt resynchronization. Streaming remains bounded and backpressured rather than fully buffered.

`AppSpec` URI parsing remains the routing source, but `https://` routes use a rustls connector with configured CA roots, certificate-chain verification, hostname/SNI verification, and the 10-second handshake/connect deadline; there is no insecure verifier or plaintext retry. `http://` remains explicit plaintext support only where configured. Reserved branded assertion and forwarding headers are stripped case-insensitively from every request and rewritten from verified context. Host and forwarded-proto values are derived from the trusted route/upstream contract, not inbound headers. A nonempty per-request JWT is mandatory for HTTP app requests; missing Auth mTLS, a failed issuance call, or an expired token is an admission failure.


On session establishment, the proxy/relay checks authoritative account/lock/revocation state before channel creation, records a durable session operation, and establishes monitor continuity before declaring ready. The **proposed** `SessionGuard` combines expiry timer, cancellation token, lock/account watcher, and backend freshness generation. Its watcher heartbeat is 1 second and its continuity deadline is 3 seconds solely to detect a dead peer; it is never a cache lease or permission to use stale state. Any explicit watch loss, reset failure, monitor closure, or authoritative-read failure invalidates/cancels the stream immediately. Lock success requires synchronous invalidation plus cancellation ACKs from serving replicas (or demonstrably expired/fenced membership); the lock commit remains even if an ACK fails and the operation reports degraded/error. Valid short-lived credentials remain usable until effective expiry or an explicitly configured safety cutoff; the 30-second value is renewal lead time, not a universal access cutoff. `services/app/src/session.rs`, proxy live paths, SSH, federation, and Pathways use the same guard semantics through adapters. Session end deletes tracking records idempotently only after child/channel cleanup ownership is retained. A lock/deactivation completed on another replica denies the next validation and terminates existing streams without waiting for certificate expiry.

HTTP admission is likewise tied to the guard rather than only to the certificate's `not_after`: a lock, deactivation, policy revision loss, or trust continuity loss cancels the in-flight request and closes its upstream. The forwarder does not buffer an entire unbounded upload to make framing safe; it applies declared limits while preserving backpressure. If the protocol cannot be represented safely by the selected Hyper adapter, rejection occurs before the upstream receives request bytes and is recorded with the operation ID.

The app assertion is intentionally not a bearer replacement for the client certificate: it is audience- and session-specific, short-lived, and generated only after the relay has authenticated the route. Reusing a keep-alive connection therefore does not reuse authority blindly; each request is checked against the guard and receives an assertion whose expiry cannot exceed the remaining session. Upstream response parsing applies the same bounded framing rules as requests, and cancellation closes both sockets while retaining the operation record for audit/reconciliation.

This moves any existing TLS-passthrough app ingress to explicit verified admission; a proxy that only forwards opaque TLS bytes has no user proof and cannot request an assertion. Update both ends of the authenticated app tunnel to carry the app/session-bound assertion and immutable route context. AppBridge verifies the trusted sender and exact binding; it never interprets an arbitrary client header as that tunnel metadata. Each HTTP request gets one freshly authorized assertion; no cross-request token cache is introduced in this cutover. A late streaming body-limit overrun closes both sides just like late chunk corruption; only header/declaration violations are guaranteed to reject before forwarding.

<a id="d06"></a>

### D06 — Federation verification and required leaf-local reissuance

The current `crates/federation` trust store deliberately separates root user/host CAs from leaf host CA and maps root roles through a leaf-owned `RoleMap`; `services/auth::issue_tls_cluster` adds `route_to_cluster`, while proxy routing currently checks tunnel availability. Preserve one-directional trust and rotation overlap, but do not treat an authenticated root tunnel as end-user authorization. A leaf admission adapter first verifies the forwarded user certificate's signature, chain to a currently authorized root user CA, validity, intended root/leaf cluster and resource route, identity constraints, and current trust record. It rejects stale/offline trust once the authorized retirement bound has passed; archived material remains for historical inspection only.

The **proposed** `LeafAdmission` then maps root roles to local roles using the stored `RoleMap`, resolves leaf resource/app policy, lock/account state, MFA requirement, limits, expiry, and audit readiness, and performs the same target-side authorization as a direct local request. Empty role-map output denies. Root-side cluster admission remains an additional gate, never a substitute. Route, ALPN, resource kind, and target port are validated before opening the leaf connection; unsupported combinations fail closed.

Required destination-local reissuance is explicit: after root proof and leaf-local authorization, the leaf mints a short-lived **leaf-local** app/user credential with its own CA, exact local subject/roles/traits mapping, target audience/resource/session, MFA and expiry reduced to the incoming effective lifetime. The leaf forwards only that local credential/context to its app/SSH/Kubernetes target; it never forwards a root-signed user certificate as final target authority, and it never accepts a raw private signing key/cert blob as proof. The leaf credential's operation ID links root proof, local decision, issuance, target start, and audit acceptance. Reissuance failure or durable audit failure prevents target connection. During CA overlap, both authorized roots work; after retirement, a disconnected leaf denies until authenticated trust recovery obtains the committed phase.

These seams keep complexity behind deep interfaces and leave callers with one auditable admission contract.

Federation join remains a two-sided durable operation: root validates bounded leaf host CA bundle and consumes a single-use federation token only after structural validation; leaf persists the accepted root public user/host CAs and role map without clobbering an existing record. Bootstrap must not call ordinary user session minting. Revocation/deactivation/lock checks apply on both sides and to live tunnels through `SessionGuard`; delete/disable trust terminates affected streams. A leaf must not infer success from transport establishment, reconnect, or stale watcher cache. A05 proves authorized routed app success, forged/expired/wrong-root/wrong-target denial, local role/MFA/lock/limit/audit denials, overlap, required local reissuance, and unsupported ALPN failure.

Trust records carry an explicit phase/revision and retirement deadline. A leaf that has lost continuity cannot continue using its last cache merely because the tunnel is still cryptographically open: it invalidates admissions immediately on continuity loss and denies once the committed retirement bound is reached. Recovery fetches the current public trust phase over an authenticated root/leaf channel and verifies the returned revision before installing it. Historical CA material may remain available to inspect old recordings, but verifier selection for current target access is phase-gated. Local reissuance consequently gives the leaf a clean revocation and expiry point even when the root's original credential has a longer lifetime.

<a id="d07"></a>

### D07 — Supervision, expiry, readiness, and recovery

#### Failure ownership

Current lifecycle types in `crates/lifecycle/src/lib.rs` already provide closed `FailureClass`, retry policy/schedule, cancellation, and secret-free `LifecycleStatus`. Current connector supervision (`crates/connector/src/supervisor.rs`) separates bot, application, and forward tasks; tunnel supervision (`crates/tunnel/src/supervisor.rs`) owns identity, relay, heartbeat, and shutdown. The design preserves these owners and makes their terminal outcomes causal.

Every spawned authority-maintenance task has one owner and one join path: SSO transaction cleanup, policy/CA/lock watchers, recording flush/retention, remote trust refresh, relay/leaf maintenance, and enabled Pathways cleanup. A child returning unexpectedly is classified as `FailureClass`, published as unhealthy/unready, and propagated to the serving supervisor. Normal cancellation is the only successful shutdown path. Panic/JoinError, impossible state, malformed authority, and expired credential are nonzero terminal failures; backend outage is recoverable only while readiness is false and retry policy remains active. Supervisors do not blindly restart a permanent identity or generation failure.

Error hierarchy is nonzero and causal: `DependencyUnavailable` (retryable, unready), `Timeout` (retryable within policy), `ProtocolViolation` (terminal), `IdentityRejected`/`GenerationRevoked` (terminal and never implicit rejoin), `AuthorityStale` (deny/unready until reset), `CredentialExpired` (terminate dependent access), `AuditUnavailable` (withhold sensitive success), and `OwnedTaskFailed { operation, source }` (propagated). Errors carry operation and endpoint labels but no secrets. Bounded shutdown retains the governed default 30 seconds; cancellation propagates to children, then joins them. Failure after the bound is reported nonzero with owned-resource diagnostics.

#### Retry and expiry contracts

Connector bot retries remain exactly 1, 2, 4, 8, 16, 32, and 60 seconds, terminating after the seventh failed attempt; no jitter changes this contract. Each application slot has an independent schedule and uses the current bot snapshot, retaining last-valid credentials only until their source expiry/safety cutoff. Application refresh starts at least 30 seconds before certificate expiry (`REFRESH_BEFORE_EXPIRY` in `crates/connector/src/applications.rs`). A refresh outage never extends expiry; at cutoff the slot is unready and the old credential is removed from use.

Relay reconnect in `crates/tunnel/src/connection.rs` uses the existing full-jitter `RetryPolicy::relay()` independently per endpoint. Fleet staggering is outside the fixed bot intervals. DNS, TCP, TLS, and SSH deadlines already exist in `RelayDialDeadlines`; every value is separately bounded. A successful reconnect means a new authenticated session, never replay of an interrupted byte stream. Connector and relay cancellation wins over retry waits. Source certificate `not_after`, not a configuration TTL alone, is the authority for expiry. The 30-second application refresh lead is a replacement opportunity, not a universal access cutoff: a still-valid short-lived identity remains usable until its effective source expiry or an explicitly configured earlier safety cutoff.

Readiness is a conjunction of authoritative state freshness, authenticated connectivity, usable credential lifetime, and required owned tasks. Liveness only means the process responds. During a recoverable backend outage, health reports unready with a bounded retry indication; it does not claim healthy serving and does not create an unconditional restart loop. After restart, durable operation and trust state are loaded before readiness. A failed generation/revocation check cannot rejoin merely because the network returned.

#### Failure matrix

The supervisor classifies failures before deciding recovery. A timeout resolving a relay endpoint or opening a backend connection is retryable and makes readiness false. A malformed certificate, revoked generation, impossible phase transition, or monitor protocol violation is terminal and emits a nonzero causal result. A credential reaching source expiry is not a dependency outage: it cancels dependent work immediately and waits only for a newly issued credential that passes validation. A child task that returns `Ok(())` without cancellation is an owned-task failure, because “completed” is not equivalent to healthy maintenance. Join errors preserve the original operation label and become nonzero.

Shutdown is a separate state transition. The supervisor cancels the root token, stops accepting new work, waits up to 30 seconds for owned relay sessions, record flushes, monitor joins, and cleanup, and then reports any remaining ownership. A normal signal with a task that cannot finish remains a successful process shutdown only if the contract explicitly records forced cleanup; an unexpected task failure never gets rewritten as normal shutdown. Readiness is withdrawn before cancellation so no new request is admitted during teardown.

The retry owner stores attempt count and next deadline, and each endpoint/application receives an independent schedule. On cancellation, no further attempt occurs. Full-jitter relay delays are sampled independently from each endpoint's bounded policy; fixed bot delays remain deterministic. Backoff itself never changes an authority generation or bypasses a revocation. On restart, a persisted identity's generation and expiry are checked against authoritative state before reconnect; a lost local credential does not trigger an implicit new join when the generation is revoked.

<a id="d08"></a>

### D08 — CA rotation and retirement

`crates/ca/src/lib.rs` currently persists key material by class and returns all active keys, keeping prior keys active during overlap. Make rotation an explicit durable phase machine per CA class: `Stable(old_generation)`, `Prepared(new_generation)`, `Committed(new_generation, overlap_deadline)`, `Retiring(old_generation)`, and `Retired(new_generation)`. Seal private material at rest. The phase record includes generations, public verification material, operation ID, one hard overlap/retirement cutoff, a separate cleanup/convergence deadline and status. Commit it through `conditional_batch` before publication. The hard cutoff governs both old signing and live authentication trust; cleanup state never extends it.

Rotation sequence: generate and seal new material; persist `Prepared`; distribute/refresh verifiers and signers; atomically commit `Committed`; collect authenticated convergence acknowledgements from serving replicas and enabled leaf/client roles. At the overlap deadline, stop old signing and reject the old key in every live authentication verifier, irrespective of cleanup progress or missing acknowledgements. Historical public material may remain solely for recording verification and never enters live verifier key sets. Restart resumes the durable phase and enforces its absolute cutoff, never guesses from key order.

A disconnected leaf cannot continue trusting a retired key merely because it has a cached root. Before accepting a request after its local deadline, it must obtain current trust through an authenticated recovery path using a still-authorized transport/bootstrap identity and current trust anchor. Recovery is not signed only by the retired root. If current phase cannot be authenticated, the leaf denies and remains unready. During overlap, both active roots are accepted only for explicitly authorized protocol and validity windows; end-user verification and leaf-local policy still apply.

Refresh workers are supervised and report convergence. A failed refresh prevents ready status. Failure before commit leaves old authority; failure after commit preserves the committed phase and retries distribution/cleanup, never rolls back evidence. Each transition has a unique operation ID and mandatory audit event. Default overlap is 24 hours; the optional 30-minute post-cutoff recovery/cleanup deadline bounds operational convergence only and grants no old-key signing or authentication. Deployments configure finite positive durations; credential expiry remains an independent earlier bound.

#### Rotation failure handling

Rotation uses independent live-phase and recovery anchors. Signed trust views have finite `valid_until` (default five minutes) and refresh at least every 60 seconds. Once an overlap cutoff is committed, every view that permits the old key has `valid_until <= overlap_deadline`. Commit must reject a cutoff earlier than any previously issued old-trust view's maximum bound; the approved overlap cannot later be silently extended. Thus offline verifiers deny old trust no later than the same hard cutoff, including views obtained just before the rotation began. Independently enrolled/persisted recovery trust authenticates phase retrieval over leaf mTLS but cannot authorize end-user access. A response signed only by the retired root cannot recover live trust. Unauthenticated recovery or uncertain time leaves the leaf unready and denied.

Failure before `Prepared` leaves no advertised new key. Failure after `Prepared` but before `Committed` leaves the old active phase and a recoverable prepared record; the new key is not accepted for authentication. Failure after `Committed` must never roll back to old authority: all replicas load the committed record on restart, continue overlap or retirement processing, and publish unready until refresh obligations are met. Failure while retiring old material records `Retiring` and retries removal. A clock anomaly cannot extend overlap beyond the persisted absolute deadline; if time cannot be trusted, the verifier chooses the safer denial state.

Convergence acknowledgement is scoped to a generation and replica identity and expires with the phase. A stale acknowledgement from an earlier rotation cannot satisfy a later one. Leaf acknowledgements prove trust material is installed, not that a forwarded user is authorized; destination-local certificate reissuance and local role/lock/MFA checks remain required. Historical verification has a separate key lookup path and is auditable; it cannot call the live verifier's acceptance routine.

<a id="d09"></a>

### D09 — Durable audit and recording

`crates/audit/src/lib.rs` currently has `AuditEvent`, `Log`, a bounded `BufferLog`, and `BackendLog` append keys based on millisecond plus sequence. The durable contract strengthens identity and acceptance. A security event has globally unique `event_id` (UUID/random plus issuer instance), `operation_id`, event type, actor/resource identifiers, committed state revision, timestamp, and secret-free structured fields. `operation_id` is stable across retries and restarts; `event_id` is stable for one logical event. `BackendLog::emit` uses a typed append-if-absent batch, never overwrites an existing event, and retries of the same operation return the prior durable receipt. Same-millisecond concurrent writers therefore remain independently retrievable.

The mandatory success point is durable acceptance, not enqueue, local buffer insertion, or a warning. Session admission, credential/delegation issuance, trust/CA transitions, role/lock changes, and Pathways create/delete transitions must complete their state commit and mandatory audit acceptance according to an explicit adverse-failure matrix. If state commit succeeds but audit fails, return a typed degraded/unknown administrative result, deny subsequent sensitive use where safe, and retain a durable outbox/event intent for recovery without secrets. If audit succeeds but the response is lost, retry with the same operation ID and return the existing receipt. If state transaction fails, emit no success event; if a denial/lock safety action takes effect while audit is unavailable, keep the denial and report incomplete evidence. Audit diagnostic events remain separate from configurable transcript recording.

Issuance results contain references and metadata only, never private keys or bearer tokens in audit fields. Ownership of an issuance result is explicit: release is authorized only after durable audit acceptance; public outcomes/status are recoverable by operation ID, while an indeterminate server-generated secret requires fresh authenticated reauthorization rather than blind re-release. Audit writes are append-only; retention or archival cannot mutate event identity.

Recording remains governed by `pw_session::Recorder` and the durable implementation in `crates/recording/src/recorder.rs`. Disabled mode remains a true no-op. Best-effort mode allows the session to continue after recording failure but marks the recording interrupted, emits a failure audit event, and never claims completeness. Strict mode refuses initial I/O or terminates when persistence cannot be acknowledged. A no-op sink cannot satisfy strict enabled recording.

`BackendRecorder` owns every unacknowledged chunk until durable acknowledgement. Per-session state serializes writes and close; a bounded byte buffer (default 64 KiB) and the existing two-second flush interval apply independently of new writes. An idle timer flushes pending bytes at two seconds. On flush failure, data remains owned for retry; retry is finite and cancellation-safe. Capacity exhaustion is an explicit unrecoverable recording failure (strict terminates; best-effort closes as interrupted and audits failure), never silent eviction. Close transitions to `Closing`, flushes all data, durably writes the final index and close reason, and reports success only after acknowledgement. Crash recovery (`recover_interrupted`) marks active indexes interrupted after recomputing durable chunks. Retention claims/deletes via revision CAS and audits only actual deletion. Resource ownership ends only after acknowledged close or an explicit unrecoverable outcome.

#### Acceptance and migration proof

A06 must overflow memory/SQLite watchers, interrupt Postgres LISTEN across processes, and race positioned subscription with writes, TTL refresh, and deletion; evidence shows explicit continuity loss, snapshot recovery, no stale admission, and no phantom delete. A07 locks/deactivates on another replica while browser and live streams run; evidence shows synchronous cookie denial, guard cancellation, and monitor closure fail-closed. A08 injects child/task failures and normal shutdown; evidence shows causal nonzero failure, bounded joins, and false readiness during dependency outage. A09 advances controlled time through cutoff and outage, proving no expired use and exact connector schedule/full-jitter relay independence. A11 interrupts rotation around each phase commit and restart, proving only committed phases are exposed, retired keys fail, and disconnected leaves require authenticated recovery. A12 concurrently restarts audit writers, loses responses, fails audit/recording flush and close, idles a pending recorder, exhausts capacity, and exercises disabled/best-effort/strict behavior. These are actual backend/process/stream paths, not helper-only tests; each report maps to REQ-017–027 and REQ-032–038.

#### Evidence and adverse outcomes

Mandatory audit is coupled to operation state but not to transcript bytes. For each sensitive operation, the durable record includes `operation_id`, state transition outcome, backend commit revision, audit event ID, and release authorization state. The event never includes a private key, bearer token, raw certificate private section, recording bytes, or unredacted error. A recovery worker can complete a missing audit event from this metadata and can determine whether release was authorized without asserting that a caller received a secret after a lost reply.

Enforce release in data, not only in the response handler. The state/operation batch creates a non-releasable audit intent with `release_authorized=false`. `Log` appends the stable, immutable event and conditionally marks that exact operation/phase `release_authorized=true` in one durable backend batch, checking the current authority revisions and expiry again. With the existing same-backend log, state, event and marker may commit together; a partial event/marker commit is prohibited. Session validators, credential/result retrieval, CA publication and Pathways external-effect workers all reject or wait on a false marker. A durable Pending record alone cannot start a runtime or grant access. Signing/provisioning requires its own durably accepted effect-authorization event before the external call; publishing the resulting credential/readiness requires the corresponding outcome event and release marker. Retries preserve IDs and cannot forge success from an intent. Denial, lock, revocation and safety cleanup are explicitly effective without a release marker; audit outage must never undo or delay them.

The adverse matrix is explicit:

| State commit | Audit append | Caller result | Recovery |
|---|---|---|---|
| not committed | not accepted | denied/failed | no success event |
| committed | accepted | success with receipt | none beyond normal retention |
| committed, release unauthorized | unavailable | unavailable/degraded; no usable session, credential release or provisioning | retain intent; atomically append evidence and authorize release only after fresh authority checks |
| committed lock/denial | unavailable | denial remains effective; report incomplete evidence | append safety event when sink recovers |
| accepted audit, response lost | unknown to caller | retry by same operation ID | return existing receipt, never duplicate |

For issuance with an external signer, a durable operation intent and audit metadata are required before any signing effect; signing before intent is prohibited. The intent records a hash/reference to the requested public outcome, never secret material. A crash after signing but before durable state leaves an indeterminate server-secret result: do not return it or retry blindly; mark the operation failed/needs reauthentication and revoke/expire any orphan. A crash after durable state but before delivery lets a caller obtain a recoverable public certificate/status and perform a fresh authenticated secret retrieval only under the operation's release authorization. Exactly-once secret delivery cannot be guaranteed across a lost reply, so the system never claims it; audit stores no secret and records only release authorization and outcome.

Recorder ownership has an analogous matrix. A successful chunk write transfers ownership to durable storage; a failed write keeps the bytes in the recorder. A process cancellation first attempts bounded flush (default 5 seconds total close budget, with 1-second retry intervals), then marks the index interrupted if acknowledgement cannot be obtained. `close` is idempotent by recording operation ID and close state: repeated close after durable completion returns the same success, while close during unresolved failure reports that failure. A timer task is owned by the recorder supervisor, and its exit invalidates the recorder rather than silently disabling the two-second bound. Flush retries have a finite 30-second lifetime per pending chunk before explicit unrecoverable failure; the 64 KiB per-session buffer and 1024-event audit/change buffers are hard caps, not unbounded queues.

Best-effort mode records an interruption reason and emits a failure audit event when possible; if that audit is itself unavailable, the session still does not claim a complete transcript. Strict mode treats failure before first durable write as admission failure and failure later as stream termination. Disabled mode constructs no persistence path and performs no transcript writes, while mandatory security audit remains independent. Retention only deletes a CAS-claimed finalized record and its chunks; it never treats host absence or timeout as durable destruction. These distinctions make A12 observable without changing approved recording defaults.

#### Migration and compatibility cutover

The old unpositioned watch protocol cannot coexist with the new security mutation path. During migration, a process advertises a protocol generation in backend metadata; a new consumer refuses to use an old watcher, and an old consumer must be drained before enabling lock/role/CA mutations. There is no rolling compatibility shim that silently treats a broadcast as complete. Memory and SQLite remain single-instance deployments for cross-replica claims, while still implementing reset semantics for local lag. Postgres is the required multi-instance adapter for A06/A07 evidence.

The same fail-closed cutover applies to CA phases and lock acknowledgements. A process that cannot understand phase generations, operation receipts, or guard fencing is not a serving member. It is removed from the authority membership set before a security mutation is declared successful. This is an incompatibility failure requiring operator action, not an availability reason to retain old acceptance behavior.

<a id="d10"></a>

### D10 — Real runtime, trust topology, and isolation (REQ-039–042; A13)

#### D10.1 Qualified topology and privilege split

The supported production topology is deliberately narrower than the current registry suggests. The control plane (`services/pathways`, `crates/pathways`, and the Auth/Proxy process) owns authorization, durable Pathway records, quotas, delegated identity issuance, audit admission, and the remote host registry. It does not receive a host's Firecracker Unix socket or a guest's network interface. A separately deployed `pathways-host` runs on a Linux machine with KVM, `/dev/kvm`, the Firecracker executable, a dedicated runtime directory, and the minimum network privileges needed to create and tear down TAP devices and their isolated forwarding namespace. The host agent dials outbound through the existing mTLS tunnel and exposes no listening port. The control plane never runs a privileged VM operation merely because the local process is privileged.

The host service account is not the control-plane account. Host bootstrap is a one-time, operator-mediated enrollment that yields a host-scoped certificate whose identity is bound to the registered host name, backend, labels, and generation. The host process may access only its own runtime directory, its own Firecracker API sockets, and the kernel facilities explicitly required by the selected profile. Firecracker is launched as a child in a dedicated cgroup/namespace with a private rootfs and no host control-plane filesystem. The control plane's unprivileged Pathways service, host agent, and guest agent are separate privilege domains; each transition is explicit and authenticated.

The required reference profile is `firecracker` with `kernel_rootfs` image, `tap` network, tunnel readiness, delegated short-lived identity, and restricted egress. `mock` remains registered and fully useful for deterministic conformance tests, but is test-only and cannot be selected by a production profile. Cloud-Hypervisor, QEMU, Kata, and other adapters may remain advertised only where their capability profile is actually qualified; an adapter must not claim restricted egress, isolation, image kinds, or tunnel readiness solely because the trait has a method for it. Unsupported combinations fail before allocation. `PATHWARD_PATHWAYS_ENABLED=true` in production requires an explicit qualified-profile file (backend, host labels, privilege checks, image catalog, egress mode) plus a signed, revision-bound qualification record produced by the dedicated isolated qualification mode. Qualification mode runs the exact host/guest adapter and profile with external ingress disabled and emits the record only after A13/A14 probes; it never substitutes a mock or uses the record to bless a different binary/configuration.

#### D10.2 Narrow deep module seam

`VmBackend` in `crates/pathways/src/backend.rs` remains the deep lifecycle interface. The current six methods (`provision`, `start`, `wait_ready`, `connect_info`, `status`, `destroy`) are retained as the adapter seam, but implementations gain internal operation context and fencing through the proposed `VmOperation` envelope rather than leaking host details into `Orchestrator`. The envelope carries immutable `operation_id`, `pathway_id`, owner, generation, deadline, and cancellation token. A backend must reject stale generations and repeat an operation idempotently. This is proposed interface detail, not an existing API claim.

The remote adapter (`crates/pathways-remote/src/remote.rs`, `host.rs`, and `protocol.rs`) serializes only validated, owner-bound specs and operation metadata. The host RPC must authenticate the host certificate and check host generation on every command; a connected tunnel is not sufficient authority. Commands are bounded, cancellable, and carry a monotonic sequence. Replies distinguish `accepted`, `completed`, `already-completed`, `unknown-after-disconnect`, and `rejected-stale-generation`; a dropped response never becomes success by inference. Existing `HostCommand`/`HostReply` JSON framing is an implementation starting point, but its string-only errors and unbounded dispatch are insufficient for the production contract and must be replaced or wrapped without weakening mock support. The host agent also takes a local flock on its durable journal/runtime root and checks a persisted operation-generation fence before every external effect; a remote generation token alone cannot stop a zombie process that still holds `/dev/kvm`.

The host agent performs a local capability self-test before registering: KVM access, Firecracker version/API compatibility, cgroup/namespace setup, TAP creation/deletion, private runtime directory ownership/mode, image catalog root, and clock/deadline sanity. Registration publishes only the resulting capability profile and a host generation. If any probe fails, the host is ineligible and no create allocates it. Reconnect creates a new generation; old in-flight operations are fenced and reconciled rather than replayed blindly.

#### D10.3 Trust bootstrap and guest credential delivery

The host's control-plane trust anchor is supplied by an operator-managed CA bundle or pinned public key through an explicit file/secret, with ownership and mode checked. `pathways-host` must refuse absent, world-writable, malformed, or changed anchors; it must not use TOFU and must not inherit the host's unrelated system credential store. The host certificate is separately provisioned and private-key possession is required at the mTLS tunnel. Renewal is authenticated against the existing trust chain, bound to host identity and generation, and fails closed when the old generation is revoked. Bootstrap and renewal events are durable/audited on the control plane.

The guest receives only a runtime-scoped delegated identity and CA/configuration needed to dial the proxy. The current Firecracker MMDS injection in `crates/pathways-firecracker/src/lib.rs` is the concrete seam, but raw PEM fields must not be persisted in the Pathway record, returned by admin APIs, or left on a host path. MMDS access is restricted to the agent boot path, disabled or firewalled after consumption, and the guest agent zeroizes buffers where practical. The injected certificate is non-renewable, expires no later than the Pathway lease/safety cutoff, includes owner and pathway audience, and cannot mint another identity. A guest-root process may necessarily read its own guest-scoped non-renewable bootstrap material; qualification instead proves it cannot read host/control-plane/peer credentials or resources, and that the material cannot be renewed or used outside its pathway. No owner private key, renewable bot credential, host certificate, host CA key, control-plane database credential, or unrelated cloud metadata token enters the guest.

`bins/pathway-agent` consumes a versioned bootstrap document once, validates pathway id, audience, expiry, CA pin, and proxy name, then opens an outbound mTLS tunnel. It must reject a mismatched or replayed document and expose no inbound listener. The agent's SSH path remains the existing tunnel path, but guest login/process isolation is qualified separately at the highest guest privilege allowed by the image. A guest-root probe must fail to read host sockets, host runtime directories, another owner's layer, control-plane credentials, or peer process/network namespaces. Failure of any probe prevents qualification and marks the profile unsupported.

The host management stream accepts only the enrolled control-plane service role, and the control plane accepts only the matching enrolled host role/name/generation. A user/node certificate signed by the same CA cannot invoke host RPC. On ordinary disconnect, the local supervisor immediately denies egress and guest access; the management lease is 15 seconds, renewed every 5 seconds, and expiry fences side effects. A restarted host must acquire the exclusive local journal lock, stop/reap old owned workers and inventory exact resources before accepting a new generation. If it cannot prove the prior owner stopped, it stays quarantined rather than claiming takeover.

<a id="d11"></a>

### D11 — Real egress data path and isolation policy (REQ-041–043; A13–A14)

#### D11.1 Actual packet-handling seam

A TAP descriptor alone is not an egress implementation. Keep the existing Linux `tun = "0.6"` adapter, and add `smoltcp = { version = "=0.14.0", default-features = false, features = ["std", "medium-ethernet", "proto-ipv4", "proto-ipv6", "socket-tcp", "socket-udp"] }` in the existing `crates/pathways-egress` Linux dependency section. The proposed `EgressEngine::{prepare,run,update,stop}` owns the TAP-backed `smoltcp::phy::Device`, bounded frame staging, interface/socket sets, policy admission and teardown. The mock `PacketSource` remains test-only. Version 0.14.0's `Interface::set_any_ip(true)` accepts arbitrary unicast destinations for both families through its shared `has_ip_addr` check; this is source-verified, not a guessed IPv4-only workaround ([AnyIP implementation](https://github.com/smoltcp-rs/smoltcp/blob/v0.14.0/src/iface/interface/mod.rs#L903-L914), [IPv4 acceptance](https://github.com/smoltcp-rs/smoltcp/blob/v0.14.0/src/iface/interface/ipv4.rs#L183-L210), [IPv6 acceptance](https://github.com/smoltcp-rs/smoltcp/blob/v0.14.0/src/iface/interface/ipv6.rs#L220-L249), [Device API](https://docs.rs/smoltcp/0.14.0/smoltcp/phy/trait.Device.html)).

Use two distinct TAP endpoints in each isolated runtime namespace: `Firecracker virtio-net ↔ tap-fc ↔ br-guest ↔ tap-engine ↔ smoltcp Device`. The bridge contains only those two ports, has no host IP/default route and no physical/LAN/uplink member. Disable kernel IP forwarding and unsolicited kernel address configuration on the guest bridge/ports; namespace firewall rules deny guest-to-uplink forwarding. Firecracker exclusively owns `tap-fc`, and the engine owns `tap-engine`. Its authorized outbound `Dialer` opens separate OS sockets through the controlled uplink; guest frames never enter that path through kernel forwarding. Sharing one TAP fd or multiqueue TAP is not mirroring: [Linux TUN/TAP directions and queue semantics](https://github.com/torvalds/linux/blob/master/Documentation/networking/tuntap.rst) and [Firecracker networking](https://github.com/firecracker-microvm/firecracker/blob/main/docs/network-setup.md) require this explicit delivery topology.

Configure small private IPv4/IPv6 link prefixes and fixed stack gateway addresses/MAC. Guest default routes send off-link frames to that MAC while preserving the original IP destination. The stack handles bounded ARP/NDP for configured gateways; AnyIP is not arbitrary IPv6 neighbor-discovery proxying. Stage frames in the `Device`: validate source/runtime binding, EtherType, lengths and checksums before policy admission. For an unknown TCP SYN, authorize the original five-tuple and reserve bounded buffers first, create an exact-destination `tcp::Socket::listen`, add it to `SocketSet`, then release that held SYN through `poll_ingress_single`. Deduplicate retransmissions. Do not leave a wildcard listener that another source can consume before the intended SYN. Existing established sockets are keyed by the complete runtime/transport/address/port tuple.

Cleanly replace the current stream-only `Flow { dest: String, guest: Box<dyn Upstream> }` seam. Proposed `Flow` distinguishes `Tcp` (typed guest/original destination endpoints plus a byte stream) and `Udp` (datagram endpoints, packet boundaries and bounded association state). Migrate `PacketSource`, `EgressInterceptor`, `Dialer`, all mocks and callers together. UDP requires a datagram-capable outbound adapter, not `copy_bidirectional`; authorize each new UDP five-tuple before releasing its first datagram, preserve `UdpMetadata.local_address`, and explicitly set the original source address on replies. Bound associations to 30 seconds idle and release them on policy/guard invalidation. TCP may use ordinary byte-stream copying only after this packet-to-socket termination.

DNS uses the existing policy-aware resolver through these typed paths; direct-IP traffic and changed DNS results undergo the same canonical destination authorization. Do not infer a trusted hostname from guest payloads or a fabricated source address. Drop IP fragments, arbitrary EtherTypes/protocol numbers, routed ICMP and malformed packets. The dependency features deliberately omit raw/ICMP sockets, automatic echo replies and fragmentation; allow only required engine-terminated ARP/NDP control exchanges. Positive IPv4 and IPv6 TCP/UDP are required for the reference profile. Killing the engine, losing its authority monitor or failing policy installation denies new flows and terminates existing access; it cannot enable kernel forwarding. The host reports engine generation and policy revision before readiness.

#### D11.2 Policy and proxy-only assertions

`EgressPolicy` in `crates/pathways/src/spec.rs` remains the backend-neutral requested policy. The engine canonicalizes hostnames using IDNA/lowercase rules, normalizes IP literals (including IPv6), rejects ambiguous numeric forms, and stores an immutable policy revision. Allowed destinations are not an implicit network ACL bypass: each proxy connection proves destination, owner/pathway, policy revision, and expiry. The control plane's app credential injection remains proxy-side; guest traffic cannot supply or override branded identity headers. Egress credentials are never accepted from guest payloads.

The policy update seam is authoritative-state driven. An update is accepted only after owner lock/policy freshness and quota/operation state pass the shared conditional batch, then delivered to the engine with a bounded acknowledgement. If the authoritative revision revokes a previously allowed flow, the engine freezes new writes and terminates affected existing flows before acknowledging; it never keeps an old permissive grant while awaiting acknowledgement. On revision disagreement or lost continuity, all new flows deny and existing flows terminate. The guest/egress SessionGuard sends a heartbeat every 1 second; a 3-second continuity deadline detects a dead peer only, never grants a cache lease or admission grace. Any explicit continuity loss cancels egress and guest authorization immediately, including during a control-plane partition. Revocation cannot rely solely on tunnel control receipt or TTL: the host engine and guest guard enforce the durable generation/expiry/revocation state they last accepted and fence stale generations. A locked owner revokes tunnel and egress authorization synchronously with the existing lock contract; lock success requires serving-replica cancellation acknowledgements or proven fencing, while the lock commit remains even if acknowledgements fail. A control-plane watch cache may trigger maintenance, but it cannot be the sole admission source.

#### D11.3 Image and storage containment

Image sources are catalog references, not arbitrary host paths. The owner-scoped catalog resolves a signed digest to a canonical path under an operator-owned immutable catalog root, using an operator-signed mapping and safe `openat`/descriptor checks; symlinks, `..`, device files, and paths outside the root are rejected, and the opened descriptor is hashed before use to defeat TOCTOU. No image-build or provisioning pipeline is added. A kernel and rootfs are immutable read-only bases; each runtime receives a newly allocated private writable block image, preferably a reflink clone where supported or a sparse copy whose blocks are verified before boot. Firecracker receives the private image path as its writable rootfs; no unspecified overlay mechanism is assumed. The layer is named from an unguessable id and operation generation, attached only to that runtime, and never reused after uncertain destruction. Quota accounting includes base image size, writable layer reservation, in-flight creation, and cleanup-pending resources. On any checksum, canonicalization, ownership, or copy failure, no Firecracker process becomes ready and all allocated resources remain owned for cleanup.

The current `configure` method sends `is_read_only: false` for `rootfs` and accepts `kernel`/`rootfs` strings directly. The implementation must replace that with catalog-resolved immutable bases plus a verified private writable block image, while preserving mock image inputs for tests.

<a id="d12"></a>

### D12 — Durable ownership, quotas, fencing, and cleanup (REQ-044–048; A14–A15)

#### D12.1 Atomic admission and durable operation identity

The current `count_owner_live`/`count_live` checks in `services/pathways/src/orchestrator.rs` are advisory races. Create admission must use the proposed D01 `Backend::conditional_batch(Batch { operation_id, checks, writes }) -> Result<BatchReceipt { operation_id, commit_revision, mutations }>`: one transaction/revision check validates owner lock, policy revision, host capacity, owner/cluster quotas, image/storage reservation, and idempotency key, then writes the Pending record plus reservation and operation journal atomically. Failed checks produce no writes or notifications. The D01 signature is consumed as the shared seam; Pathways supplies a typed batch containing expected authoritative revisions, reservation deltas, record mutation, and operation identity. No backend allocation occurs before that commit.

Every create/delete/update request has a client operation id, pathway id (allocated durably before external effects), owner, generation, and monotonic attempt. A retry with the same operation id returns the recorded outcome or an explicit unknown/pending state; it never creates a second pathway. The journal records each external-effect intent and acknowledgement: host selected, provision requested/accepted/completed, start, readiness, credential delivery, egress engine, destroy requested/acknowledged, and resource release. Lost responses leave the operation pending and reconcile by querying the same generation/handle, not by issuing an untracked duplicate. Durable audit success is required before reporting security-sensitive success; transcript recording remains a separate configurable concern.

#### D12.2 Host fencing and crash recovery

A host lease has an expiry and generation. The control plane only sends commands to the current generation; the host only executes commands carrying the current generation and an operation id not already terminal. On disconnect, host absence, timeout, or restart, all owned records remain `Provisioning`, `Ready-but-unconfirmed`, or `CleanupPending` with reservations held. They do not become destroyed because the TCP tunnel disappeared. On reconnect, the host presents its generation and an inventory attestation of runtime id, Firecracker pid/socket, TAP, namespace, overlay inode/digest, egress engine, and agent tunnel. Reconciliation adopts only an exact owner/pathway/generation match; everything else is quarantined and denied traffic until an operator-approved recovery path.

The host's journal is append-only and fsyncs intent before creating an external resource. Recovery scans the journal and private runtime directory, fences stale processes, and resumes idempotent destroy or reports an explicit orphan. A process crash before persistence cannot cause unowned allocation because admission reservation precedes provisioning; a crash after persistence cannot lose ownership because the operation journal and handle are durable. A crash after destroy but before acknowledgement retains the tombstone and retries status/destroy until positive absence is established. Host fencing prevents an old host process from deleting a newly reused identifier.

#### D12.3 Delete, tombstones, and resource release

Delete transitions the durable record to `Terminating` and revokes delegated identity/tunnel admission before asking the backend to destroy. Backend destroy is idempotent but its `Ok` means verified absence of process, socket, TAP, namespace, overlay, and egress engine—not merely a successful signal. A timeout or unreachable host means `CleanupPending`; the user-visible record may be force-removed only through an explicit operator action that leaves a durable tombstone containing owner, generation, operation id, resources, and cleanup responsibility. Tombstones cannot be reused as identifiers and continue denying traffic and holding quota.

Cleanup workers use bounded per-operation deadlines and cancellation tokens. Cancellation stops waiting, not ownership: the journal remains and a supervisor retries later. Worker fairness limits one stalled host/runtime so unrelated expiry, lock revocation, and cleanup proceed. Backoff is bounded and observable; permanent errors require operator-visible quarantine, never silent drop. Quota is released only after positive resource absence and durable conditional release. Owner lock, credential expiry, host disconnect, and deletion all revoke guest/session access immediately even while disk/network cleanup is pending.

Migration scans existing records lacking owner, generation, operation journal, image digest, or host identity. Such records are marked `Quarantine/Unowned`, denied new access and excluded from ready capacity, then either enriched by an authenticated host inventory match or explicitly cleaned by the operator. They are not silently adopted, deleted, or counted as successfully migrated. The migration itself is fenced and audited.

<a id="d13"></a>

### D13 — Qualification, operator cutover, and evidence (REQ-039, 049–050; A13–A16)

Qualification is a release gate, not a startup log claim. The release artifact records exact binaries, Firecracker version, kernel/rootfs digests, host kernel/KVM/TAP privileges, profile, topology, policy revision, and commands/output. A real microVM-capable Linux host must execute A13–A15. The harness must include positive tunnel and allowed-egress cases; denial for missing KVM, unsafe trust anchor, mock production profile, unsupported image/network/family/protocol, expired delegated identity, direct-IP/DNS rebinding, dead interceptor, and guest-root escape probes; concurrency across replicas; and crashes at every journal boundary. Existing mock and general adapter conformance suites remain and prove trait behavior, but cannot substitute for real Firecracker evidence.

Deployment artifacts must make the privilege split explicit: separate control-plane and host-agent workloads, host mounts only for the dedicated runtime/catalog roots, `/dev/kvm` and TAP capability only on the host workload, no host filesystem broad mount, no guest inbound service, pinned trust material, restrictive secret modes, and bounded health/readiness probes. A chart that launches a mock is labelled test evidence. Production defaults reject `mock`, `ImmediateReadiness`, absent catalog, unqualified backend, or unsafe trust. Operators receive a cutover runbook: stop new admissions, drain/reconcile old records, quarantine unowned records, invalidate guest identities, deploy host generation, run probes, then enable profile. Rollback cannot re-enable old unsafe processes or rolling compatibility shims; old generations are fenced and incompatible protocol versions fail closed.

The operator contract distinguishes liveness from readiness, control-plane outage from cleanup uncertainty, forced visible deletion from confirmed destruction, and transcript recording from mandatory audit acceptance. It documents host compromise and CA-key compromise as residual trust boundaries, and explicitly lists unrun hardware, multi-process, IPv6, and alternate-protocol cases as unqualified rather than inferred passes. A13 proves real host/guest identity and isolation; A14 proves real DNS/direct-IP/IPv4/IPv6 policy, interceptor failure closure, live authorization and quotas; A15 proves crash/orphan/restart/idempotency/cleanup; A16 packages the complete matrix and evidence. No feature flag or mock-only run closes REQ-039–050.

#### Required finite bounds (qualified profile defaults)

| Operation/resource | Bound | Failure action |
|---|---:|---|
| RPC frame body | 1 MiB | Reject before allocation; close channel on violation |
| RPC command deadline | 10 s | Cancel command; journal unknown outcome |
| Firecracker API request | 5 s | Cancel request; reconcile handle |
| Provision phase | 30 s | Fence generation; retain reservation and cleanup ownership |
| Boot/readiness phase | 60 s | Revoke delegated identity; destroy/reconcile |
| Guest tunnel registration | 30 s within readiness | Deny Ready; continue cleanup |
| Egress policy update ACK | 3 s | Freeze/terminate affected flows; do not acknowledge |
| SessionGuard heartbeat | 1 s | Send heartbeat |
| Continuity dead-peer detection | 3 s | Immediate cancellation on explicit loss; deadline only detects silence |
| Per-destroy attempt | 15 s | Keep tombstone/CleanupPending; retry isolated worker |
| Worker queue item | 30 s | Cancel wait, preserve journal/reservation |
| Host management lease / renewal | 15 s / every 5 s | Fence host generation if not renewed |
| Cleanup retry backoff | 1–60 s | Bounded exponential retry; after 10 failed attempts quarantine visibly while retaining ownership and allowing explicit retry |
| Graceful service shutdown | 30 s | Stop owned work, report nonzero on failure |

These are externally observable defaults, not unbounded eventual-convergence promises. Deployments may choose stricter finite values within the profile, never zero or unbounded values. Any new queue, stream, socket, or metadata buffer has a finite byte/item cap; overflow is a continuity loss or explicit rejection, never silent eviction.

#### D13.1 Failure matrix and bounded operations

Each lifecycle phase has a finite deadline selected by the operation profile, with a hard upper bound enforced by both control plane and host. Provision, start, tunnel registration, policy installation, status, and destroy do not share one giant timeout: independent phases can be cancelled and reconciled without holding unrelated work. The default readiness budget remains the configured 60 seconds only for a qualified deployment, while each RPC frame has a shorter transport deadline and each cleanup attempt has its own bounded slice. An operation that reaches its deadline records `unknown-after-disconnect` or `CleanupPending`, releases no reservation, and yields the worker. Cancellation is propagated to the local Firecracker HTTP request, the guest engine, and the host journal; it never deletes the journal or clears ownership.

The failure matrix is explicit. If admission persistence fails, no host call is made. If persistence succeeds but provision times out, the host queries the operation id and inventory before retrying; an unknown runtime is quarantined, not duplicated. If Firecracker starts but configuration fails, the host kills only the matching generation/pid and removes only its own socket, namespace, TAP, and overlay. If boot succeeds but the agent does not authenticate, the runtime remains non-ready and its delegated identity is revoked; cleanup continues. If the control-plane response is lost after readiness, a repeated request reads the durable record and operation journal rather than creating again. If destroy returns an error, access remains revoked and the tombstone remains visible to operators. If the host disappears, no absence is inferred. If the host returns with a new generation, stale resources are fenced before inventory reconciliation.

The same policy applies to quota and lock transitions. A reservation is a durable allocation while any external effect could still exist. A lock commit is not rolled back when serving-replica cancellation acknowledgement fails; the operation returns degraded/error and supervisor retries acknowledgements or proves fencing. Guest and egress guards independently stop when their authoritative expiry, generation, or continuity guard says so. The effective credential expiry is the cutoff; the 30-second refresh lead is a refresh target, not a universal serving deadline. A partition therefore sacrifices availability without extending authority.

#### D13.2 Isolation probe contract

The qualification harness runs probes from the highest guest privilege the image permits, including guest root where the image has it. Probes attempt to enumerate `/proc`, `/sys`, device nodes, mount points, Unix sockets, runtime/catalog paths, environment variables, cloud metadata endpoints, control-plane addresses, and peer namespaces. They attempt reads of host and another owner's layers, writes to the immutable base, opening `/dev/kvm`, signaling host/peer processes, sniffing another runtime's interface, and binding an inbound listener. Expected outcomes are denial or an intentionally empty isolated view; a probe that merely receives a timeout without identifying the enforcing control is insufficient evidence. The harness records the namespace/cgroup identifiers and validates that no host process or path is shared accidentally.

Network probes cover DNS queries, cached and changed DNS answers, literal IPv4 and IPv6 destinations, IPv4-mapped IPv6 forms, private/link-local addresses, alternate enabled protocols, malformed packets, fragments, and attempts to bypass the proxy by using the host gateway or raw sockets. The egress process is killed while flows are active and while new connections are attempted. Both cases must stop or deny traffic. A policy update races a new flow, owner lock, expiry, and host partition; no flow may continue based solely on stale watch cache. Internal app routing is checked for proxy-side assertion injection and absence of any app credential in guest memory/configuration.

#### D13.3 Migration and version cutover

The migration is a state transition, not a best-effort data cleanup. Before enabling production admissions, the control plane enumerates all existing runtime records, computes the required ownership, image digest, host generation, and operation-journal fields, and writes a conditional quarantine marker for anything incomplete. A host inventory can supply missing runtime facts only when its authenticated generation and cryptographic owner/pathway tag exactly match the record. Otherwise the record remains unowned and inaccessible. The migration emits durable audit evidence per record and a summary that blocks release until every record is either adopted under the new invariants or explicitly operator-cleaned.

Host and control-plane protocol versions are capability-negotiated only to reject incompatibility; they do not retain old unsafe behavior. A host running an older protocol cannot register or execute cleanup after cutover. The old generation is fenced, guest identities are revoked, and pending records are reconciled under the new journal. Rollback means disabling admissions and completing cleanup/quarantine, not re-enabling an old host binary or accepting unsigned/unscoped bootstrap data. This avoids a rolling compatibility period in which one replica silently bypasses ownership or egress enforcement.

#### D13.4 Audit and operator observability

Every accepted create, readiness transition, policy update, lock denial, credential revocation, host generation change, quarantine, destroy intent, destroy confirmation, forced visible deletion, and final quota release has a stable operation id and durable security audit event. A mandatory audit acceptance failure withholds the corresponding success response or reports degraded safety; ordinary transcript recording remains governed independently by its disabled/best-effort/strict configuration. Logs and metrics contain ids, generations, phases, and bounded error classes, never PEM keys, raw bootstrap documents, arbitrary guest packets, or unbounded metadata. Operator diagnostics can show why a runtime is not ready and which resource is pending without disclosing secret material.

Readiness is computed from authoritative profile validity, host lease/generation, backend status, image/layer integrity, egress engine generation/policy acknowledgement, and authenticated guest tunnel. Process liveness alone is never readiness. Health endpoints identify stale authority and cleanup uncertainty as distinct states. The release evidence collector stores command lines with secret arguments redacted, exact image/backend digests, and test outcomes including explicit failed/unqualified prerequisites. This makes A16 reproducible and prevents a green control-plane smoke test from being mistaken for A13 hardware isolation or A14 real packet enforcement.

The 10-second RPC bound covers submission, acknowledgment and status, not completion of a 30-second provision or 60-second boot: long phases persist Accepted and are polled by operation ID with independent bounded RPCs. Cleanup runs at most 16 workers globally and 2 per host, with a 256-item in-memory ready queue backed by durable pending records. Queue saturation delays scheduling without dropping ownership. Egress permits at most 1024 active flows per runtime, 64 KiB per TCP direction, and a 256 MiB aggregate runtime packet/flow budget; DNS state is capped at 1024 entries and packet MTU at 1500 bytes. Capacity exhaustion rejects a new flow or fails the affected runtime closed, never allocates beyond the cap. Guest software can bind guest-local sockets, including root-owned sockets; qualification proves they are unreachable through unadvertised inbound host/control-plane paths, not that guest root is magically unable to call bind().

### Components and Interfaces

| Module / boundary | Proposed responsibility | Consumers and cutover |
|---|---|---|
| `pw_backend::Backend` | Atomic conditional writes, durable operation receipts and positioned change streams; storage adapters own ordering | Every security mutation, role/lock cache, replay gate, CA transition, audit append and quota reservation; remove unpositioned security-watch consumers |
| `pw_identity` and Auth transport adapter | Immutable verified caller facts; distinguish end-user proof from authenticated service-hop authority | Public proxy admission, direct Auth mTLS, authentication-flow completion; raw request fields never construct authority |
| `pw_websession::SessionManager` | Consume completed server-side grants, own generation-bound sessions, renew under current authority | Local/SSO/MFA producers, Auth handlers and webadmin validation/revocation; migrate every legacy mint caller |
| Auth credential-authority module | Resolve authorized derivation and produce typed signing requests | TLS/SSH/app/MFA/bot/delegated/federated issuance; preserve allowed bot grant transitions |
| Proposed `pw_session::SessionGuard` | Own stream admission, cancellation, expiry and authority-monitor result | App, SSH, Kubernetes, federation and Pathways; service modules adapt the same guard rather than fork its rules |
| Existing lifecycle/connector/tunnel supervisors | Own all serving and authority-maintenance tasks, retry classification and readiness | Binaries remain construction/configuration/exit adapters; no detached critical workers |
| `pw_ca::Issuer` and federation trust store | Persist phases before publication; separate live verification from historical keys and recovery trust | Every enabled signer/verifier and disconnected leaf recovery |
| `pw_audit::Log` / `pw_session::Recorder` | Durable mandatory evidence / separately configured transcript behavior | Administrative and access transitions / live protocol streams; no transcript-mode bypass of security audit |
| Pathways `Orchestrator`, `VmBackend`, remote host adapter | Atomic reservation and durable operation ownership / actual runtime-specific side effects | Real Firecracker/host/guest reference, qualified additional profiles, deterministic test-only mock |
| `pw_pathways_egress` | Real packet-to-flow engine, policy-aware destination dialing and failure-closed isolation | Host namespace, guest network and proxy-side app authorization; never ordinary host forwarding as fallback |

New reusable logic belongs in these existing modules. `crates/session/src/guard.rs` and `services/auth/src/credential_authority.rs` are proposed internal source files, not claims that those files already exist. They deepen current modules rather than introduce new framework crates.

### Data Models

The detailed record fields and transitions are in D01–D12. The following cross-cutting invariants apply to every representation:

- A backend operation receipt, a security audit event, an issuance result and a runtime handle are different facts. Link them by stable operation ID; never infer one from another.
- Scope an operation and its result lookup to the authenticated actor/service, resource and semantic request fingerprint. Guessing another actor's operation ID cannot reveal a session, certificate, runtime or audit details. Reusing an ID with a different actor or request conflicts/denies.
- Allocate operation identity before external effects. Keep compact terminal receipts and unresolved ownership records durable; this hardening introduces no automatic receipt eviction that would allow a replayed ID to create a new effect. An exhausted durable store fails admission explicitly. Any future receipt-compaction protocol must fence old IDs before deletion; ordinary change-log retention is not operation-ledger retention.
- Mutations bind all authorization dependencies: account status, user/role/policy generation, lock absence or revocation generation, resource/cluster route, parent grant and expiry. Maintain revisioned generation keys for set-valued dependencies so inserting a new matching lock or role cannot evade a check that covered only previously existing rows.
- Source credential/session expiry is immutable authority. Trust-view validity and monitor continuity are independently renewable freshness checks, never permission to extend that source expiry. New trust material is usable only after the durable phase and authenticated refresh permit it.
- Backend records, diagnostics, operation receipts and audit events contain no raw private keys, join secrets, cookies, bearer tokens or guest bootstrap secrets. CA private material uses the governed sealed-key store; unavoidable credential-delivery state is restricted to its existing secret-owning module, not copied into the operation/audit ledger.
- A runtime's visible record, quota reservation, physical resource inventory and cleanup tombstone have separate lifetimes. Visible deletion does not release physical ownership, identity revocation or reserved capacity.

### Error Handling

A known denial wins over availability and notification delivery. A committed lock remains a lock even when audit append, replica acknowledgment or response transmission fails. Return the operation identity and a typed incomplete/degraded outcome; do not ask the operator to create a new lock under a new identity merely to discover the result.

Critical child failure withdraws readiness before bounded sibling cancellation and propagates a causal nonzero exit. Transient dependency outages use the existing classified retry owner while the affected service remains unready. A recovered TCP connection is not proof of refreshed authority, completed cleanup, durable evidence or a valid replacement credential.

No retry may widen authority, recreate a consumed single-use flow, renew a non-renewable child, extend expiry, choose a different target, reuse a stale host generation, or release a cleanup reservation. Protocol violation, identity mismatch, revocation, lock and generation rejection never fall back to token rejoin. Normal signal handling remains distinct from a fatal child exit.

### Testing Strategy

### Evidence contract

Every task contains a focused proof obligation. Extend existing behavioral/conformance tests only for observable changed contracts and use existing integration harness conventions; do not test implementation text or mock away the boundary being qualified. A01–A16 require positive, denial, concurrent and injected-failure evidence where specified. The requirements' scenario table remains the acceptance definition; the traceability table below assigns design and task owners without narrowing it.

Use controlled time for retry, expiry, rotation and recording timing assertions. Use actual processes and PostgreSQL for cross-replica behavior; memory/SQLite evidence cannot establish distributed guarantees. Preserve the DynamoDB adapter's governed fallback without claiming it supplies the PostgreSQL multi-instance contract. Use k3d as the governed default Kubernetes integration environment. Run the inherited load/soak profiles after instrumentation and behavioral qualification, recording the actual backend, process count, offered load, achieved throughput, tail latency and failures rather than extrapolating from unit tests.

The real Firecracker/remote-host reference must run on a qualified Linux/KVM host with actual guest identity, packet path and isolation probes. The isolated qualification mode exists to generate qualification evidence with public ingress disabled; it runs the same real adapters, not a permissive production bypass. Unavailable hardware, an unrun IPv6 path or a skipped multi-process test is an unmet release gate, not a pass. Additional QEMU, Cloud-Hypervisor and Kata Should obligations remain inherited; absent qualification does not silently cancel them or permit advertising an unsupported profile.

T30 performs the final integrated gate once: focused changed-contract suites already exercised by their owners, complete A01–A16 scenario manifest, actual process smoke tests, required real-host and multi-process qualification, inherited load/soak evidence, workspace tests/clippy under repo conventions, and Pyra authority/relationship checks. Operator documents distinguish measured support, rejected combinations, test-only mocks, unresolved cleanup and residual risks. No unchecked required scenario can be presented as completion.

### Preserved authority and rejected alternatives

- Production CA keys remain persistent and encrypted under an explicit stable key; ephemeral CA mode is development-only and federation is disabled there. Rotation never silently generates a replacement sealing key after restart.
- OIDC roles come from explicit verified connector mappings, never raw provider-group fallback. Existing MFA scope and local/SSO authentication rules remain binding.
- Bot retry delays remain exactly 1, 2, 4, 8, 16, 32, 60 seconds with the governed seven-attempt termination. Application retries remain independent, bounded from 2 seconds to 5 minutes; non-resilient application failure exits nonzero. Relay retry uses independent full jitter capped at 60 seconds. Fleet staggering does not modify the fixed bot schedule.
- Relay configuration uses immutable ConfigMap rollout; reconnect/DNS refresh does not add live-file configuration reload. Interrupted byte streams are never replayed.
- Root certificate verification and destination-local federation reissuance are both required. Historical CA public material is not live authentication trust.
- Secret/federation join tokens remain single-use. An authorized Kubernetes service-account JWT remains reusable within its validity, with its structural algorithm and allowlist checks; do not accidentally apply single-use-secret semantics to it.
- Disabled/best-effort/strict recording retains its approved behavior and two-second idle flush. Best-effort is not permission for lossy mandatory security audit. Force-visible Pathways removal retains its durable cleanup owner.

No database/desktop expansion, JIT approval product, SCIM provisioning expansion, general scheduler, image-build pipeline or new backup/restore product is introduced. HTTP/transport support is explicitly declared and qualified rather than simulated by a feature flag. Existing compatible behavior stays unless a named approved authority resolution changes it.

### Risks and Tradeoffs

| Decision | Cost / residual risk | Required evidence or containment |
|---|---|---|
| Authoritative checks plus serialized backend commit cursor | Additional backend load and serialized write admission | PostgreSQL race/fault tests and inherited load/soak profiles; never weaken freshness to hit a throughput number |
| Immediate explicit invalidation and short dead-peer detection | Network partitions terminate access and can leave administrative operations incomplete | A06–A09 prove denial, cancellation, causal readiness and recovery; no claim of instantaneous knowledge across a partition |
| Finite trust views and independent recovery anchor | Additional refresh availability dependency and a separate operator-managed trust credential | A11 proves offline expiry and authenticated recovery; recovery anchor cannot authorize user access and is protected/rotated separately |
| Durable receipts, security audit and cleanup tombstones | Storage grows while evidence/ownership must be retained | Explicit disk-capacity admission failure, retention separation and operator-visible cleanup; no silent deletion or ID reuse |
| Real SSH account transition and real microVM isolation | Platform prerequisites and trusted host/hypervisor boundary | Actual UID/groups and highest-guest-privilege tests; missing prerequisites reject, not daemon-UID/mock fallback |
| Real dual-stack userspace egress | Packet-engine complexity and protocol-specific limits | Positive flows, malformed/fragment/protocol denials, IPv4/IPv6 bypass probes and engine-death closure |
| Coordinated cutover instead of mixed old/new serving | Planned outage and forced browser reauthentication | D00 runbook, exclusive writer fencing, resumable migration, no automatic rollback to vulnerable binaries |

Host-root compromise, compromised CA/recovery private keys, malicious authorized operators and undiscovered hypervisor/kernel defects remain trust boundaries. This design does not claim protection from a fully compromised control plane or host. Guest-root access is still constrained to its own guest/runtime scope and cannot inherit those control-plane privileges.

<a id="traceability"></a>

### Requirement Traceability

Every approved requirement has a design owner, concrete implementation tasks and an acceptance scenario. Supporting cross-cutting obligations apply in addition to these primary assignments.

| Requirement | Design | Tasks | Acceptance |
|---|---|---|---|
| REQ-001 | [D02](#d02) | [T05](tasks.md#t05) | A01 |
| REQ-002 | [D02](#d02) | [T05](tasks.md#t05) | A01 |
| REQ-003 | [D02](#d02) | [T05](tasks.md#t05) | A01 |
| REQ-004 | [D02](#d02) | [T05](tasks.md#t05) | A01 |
| REQ-005 | [D03](#d03) | [T06](tasks.md#t06) | A02 |
| REQ-006 | [D03](#d03) | [T06](tasks.md#t06) | A02 |
| REQ-007 | [D04](#d04) | [T07](tasks.md#t07), [T26](tasks.md#t26), [T29](tasks.md#t29) | A03 |
| REQ-008 | [D04](#d04) | [T07](tasks.md#t07), [T26](tasks.md#t26), [T29](tasks.md#t29) | A03 |
| REQ-009 | [D04](#d04) | [T07](tasks.md#t07), [T26](tasks.md#t26), [T29](tasks.md#t29) | A03 |
| REQ-010 | [D05](#d05) | [T08](tasks.md#t08), [T09](tasks.md#t09) | A04 |
| REQ-011 | [D05](#d05) | [T08](tasks.md#t08), [T09](tasks.md#t09) | A04 |
| REQ-012 | [D05](#d05) | [T08](tasks.md#t08), [T09](tasks.md#t09) | A04 |
| REQ-013 | [D05](#d05) | [T08](tasks.md#t08), [T09](tasks.md#t09) | A04 |
| REQ-014 | [D06](#d06) | [T13](tasks.md#t13), [T18](tasks.md#t18) | A05 |
| REQ-015 | [D06](#d06) | [T13](tasks.md#t13), [T18](tasks.md#t18) | A05 |
| REQ-016 | [D06](#d06) | [T13](tasks.md#t13), [T18](tasks.md#t18) | A05 |
| REQ-017 | [D01](#d01) | [T01](tasks.md#t01), [T02](tasks.md#t02), [T03](tasks.md#t03) | A06 |
| REQ-018 | [D01](#d01) | [T01](tasks.md#t01), [T02](tasks.md#t02), [T03](tasks.md#t03) | A06 |
| REQ-019 | [D01](#d01) | [T01](tasks.md#t01), [T02](tasks.md#t02), [T03](tasks.md#t03) | A06 |
| REQ-020 | [D01](#d01) | [T03](tasks.md#t03), [T04](tasks.md#t04), [T12](tasks.md#t12) | A07 |
| REQ-021 | [D01](#d01) | [T03](tasks.md#t03), [T04](tasks.md#t04), [T12](tasks.md#t12) | A07 |
| REQ-022 | [D01](#d01) | [T03](tasks.md#t03), [T04](tasks.md#t04), [T12](tasks.md#t12) | A07 |
| REQ-023 | [D07](#d07) | [T15](tasks.md#t15), [T17](tasks.md#t17) | A08 |
| REQ-024 | [D07](#d07) | [T15](tasks.md#t15), [T17](tasks.md#t17) | A08 |
| REQ-025 | [D07](#d07) | [T15](tasks.md#t15), [T17](tasks.md#t17) | A08 |
| REQ-026 | [D07](#d07) | [T16](tasks.md#t16), [T17](tasks.md#t17) | A09 |
| REQ-027 | [D07](#d07) | [T16](tasks.md#t16), [T17](tasks.md#t17) | A09 |
| REQ-028 | [D03](#d03) | [T10](tasks.md#t10) | A10 |
| REQ-029 | [D03](#d03) | [T10](tasks.md#t10) | A10 |
| REQ-030 | [D03](#d03) | [T11](tasks.md#t11) | A10 |
| REQ-031 | [D03](#d03) | [T12](tasks.md#t12) | A07 |
| REQ-032 | [D08](#d08) | [T18](tasks.md#t18) | A11 |
| REQ-033 | [D08](#d08) | [T18](tasks.md#t18) | A11 |
| REQ-034 | [D08](#d08) | [T18](tasks.md#t18) | A11 |
| REQ-035 | [D09](#d09) | [T19](tasks.md#t19), [T20](tasks.md#t20) | A12 |
| REQ-036 | [D09](#d09) | [T19](tasks.md#t19), [T20](tasks.md#t20) | A12 |
| REQ-037 | [D09](#d09) | [T21](tasks.md#t21) | A12 |
| REQ-038 | [D09](#d09) | [T21](tasks.md#t21) | A12 |
| REQ-039 | [D10](#d10) | [T22](tasks.md#t22), [T25](tasks.md#t25), [T26](tasks.md#t26), [T29](tasks.md#t29) | A13 |
| REQ-040 | [D10](#d10) | [T22](tasks.md#t22), [T25](tasks.md#t25), [T26](tasks.md#t26), [T29](tasks.md#t29) | A13 |
| REQ-041 | [D11](#d11) | [T24](tasks.md#t24), [T26](tasks.md#t26), [T29](tasks.md#t29) | A13 |
| REQ-042 | [D10](#d10) | [T26](tasks.md#t26), [T28](tasks.md#t28), [T29](tasks.md#t29) | A13 |
| REQ-043 | [D11](#d11) | [T28](tasks.md#t28), [T29](tasks.md#t29) | A14 |
| REQ-044 | [D12](#d12) | [T23](tasks.md#t23), [T27](tasks.md#t27), [T28](tasks.md#t28), [T29](tasks.md#t29) | A14 |
| REQ-045 | [D12](#d12) | [T23](tasks.md#t23), [T27](tasks.md#t27), [T28](tasks.md#t28), [T29](tasks.md#t29) | A14 |
| REQ-046 | [D12](#d12) | [T23](tasks.md#t23), [T25](tasks.md#t25), [T26](tasks.md#t26), [T27](tasks.md#t27), [T29](tasks.md#t29) | A15 |
| REQ-047 | [D12](#d12) | [T23](tasks.md#t23), [T25](tasks.md#t25), [T26](tasks.md#t26), [T27](tasks.md#t27), [T29](tasks.md#t29) | A15 |
| REQ-048 | [D12](#d12) | [T23](tasks.md#t23), [T25](tasks.md#t25), [T26](tasks.md#t26), [T27](tasks.md#t27), [T29](tasks.md#t29) | A15 |
| REQ-049 | [D13](#d13) | [T14](tasks.md#t14), [T29](tasks.md#t29), [T30](tasks.md#t30) | A16 |
| REQ-050 | [D13](#d13) | [T14](tasks.md#t14), [T29](tasks.md#t29), [T30](tasks.md#t30) | A16 |

## Constraints

The eight approved authority resolutions, D00 coordinated cutover, every REQ-001–050 obligation and A01–A16 acceptance gate remain binding. Preserve fixed bot retry intervals, independent application retries, recording modes, nonrenewable source expiry, destination-local federation reissuance, persistent production CA keys and real Firecracker qualification. Do not claim multi-instance authority from memory/SQLite or erase cleanup ownership on uncertainty.

## Rationale

The design centralizes conditional backend writes, verified caller context and live-session ownership while retaining distinct policy, signing, audit, recording and runtime modules. The detailed risks/tradeoffs above explain the availability cost of failing closed and the throughput cost of ordered durable writes.

## Alternatives

Rejected alternatives are the unsafe paths explicitly excluded above: raw-header identity, stale-cache authority, unpositioned security watches, rolling mixed-version cutover, private-key forwarding, kernel-forwarding egress bypass, and mock-only isolation proof. Compatible existing backend and adapter support remains governed as stated in D01 and D10–D13.

## Accessibility

No new visual interface is introduced by this design. Existing operator surfaces must retain their usability while reporting secret-free, actionable failure and readiness states; hardware or authority failure must not appear as successful qualification.

## Style Guidance

Follow repository Rust conventions and existing module ownership. Migrate callers cleanly, avoid duplicate authority abstractions, and use observable behavioral evidence rather than source-text assertions.

## Open Questions

No unresolved design approval question remains. Required hardware, PostgreSQL multi-process and deployment qualification are implementation/release prerequisites whose actual evidence must be recorded, not inferred.

## Related Requirements

- OKF-765QEJJMF2T2

