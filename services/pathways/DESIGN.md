# pathways — Design

## Purpose
`pw-pathways-svc` authorizes and quota-checks ephemeral compute, delegates a short-lived identity,
drives a backend-neutral runtime lifecycle, persists Pathway records, and reclaims runtimes on
expiry, lock, backend failure, or shutdown. Runtime effects are release-gated by durable audit
 evidence bound to the current record revision and lease deadline. Cleanup is safety work: it does
not wait for audit sink acceptance before destroying a runtime or deleting its record.

## Public API
The crate exports `CreateReq`, `EgressPolicyView`, `UpdateEgressReq`, `Orchestrator`,
`OrchestratorDeps`, policy/readiness types, `Pathway`, `PathwayStore`, `PATHWAY_PREFIX`,
and `PathwaysSvc`.

`OrchestratorDeps` contains `backends: BackendRegistry`, `store: PathwayStore`, `rbac:
Arc<dyn Checker>`, `locks: Arc<dyn LockStore>`, `audit: Arc<dyn Log>`, `delegator: Arc<dyn Delegator>`,
`readiness: Arc<dyn ReadinessProbe>`, policy, proxy address/SNI, readiness timeout, optional default
backend, optional live config, explicit `AdmissionPolicy`, and `profile_config_checks` binding
the qualified startup configuration. `Orchestrator::new(deps) -> Self`; lifecycle methods are:
```rust
async fn create(&self, owner: &AuthContext, operation_id: &str, req: CreateReq, checks: Vec<Condition>) -> Result<Pathway>;
async fn get(&self, caller: &CertIdentity, id: &str) -> Result<Pathway>;
async fn list(&self, caller: &CertIdentity) -> Result<Vec<Pathway>>;
async fn list_all(&self) -> Result<Vec<Pathway>>;
async fn connect(&self, caller: &CertIdentity, id: &str) -> Result<ConnectInfo>;
async fn status(&self, caller: &CertIdentity, id: &str) -> Result<ComputeStatus>;
async fn delete(&self, caller: &CertIdentity, id: &str, operation_id: &str) -> Result<()>;
async fn admin_terminate(&self, id: &str, operation_id: &str, checks: Vec<Condition>) -> Result<()>;
async fn reap_once(&self) -> Result<()>;
async fn enforce_locks_once(&self) -> Result<()>;
async fn reconcile_once(&self) -> Result<()>;
async fn maintain_once(&self) -> Result<()>;
```

`PathwaysSvc::new(orch: Arc<Orchestrator>) -> Self`, `with_interval(orch, interval) -> Self`, and
its supervisor `run` perform startup reconcile then periodic reap → lock enforcement → reconcile.

### Qualification admission
`AdmissionPolicy` has no implicit default. `Development` preserves general backend and mock
behavior. `Qualification(Arc<CapabilityProfile>)` enforces the candidate profile/spec and real
tunnel readiness without requiring a prior signed record; the embedding server must isolate
all listeners. `Production(Arc<QualifiedProfile>)` additionally requires a matching,
authenticated live runtime from the selected backend. Unsupported attestation fails closed.

Create combines qualification authority with caller, role, lock, and current configuration
checks. Startup configuration predicates prevent a changed/reverted live revision from using
old evidence. A pre-effect backend watermark and retained checks gate delegation and runtime
effects; expiry is checked again after policy reads. `AdmissionDiagnostics` exposes the mode,
profile identity/revision, backend, and required host identity/generation without secrets. It
describes requirements, not readiness or successful real-host qualification.

### Shared credential authority
`OrchestratorDeps.delegator` is the same `pw_credentials::CredentialAuthority` used by Auth.
Its `pw_pathways::Delegator` implementation accepts the possession-backed owner `AuthContext`,
selected roles, Pathway ID, TTL, stable operation ID, and caller authority conditions.

The authority resolves an accepted TLS issuance or browser session, requires selected roles to
be held and outside the control-plane denylist, and checks current roles, MFA policy, and locks.
An immutable accepted grant records the original owner/source authority before the CA signs a
non-renewable, bot-name-less `pathway/<id>` certificate. Expiry cannot exceed the source, grant,
role policy, or configured Pathway cap. Browser callers retain real session provenance; they do
not synthesize a `CertIdentity`. Resource-scoped sources cannot create another delegation.

The HTTP delegated-issuance endpoint accepts only a stored Pathway grant reference and TTL,
not owner, role, or trait overrides.

### `PathwayStore` and durable admission
`PathwayStore::new(backend: Arc<dyn Backend>, audit: Arc<dyn Log>) -> Self` requires the
audit sink and backend to be the same bound instance. Its public reads are `get`,
`get_with_revision`, `list`, and `list_owned`. Reads validate the stored release envelope,
exact accepted record revision, and key. There is no raw metadata mutation or advisory
`count_owner_live`/`count_live` admission API.

An internal operation store owns admission and lifecycle mutation. One conditional audit
batch checks current caller/owner policy, locks, configuration, credential deadline, selected
host registration, owner/cluster/host capacity and request identity. It atomically writes:

- the `Pending` Pathway with required operation ID and generation;
- its owner/generation-bound reservation and owner/cluster/host/image-keyed usage;
- a request-hashed operation and its first append-only journal entry.

Usage tracks Pathway count, vCPUs, memory and disk with checked arithmetic. Placement listing
does not reserve capacity. Current configured count limits are enforced inside the same
conditional commit, not by an earlier list/count. Failed predicates publish no accepted
Pathway/audit outcome and cannot release credentials or invoke provision.

Operation lookup checks kind, owner and request hash. The bounded caller operation ID is
stable across response loss; journal attempts are revision-conditional and append-only.
Request replay returns the persisted outcome without redispatching an effect whose intent
was already recorded. Changed content or ownership is denied. HTTP callers must supply
`Idempotency-Key`; CLI recovery retains the same request identity.

Neither Pathway metadata nor reservations expire automatically. `expires_at` is a cleanup
deadline, not permission to forget runtime ownership. Legacy records without generation or
reservation state fail closed and require migration before admission resumes.

### Transparent egress policy cutover

`GET /auth/v1/pathways/:id/egress` returns the authorized caller's accepted
`{revision, policy}`; it does not disclose the internal application catalog or claim
host readiness. `PUT` requires `Idempotency-Key` and
`{expected_revision, policy}`. It requires current actor write access and the
retained owner's live authority and egress-mode limits.

Acceptance atomically fences runtime ownership, reservation, lifecycle operation,
policy revision and catalog revision. An audited policy row, update journal and
pending-operation fence are committed together. Old policy/catalog flow grants
become invalid immediately through their positioned monitors; the stable runtime
root survives legitimate policy publication.

Delivery uses an audited exact-argument runtime scope and a bounded host ACK.
Success means the engine acknowledged the target revision after joining revoked
I/O. A missing ACK returns unavailable while the new policy remains accepted:
retry the same key and original request, not a new operation against the new
revision. A pending operation cannot be overtaken. An applied operation replays its
historical ACK, not a claim that no later update occurred. ACK persistence leaves
the policy row unchanged. Legacy unsealed policy records are rejected.


## Lifecycle and release gates
After atomic admission, create journals credential intent/acceptance, provision
intent/acceptance, start and readiness. Credentials are never stored in the operation spec;
the injected identity binds Pathway ID, operation ID and generation. Positive runtime hooks
also require an accepted exact-argument scope and fresh release checks. Ready publication
rechecks authority and commits connection metadata with the journal transition.

Cancellation, a lost provision response, or an unavailable host does not prove absence.
`Pending`, `Failed` and `CleanupPending` operations retain their reservations. A known
allocation handle is journaled independently of mutable Pathway metadata so concurrent
cleanup can recover it. Replay does not issue a second allocation to resolve uncertainty.

Delete takes durable ownership with its own request ID and `Terminating` record, journals
destroy intent and acknowledgement, then atomically marks the reservation released,
subtracts usage once, removes metadata and records `ResourcesReleased`. Terminal operation
history remains available for authorized delete replay after metadata disappears. Unknown
allocation outcomes and failed destroys retain ownership/capacity instead of returning a
false successful cleanup.

The runtime authority marker is removed in the deletion-ownership commit, before
destroy. Final release requires that marker to remain absent and positive destroy
acknowledgement; it never requires or recreates a revoked marker. Cleanup ownership
uses immutable owner/generation/operation binding, not equality of an expired
metadata deadline.

During audit publication outage, restrictive staged cleanup intent and acknowledgement
remain durable, and a cleanup fence blocks positive runtime use. Known-runtime destruction
can proceed; quota/metadata reclamation waits for accepted completion after recovery.
Backend failure that prevents retaining cleanup ownership is not bypassed.

Maintenance has independent lifecycle, status, cleanup, and inventory-recovery workers.
Lock enforcement acts on explicit active locks, not transient lock-store errors. Recovery
isolates backend inventory failures and stalled items; malformed pages persist quarantine.
Cleanup uses conditional 30-second claims, 15-second effect deadlines, and bounded
1–60-second backoff. The tenth attempted cleanup retains a quarantine marker before effects;
stale claim holders cannot publish completion over a successor.

Recovery tombstones bind the original create operation, owner/pathway/generation, accepting
host, and opaque physical resource. Proof attachment is monotonic and cannot change that
binding. Accepted proof replay can finish source accounting without a connected host.
Force-hide is a separate generation-specific marker: operator listings omit it while internal
workers, reservations, and cleanup ownership retain it. Failed status and host absence do
not release quota.

Legacy migration is an audited conditional observation of the original record revision.
It retains the raw bytes and digest separately and atomically installs a global admission
blocker. Repeated scans reuse the accepted observation; changed source revisions cannot
publish stale observations. The normal record decoder also verifies allocation journal and
reservation ownership. Unverifiable records are denied and skipped in cleanup enumeration,
not counted as ready capacity. Every new admission checks blocker absence in its transaction.

Administrator cleanup retry compares an operator-observed queue revision, immutable ownership,
the current pathway revision, and fresh admission predicates in the same audited batch.
Completed work and stale pages cannot reopen cleanup. The status API includes force-hidden
generations; the separate Unowned projection never exposes raw retained bytes or invents a
cleanup identity for a legacy record.

An isolated real-listener/browser smoke on 2026-09-29 verified Unowned display and retained raw
evidence with admission blocked. A separate SQLite snapshot of the actual exhausted cleanup
ledger verified the Retry action, progression from quarantine to a worker claim, byte-identical
reservation retention, and HTTP 403 for the old revision. That operator smoke used no connected
runtime host and does not establish physical absence or hardware isolation.

## Security and privacy behavior
Non-owner/non-admin reads of missing or unauthorized IDs return the same generic access denial. The
canonical tunnel key is `pathway/<id>`. Delegated identities contain no static runtime secret and
cannot carry `admin`, `bot`, `pathways-orchestrator`, or `proxy` roles.

## Failure matrix

| Failure | Result |
|---|---|
| Authorization/policy/quota/capability denial | Denied before executable admission; no provision or credential release. |
| Lost provision response/cancellation | Durable operation and reservation retained; no blind redispatch. |
| Runtime release revision/expiry/audit failure | Positive hook denied; stale authority cannot act. |
| Destroy failure or disconnected host | Cleanup ownership and quota retained for recovery. |
| Audit publication unavailable during cleanup | Restrictive staged intent permits known-runtime destruction; capacity awaits accepted completion. |
| Lost final delete response | Same operation replays success without a second decrement or destroy. |
| Lock-store transient outage | Error remains visible; it is not fabricated into an active lock or absent runtime. |
| Reconcile finds failed/gone runtime | Durable allocation drives teardown; acknowledgement precedes reclamation. |

## Testing
Tests cover cross-replica owner/cluster/host quota races, rejected-admission audit silence,
request/owner replay binding, lock/policy revocation, exact release scopes, cancellation
after real mock effects, lost provision/delete responses, and acknowledged single release.
A SQLite close/reopen regression proves uncertain allocation identity and reserved capacity
survive reopening durable storage. Actual loopback HTTPS admin smoke covers required
idempotency keys, Ready creation, same-generation replay, content conflict, quota denial,
delete replay and reclaimed capacity. Mock/transport proofs do not qualify host isolation;
public ingress remains closed through T30.
