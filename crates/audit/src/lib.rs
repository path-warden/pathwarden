//! Durable evidence and explicit release authorization over one transactional backend.
//!
//! An intent is immutable and contains references and a request digest, never mutation values.
//! Staging commits pending state, not a success event. Acceptance atomically appends the event
//! and its release marker after checking the staged revisions and the live expiry guard.
//! A receipt describes a committed outcome; consumers still call `check_release` before release.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use async_trait::async_trait;
use parking_lot::Mutex;
use pw_backend::{Backend, Batch, BatchReceipt, Condition, Item, Mutation};
use pw_errs::{Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, VecDeque},
    io::Write,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

pub mod events {
    pub const SESSION_START: &str = "session.start";
    pub const SESSION_END: &str = "session.end";
    pub const SSH_LAUNCH_AUTHORIZED: &str = "ssh.launch.authorized";
    pub const APP_SESSION_START: &str = "app.session.start";
    pub const APP_SESSION_END: &str = "app.session.end";
    pub const CERT_ISSUED: &str = "cert.issued";
    pub const ACCESS_DENIED: &str = "access.denied";
    pub const AUTH_FAILURE: &str = "auth.failure";
    pub const BOT_JOIN_FAILURE: &str = "bot.join.failure";
    pub const CA_ROTATION: &str = "ca.rotation";
    pub const LOCK_CREATED: &str = "lock.created";
    pub const LOCK_DELETED: &str = "lock.deleted";
    pub const CREDENTIAL_THEFT: &str = "credential.theft";
    pub const TUNNEL_RECONNECT: &str = "tunnel.reconnect";
    pub const BUFFER_OVERFLOW: &str = "audit.buffer_overflow";
    pub const DATABASE_SESSION_START: &str = "database.session.start";
    pub const PATHWAY_CREATED: &str = "pathway.created";
    pub const PATHWAY_READY: &str = "pathway.ready";
    pub const PATHWAY_ACCESSED: &str = "pathway.accessed";
    pub const PATHWAY_TERMINATED: &str = "pathway.terminated";
    pub const PATHWAY_DENIED: &str = "pathway.denied";
    pub const PATHWAY_FAILED: &str = "pathway.failed";
    pub const FEDERATION_TOKEN_CREATED: &str = "federation.token.created";
    pub const FEDERATION_JOINED: &str = "federation.joined";
    pub const FEDERATION_JOIN_FAILURE: &str = "federation.join.failure";
    pub const FEDERATION_REMOTE_DELETED: &str = "federation.remote.deleted";
    pub const FEDERATION_TRUSTED_DELETED: &str = "federation.trusted.deleted";
    pub const RECORDING_STARTED: &str = "recording.started";
    pub const RECORDING_CLOSED: &str = "recording.closed";
    pub const RECORDING_TRUNCATED: &str = "recording.truncated";
    pub const RECORDING_FAILED: &str = "recording.failed";
    pub const RECORDING_VIEWED: &str = "recording.viewed";
    pub const RECORDING_ACCESS_DENIED: &str = "recording.access_denied";
    pub const RECORDING_DELETED: &str = "recording.deleted";
    pub const KUBE_EXEC: &str = "kube.exec";
    pub const KUBE_EXEC_END: &str = "kube.exec.end";
    pub const KUBE_PORTFORWARD: &str = "kube.portforward";
    pub const MFA_VERIFIED: &str = "mfa.verified";
    pub const ACCESS_MFA_REQUIRED: &str = "access.mfa_required";
    pub const DELEGATED_JOIN: &str = "join.delegated";
}

const MAX_BYTES: usize = 1024 * 1024;
const MAX_EVENTS: usize = 1024;

fn digest(parts: &[&str]) -> String {
    let mut hash = Sha256::new();
    for part in parts {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part.as_bytes());
    }
    format!("{:x}", hash.finalize())
}

fn nanos(time: SystemTime) -> u128 {
    time.duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AuditEvent {
    pub event_id: String,
    pub operation_id: String,
    pub phase: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub time: SystemTime,
    pub fields: BTreeMap<String, String>,
    pub committed_revision: Option<String>,
}

impl AuditEvent {
    pub fn new(kind: impl Into<String>) -> Self {
        let operation_id = uuid::Uuid::new_v4().to_string();
        Self {
            event_id: operation_id.clone(),
            operation_id,
            phase: "emit".into(),
            kind: kind.into(),
            time: SystemTime::now(),
            fields: BTreeMap::new(),
            committed_revision: None,
        }
    }

    pub fn with(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.fields.insert(key.into(), value.into());
        self
    }

    /// Bind a logical operation; durable preparation elects and preserves its first event UUID.
    pub fn for_operation(
        mut self,
        operation_id: impl Into<String>,
        phase: impl Into<String>,
    ) -> Self {
        self.operation_id = operation_id.into();
        self.phase = phase.into();
        self
    }

    pub fn at_revision(mut self, revision: impl Into<String>) -> Self {
        self.committed_revision = Some(revision.into());
        self
    }

    pub fn kind(&self) -> &str {
        &self.kind
    }

    pub fn release_ref(&self) -> ReleaseRef {
        ReleaseRef {
            operation_id: self.operation_id.clone(),
            phase: self.phase.clone(),
        }
    }

    /// Opaque ascending-time pagination cursor, not a capability or a storage write key.
    pub fn cursor(&self) -> String {
        format!(
            "/audit/index/{:032x}/{}",
            nanos(self.time),
            digest(&[&self.event_id])
        )
    }
}

impl<'de> Deserialize<'de> for AuditEvent {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Wire {
            event_id: String,
            operation_id: String,
            phase: String,
            #[serde(rename = "type")]
            kind: String,
            time: SystemTime,
            #[serde(default)]
            fields: BTreeMap<String, String>,
            #[serde(default)]
            committed_revision: Option<String>,
        }
        let wire = Wire::deserialize(deserializer)?;
        let event = Self {
            event_id: wire.event_id,
            operation_id: wire.operation_id,
            phase: wire.phase,
            kind: wire.kind,
            time: wire.time,
            fields: wire.fields,
            committed_revision: wire.committed_revision,
        };
        validate_event(&event).map_err(serde::de::Error::custom)?;
        Ok(event)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseRef {
    pub operation_id: String,
    pub phase: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditReceipt {
    pub event_id: String,
    pub operation_id: String,
    pub phase: String,
    pub committed_revision: String,
    pub audit_revision: String,
    /// Digest of the exact authorized request, when the workflow binds runtime arguments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_hash: Option<String>,
}
impl AuditReceipt {
    fn verify_atomic_state(&self, revision: &str, scope_hash: &str) -> Result<()> {
        if self.audit_revision != revision
            || self.committed_revision != revision
            || self.scope_hash.as_deref() != Some(scope_hash)
        {
            return Err(Error::access_denied(
                "state does not match its audited commit",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditIntent {
    pub event: AuditEvent,
    pub checks: Vec<Condition>,
    pub expires: Option<SystemTime>,
}

impl AuditIntent {
    pub fn new(event: AuditEvent, checks: Vec<Condition>, expires: Option<SystemTime>) -> Self {
        Self {
            event,
            checks,
            expires,
        }
    }
    pub fn release_ref(&self) -> ReleaseRef {
        self.event.release_ref()
    }
}

/// An unpublished atomic write. The original preparation must still be live
/// at any replacement attempt's commit; this is not a release receipt.
pub struct PendingWrite {
    pub intent: AuditIntent,
    pub fences: Vec<Condition>,
}

#[async_trait]
pub trait Log: Send + Sync {
    /// Durable evidence only. Ingested observations cannot mint workflow capabilities.
    async fn emit(&self, event: AuditEvent) -> Result<AuditReceipt>;
    async fn stage(&self, intent: AuditIntent, batch: Batch) -> Result<BatchReceipt>;
    async fn accept(&self, release: &ReleaseRef) -> Result<AuditReceipt>;
    async fn commit(&self, intent: AuditIntent, batch: Batch) -> Result<AuditReceipt>;
    async fn check_release(&self, release: &ReleaseRef) -> Result<AuditReceipt>;
    /// Inspect an interrupted single-key publication without accepting or changing it.
    async fn pending_write(
        &self,
        _release: &ReleaseRef,
        _key: &str,
    ) -> Result<Option<PendingWrite>> {
        Err(Error::unavailable("pending audit writes not supported"))
    }
    /// Evidence of an exact, already committed write, not authority to repeat it.
    async fn verify_committed_state(
        &self,
        release: &ReleaseRef,
        revision: &str,
        scope_hash: &str,
    ) -> Result<()> {
        self.check_release(release)
            .await?
            .verify_atomic_state(revision, scope_hash)
    }
    fn is_bound_to(&self, backend: &dyn Backend) -> bool;
    async fn search(&self, kind: Option<String>, limit: usize) -> Result<Vec<AuditEvent>>;
}

/// Diagnostic ring only: deliberately does not implement the mandatory durable `Log` contract.
pub struct BufferLog {
    cap: usize,
    events: Mutex<VecDeque<AuditEvent>>,
}

impl BufferLog {
    pub fn new(cap: usize) -> Self {
        let cap = cap.clamp(1, MAX_EVENTS);
        Self {
            cap,
            events: Mutex::new(VecDeque::with_capacity(cap)),
        }
    }
    pub async fn emit(&self, event: AuditEvent) -> Result<()> {
        validate_event(&event)?;
        bounded_json(&event)?;
        let mut events = self.events.lock();
        if events.len() == self.cap {
            // Reserve the loss signal and, when capacity allows, the newest event.
            while events.len() > self.cap.saturating_sub(2) {
                events.pop_front();
            }
            events.push_back(AuditEvent::new(events::BUFFER_OVERFLOW));
            if self.cap == 1 {
                return Ok(());
            }
        }
        events.push_back(event);
        Ok(())
    }
    pub async fn search(&self, kind: Option<String>, limit: usize) -> Result<Vec<AuditEvent>> {
        Ok(self
            .events
            .lock()
            .iter()
            .filter(|event| kind.as_ref().is_none_or(|kind| &event.kind == kind))
            .take(page_limit(limit))
            .cloned()
            .collect())
    }
}

pub struct MetricsLog {
    inner: Arc<dyn Log>,
    metrics: Arc<pw_metrics::Metrics>,
}
impl MetricsLog {
    pub fn new(inner: Arc<dyn Log>, metrics: Arc<pw_metrics::Metrics>) -> Self {
        Self { inner, metrics }
    }
    fn count(&self, kind: u8) {
        match kind {
            1 => self.metrics.incr_cert_issued(),
            2 => self.metrics.incr_auth_failure(),
            3 => self.metrics.incr_pathway_created(),
            4 => self.metrics.incr_okta_delivery_failure(),
            5 => self.metrics.incr_okta_assignment_drained(),
            _ => {}
        }
    }
}
fn metric_kind(kind: &str) -> u8 {
    match kind {
        events::CERT_ISSUED => 1,
        events::AUTH_FAILURE => 2,
        events::PATHWAY_CREATED => 3,
        "okta.assignment.readback_unavailable" | "okta.assignment.writer_unavailable"
        | "okta.assignment.outcome_unknown" | "okta.assignment.ownership_review"
        | "okta.assignment.stale_authority" => 4,
        "okta.assignment.drained" => 5,
        _ => 0,
    }
}
#[async_trait]
impl Log for MetricsLog {
    async fn emit(&self, event: AuditEvent) -> Result<AuditReceipt> {
        let kind = metric_kind(&event.kind);
        let receipt = self.inner.emit(event).await?;
        self.count(kind);
        Ok(receipt)
    }
    async fn stage(&self, intent: AuditIntent, batch: Batch) -> Result<BatchReceipt> {
        self.inner.stage(intent, batch).await
    }
    async fn accept(&self, release: &ReleaseRef) -> Result<AuditReceipt> {
        self.inner.accept(release).await
    }
    async fn commit(&self, intent: AuditIntent, batch: Batch) -> Result<AuditReceipt> {
        let kind = metric_kind(&intent.event.kind);
        let receipt = self.inner.commit(intent, batch).await?;
        self.count(kind);
        Ok(receipt)
    }
    async fn check_release(&self, release: &ReleaseRef) -> Result<AuditReceipt> {
        self.inner.check_release(release).await
    }
    async fn pending_write(&self, release: &ReleaseRef, key: &str) -> Result<Option<PendingWrite>> {
        self.inner.pending_write(release, key).await
    }
    async fn verify_committed_state(
        &self,
        release: &ReleaseRef,
        revision: &str,
        scope_hash: &str,
    ) -> Result<()> {
        self.inner
            .verify_committed_state(release, revision, scope_hash)
            .await
    }
    fn is_bound_to(&self, backend: &dyn Backend) -> bool {
        self.inner.is_bound_to(backend)
    }
    async fn search(&self, kind: Option<String>, limit: usize) -> Result<Vec<AuditEvent>> {
        self.inner.search(kind, limit).await
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum Mode {
    Observation,
    Atomic,
    Staged,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum Binding {
    Put(String),
    Delete(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredIntent {
    event: AuditEvent,
    fingerprint: String,
    mode: Mode,
    checks: Vec<Condition>,
    expires: Option<SystemTime>,
    bindings: Vec<Binding>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Marker {
    event_id: String,
    fingerprint: String,
    accepted: bool,
    release_authorized: bool,
    state_revision: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct StateStamp {
    fingerprint: String,
}

#[derive(Serialize, Deserialize)]
struct Index {
    event_key: String,
    encoded_bytes: usize,
}

struct Prepared {
    intent: StoredIntent,
    revision: String,
}
struct Keys {
    intent: String,
    marker: String,
    guard: String,
    staged: String,
    prepare_operation: String,
    accept_operation: String,
}

impl Keys {
    fn new(release: &ReleaseRef) -> Self {
        let suffix = format!(
            "{}/{}",
            digest(&[&release.operation_id]),
            digest(&[&release.phase])
        );
        let identity = digest(&[&release.operation_id, &release.phase]);
        Self {
            intent: format!("/audit/intents/{suffix}"),
            marker: format!("/audit/releases/{suffix}"),
            guard: format!("/audit/guards/{suffix}"),
            staged: format!("/audit/staged/{suffix}"),
            prepare_operation: format!("audit:prepare:{identity}"),
            accept_operation: format!("audit:accept:{identity}"),
        }
    }
}

pub struct BackendLog {
    backend: Arc<dyn Backend>,
}

impl BackendLog {
    pub fn new(backend: Arc<dyn Backend>) -> Self {
        Self { backend }
    }

    fn event_key(event: &AuditEvent) -> String {
        format!("/audit/events/{}", digest(&[&event.event_id]))
    }

    fn proposed(intent: AuditIntent, batch: &Batch, mode: Mode) -> Result<StoredIntent> {
        validate_event(&intent.event)?;
        if batch.writes.iter().any(|mutation| match mutation {
            Mutation::Put(item) => item.key.starts_with("/audit/"),
            Mutation::Delete { key, .. } => key.starts_with("/audit/"),
        }) {
            return Err(Error::bad_parameter(
                "state mutations cannot write audit-owned keys",
            ));
        }
        if !batch.writes.is_empty() && intent.event.committed_revision.is_some() {
            return Err(Error::bad_parameter(
                "a new state commit cannot claim a prior revision",
            ));
        }
        // Mutation values participate only in the backend's streaming digest, never the intent.
        let batch_digest = batch.fingerprint()?;
        let event = &intent.event;
        let payload = bounded_json(&(
            mode,
            &event.operation_id,
            &event.phase,
            &event.kind,
            &event.fields,
            &event.committed_revision,
            &intent.checks,
            intent.expires,
            batch_digest,
        ))?;
        let fingerprint = format!("{:x}", Sha256::digest(&payload));
        let bindings = batch
            .writes
            .iter()
            .map(|mutation| match mutation {
                Mutation::Put(item) => Binding::Put(item.key.clone()),
                Mutation::Delete { key, .. } => Binding::Delete(key.clone()),
            })
            .collect();
        Ok(StoredIntent {
            event: intent.event,
            fingerprint,
            mode,
            checks: intent.checks,
            // Match durable TTL precision without extending the deadline. The fingerprint above
            // retains the original request precision, so distinct retries still conflict.
            expires: pw_backend_sql::ms_to_expiry(pw_backend_sql::expiry_to_ms(intent.expires)),
            bindings,
        })
    }

    async fn load_intent(&self, keys: &Keys) -> Result<Prepared> {
        let item = self.backend.get(&keys.intent).await?;
        let intent: StoredIntent = decode(&item.value)?;
        if Keys::new(&intent.event.release_ref()).intent != keys.intent {
            return Err(Error::access_denied("audit intent identity mismatch"));
        }
        Ok(Prepared {
            intent,
            revision: item.revision,
        })
    }

    /// First writer fixes timestamp and payload. Preparation has no authority and no state writes.
    async fn prepare(&self, proposed: StoredIntent, keys: &Keys) -> Result<Prepared> {
        match self.load_intent(keys).await {
            Ok(existing) => return same_intent(existing, &proposed),
            Err(Error::NotFound(_)) => {}
            Err(error) => return Err(error),
        }
        let marker = Marker {
            event_id: proposed.event.event_id.clone(),
            fingerprint: proposed.fingerprint.clone(),
            accepted: false,
            release_authorized: false,
            state_revision: None,
        };
        let mut guard = Item::new(keys.guard.clone(), proposed.fingerprint.as_bytes().to_vec());
        guard.expires = proposed.expires;
        let writes = vec![
            Mutation::Put(Item::new(keys.intent.clone(), bounded_json(&proposed)?)),
            Mutation::Put(Item::new(keys.marker.clone(), bounded_json(&marker)?)),
            Mutation::Put(guard),
        ];
        let result = self
            .backend
            .conditional_batch(Batch {
                operation_id: keys.prepare_operation.clone(),
                checks: vec![
                    Condition::Absent {
                        key: keys.intent.clone(),
                    },
                    Condition::Absent {
                        key: keys.marker.clone(),
                    },
                    Condition::Absent {
                        key: keys.guard.clone(),
                    },
                ],
                writes,
            })
            .await;
        match result {
            Ok(receipt) => Ok(Prepared {
                intent: proposed,
                revision: receipt.commit_revision,
            }),
            // A concurrent first writer or a lost preparation response is resolved by immutable
            // identity. No original mutation values are copied or blindly retried here.
            Err(error) => match self.load_intent(keys).await {
                Ok(existing) => same_intent(existing, &proposed),
                Err(_) => Err(error),
            },
        }
    }

    async fn marker(&self, prepared: &Prepared, keys: &Keys) -> Result<(Marker, Item)> {
        let item = self.backend.get(&keys.marker).await?;
        let marker: Marker = decode(&item.value)?;
        if marker.event_id != prepared.intent.event.event_id
            || marker.fingerprint != prepared.intent.fingerprint
        {
            return Err(Error::access_denied("release marker identity mismatch"));
        }
        if !marker.accepted && item.revision != prepared.revision {
            return Err(Error::access_denied("pending release marker was replaced"));
        }
        Ok((marker, item))
    }

    async fn guard(&self, prepared: &Prepared, keys: &Keys) -> Result<()> {
        // Backend get rejects expired guards. Revision also forbids extending or replacing one.
        let guard = self.backend.get(&keys.guard).await?;
        if guard.revision != prepared.revision
            || guard.expires != prepared.intent.expires
            || guard.value != prepared.intent.fingerprint.as_bytes()
        {
            return Err(Error::access_denied("release expiry guard changed"));
        }
        Ok(())
    }

    async fn accepted(
        &self,
        prepared: &Prepared,
        marker: &Marker,
        marker_item: &Item,
    ) -> Result<AuditReceipt> {
        if !marker.accepted {
            return Err(Error::access_denied("release has no accepted evidence"));
        }
        let item = self
            .backend
            .get(&Self::event_key(&prepared.intent.event))
            .await?;
        let mut event: AuditEvent = decode(&item.value)?;
        let expected = &prepared.intent.event;
        let expected_revision = if prepared.intent.mode == Mode::Staged {
            if marker
                .state_revision
                .as_ref()
                .is_none_or(|revision| revision.is_empty())
            {
                return Err(Error::access_denied(
                    "staged release lacks its state revision",
                ));
            }
            &marker.state_revision
        } else {
            &expected.committed_revision
        };
        if event.event_id != expected.event_id
            || event.operation_id != expected.operation_id
            || event.phase != expected.phase
            || event.kind != expected.kind
            || event.time != expected.time
            || event.fields != expected.fields
            || &event.committed_revision != expected_revision
            || item.revision != marker_item.revision
        {
            return Err(Error::access_denied(
                "event and release were not accepted together",
            ));
        }
        Ok(AuditReceipt {
            event_id: event.event_id,
            operation_id: event.operation_id,
            phase: event.phase,
            committed_revision: event
                .committed_revision
                .unwrap_or_else(|| item.revision.clone()),
            audit_revision: item.revision,
            scope_hash: event.fields.remove("scope_hash"),
        })
    }

    fn publication(
        &self,
        prepared: &Prepared,
        keys: &Keys,
        state_revision: Option<String>,
    ) -> Result<Vec<Mutation>> {
        let event = &prepared.intent.event;
        let bytes = bounded_json(event)?;
        let event_key = Self::event_key(event);
        let index = bounded_json(&Index {
            event_key: event_key.clone(),
            encoded_bytes: bytes.len(),
        })?;
        let recent_key = format!(
            "/audit/recent/{:032x}/{}",
            u128::MAX - nanos(event.time),
            digest(&[&event.event_id])
        );
        let kind_key = format!(
            "/audit/kinds/{}/{:032x}/{}",
            digest(&[&event.kind]),
            u128::MAX - nanos(event.time),
            digest(&[&event.event_id])
        );
        let marker = Marker {
            event_id: event.event_id.clone(),
            fingerprint: prepared.intent.fingerprint.clone(),
            accepted: true,
            release_authorized: prepared.intent.mode != Mode::Observation,
            state_revision,
        };
        Ok(vec![
            Mutation::Put(Item::new(event_key, bytes)),
            Mutation::Put(Item::new(event.cursor(), index.clone())),
            Mutation::Put(Item::new(recent_key, index.clone())),
            Mutation::Put(Item::new(kind_key, index)),
            Mutation::Put(Item::new(keys.marker.clone(), bounded_json(&marker)?)),
        ])
    }

    fn publication_checks(prepared: &Prepared, keys: &Keys) -> Vec<Condition> {
        vec![
            Condition::Revision {
                key: keys.intent.clone(),
                revision: prepared.revision.clone(),
            },
            Condition::Revision {
                key: keys.marker.clone(),
                revision: prepared.revision.clone(),
            },
            // Revision predicates test live state at the serialized backend commit, including TTL.
            Condition::Revision {
                key: keys.guard.clone(),
                revision: prepared.revision.clone(),
            },
            Condition::Absent {
                key: Self::event_key(&prepared.intent.event),
            },
            Condition::Absent {
                key: prepared.intent.event.cursor(),
            },
        ]
    }

    async fn atomic(
        &self,
        intent: AuditIntent,
        mut batch: Batch,
        mode: Mode,
    ) -> Result<AuditReceipt> {
        let keys = Keys::new(&intent.release_ref());
        let prepared = self
            .prepare(Self::proposed(intent, &batch, mode)?, &keys)
            .await?;
        let (marker, item) = self.marker(&prepared, &keys).await?;
        if marker.accepted {
            return self.accepted(&prepared, &marker, &item).await;
        }
        batch.checks.extend(prepared.intent.checks.clone());
        batch
            .checks
            .extend(Self::publication_checks(&prepared, &keys));
        batch
            .writes
            .extend(self.publication(&prepared, &keys, None)?);
        batch.operation_id = keys.accept_operation.clone();
        self.backend.conditional_batch(batch).await?;
        let (marker, item) = self.marker(&prepared, &keys).await?;
        self.accepted(&prepared, &marker, &item).await
    }

    /// Ascending-time, bounded pagination. Zero limit means at most 1024 events / 1 MiB.
    pub async fn search_range(
        &self,
        from: u64,
        to: u64,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<AuditEvent>> {
        if from > to {
            return Err(Error::bad_parameter("audit time range is reversed"));
        }
        let lower = format!("/audit/index/{:032x}/", u128::from(from) * 1_000_000);
        let end = format!("/audit/index/{:032x}/", (u128::from(to) + 1) * 1_000_000);
        let start = match after {
            Some(cursor)
                if cursor.starts_with("/audit/index/")
                    && cursor >= lower.as_str()
                    && cursor < end.as_str() =>
            {
                format!("{cursor}~")
            }
            Some(_) => {
                return Err(Error::bad_parameter(
                    "audit cursor is outside the requested range",
                ))
            }
            None => lower,
        };
        self.scan(start, &end, None, limit).await
    }

    async fn scan(
        &self,
        mut start: String,
        end: &str,
        kind: Option<String>,
        limit: usize,
    ) -> Result<Vec<AuditEvent>> {
        let mut events = Vec::new();
        let mut bytes = 0usize;
        // Read bounded pointer records before fetching bodies: never load the entire audit log.
        while events.len() < page_limit(limit) {
            let mut page = self.backend.get_range(&start, end, 1).await?;
            let Some(pointer) = page.pop() else {
                break;
            };
            start = format!("{}~", pointer.key);
            let index: Index = decode(&pointer.value)?;
            if index.encoded_bytes > MAX_BYTES {
                return Err(Error::internal("oversized persisted audit event"));
            }
            if index.encoded_bytes > MAX_BYTES - bytes {
                break;
            }
            let item = self.backend.get(&index.event_key).await?;
            if item.value.len() != index.encoded_bytes {
                return Err(Error::internal("audit index size mismatch"));
            }
            let response_bytes = item
                .value
                .len()
                .saturating_add(item.revision.len())
                .saturating_add(32);
            if response_bytes > MAX_BYTES - bytes {
                break;
            }
            let mut event: AuditEvent = decode(&item.value)?;
            if Self::event_key(&event) != index.event_key {
                return Err(Error::internal("audit index identity mismatch"));
            }
            if kind.as_ref().is_some_and(|kind| &event.kind != kind) {
                return Err(Error::internal("audit kind index mismatch"));
            }
            bytes += response_bytes;
            if event.committed_revision.is_none() {
                event.committed_revision = Some(item.revision);
            }
            events.push(event);
            if bytes == MAX_BYTES {
                break;
            }
        }
        Ok(events)
    }
}

#[async_trait]
impl Log for BackendLog {
    async fn emit(&self, event: AuditEvent) -> Result<AuditReceipt> {
        let operation_id = format!(
            "audit:emit:{}",
            digest(&[&event.operation_id, &event.phase])
        );
        self.atomic(
            AuditIntent::new(event, vec![], None),
            Batch {
                operation_id,
                checks: vec![],
                writes: vec![],
            },
            Mode::Observation,
        )
        .await
    }

    async fn stage(&self, intent: AuditIntent, mut batch: Batch) -> Result<BatchReceipt> {
        let keys = Keys::new(&intent.release_ref());
        let prepared = self
            .prepare(Self::proposed(intent, &batch, Mode::Staged)?, &keys)
            .await?;
        batch.operation_id = format!("{}:stage", keys.accept_operation);
        batch.checks.extend(prepared.intent.checks.clone());
        batch.checks.extend([
            Condition::Revision {
                key: keys.intent.clone(),
                revision: prepared.revision.clone(),
            },
            Condition::Revision {
                key: keys.marker.clone(),
                revision: prepared.revision.clone(),
            },
            Condition::Absent {
                key: keys.staged.clone(),
            },
        ]);
        batch.writes.push(Mutation::Put(Item::new(
            keys.staged,
            bounded_json(&StateStamp {
                fingerprint: prepared.intent.fingerprint,
            })?,
        )));
        self.backend.conditional_batch(batch).await
    }

    async fn accept(&self, release: &ReleaseRef) -> Result<AuditReceipt> {
        let keys = Keys::new(release);
        let mut prepared = self.load_intent(&keys).await?;
        if prepared.intent.mode != Mode::Staged {
            return Err(Error::access_denied(
                "operation has no staged outcome to accept",
            ));
        }
        let (marker, item) = self.marker(&prepared, &keys).await?;
        if marker.accepted {
            self.guard(&prepared, &keys).await?;
            return self.accepted(&prepared, &marker, &item).await;
        }
        let stamp_item = self.backend.get(&keys.staged).await?;
        let stamp: StateStamp = decode(&stamp_item.value)?;
        if stamp.fingerprint != prepared.intent.fingerprint {
            return Err(Error::access_denied("staged state identity mismatch"));
        }
        let mut checks = Self::publication_checks(&prepared, &keys);
        let binding_keys: Vec<&str> = prepared
            .intent
            .bindings
            .iter()
            .map(|binding| match binding {
                Binding::Put(key) | Binding::Delete(key) => key.as_str(),
            })
            .collect();
        // Stage already enforced every intent predicate before writing state. At acceptance,
        // a predicate on a key written by that stage must be replaced by the exact
        // post-stage binding; requiring its old revision/absence as well is contradictory.
        checks.extend(
            prepared
                .intent
                .checks
                .iter()
                .filter(|condition| {
                    let key = match condition {
                        Condition::Absent { key }
                        | Condition::Present { key }
                        | Condition::Revision { key, .. } => key,
                    };
                    !binding_keys.contains(&key.as_str())
                })
                .cloned(),
        );
        checks.push(Condition::Revision {
            key: keys.staged.clone(),
            revision: stamp_item.revision.clone(),
        });
        checks.extend(
            prepared
                .intent
                .bindings
                .iter()
                .map(|binding| match binding {
                    Binding::Put(key) => Condition::Revision {
                        key: key.clone(),
                        revision: stamp_item.revision.clone(),
                    },
                    Binding::Delete(key) => Condition::Absent { key: key.clone() },
                }),
        );
        prepared.intent.event.committed_revision = Some(stamp_item.revision.clone());
        let writes = self.publication(&prepared, &keys, Some(stamp_item.revision))?;
        self.backend
            .conditional_batch(Batch {
                operation_id: keys.accept_operation.clone(),
                checks,
                writes,
            })
            .await?;
        let (marker, item) = self.marker(&prepared, &keys).await?;
        self.accepted(&prepared, &marker, &item).await
    }

    async fn commit(&self, intent: AuditIntent, batch: Batch) -> Result<AuditReceipt> {
        self.atomic(intent, batch, Mode::Atomic).await
    }

    async fn pending_write(&self, release: &ReleaseRef, key: &str) -> Result<Option<PendingWrite>> {
        let keys = Keys::new(release);
        let prepared = match self.load_intent(&keys).await {
            Ok(prepared) => prepared,
            Err(Error::NotFound(_)) => return Ok(None),
            Err(error) => return Err(error),
        };
        let (marker, _) = self.marker(&prepared, &keys).await?;
        if marker.accepted
            || prepared.intent.mode != Mode::Atomic
            || !matches!(prepared.intent.bindings.as_slice(), [Binding::Put(k)] if k == key)
        {
            return Err(Error::already_exists(
                "operation is not a pending atomic write",
            ));
        }
        self.guard(&prepared, &keys).await?;
        let fences = Self::publication_checks(&prepared, &keys);
        let intent = prepared.intent;
        Ok(Some(PendingWrite {
            intent: AuditIntent::new(intent.event, intent.checks, intent.expires),
            fences,
        }))
    }
    async fn check_release(&self, release: &ReleaseRef) -> Result<AuditReceipt> {
        let keys = Keys::new(release);
        let prepared = self.load_intent(&keys).await?;
        let (marker, item) = self.marker(&prepared, &keys).await?;
        if !marker.release_authorized || prepared.intent.mode == Mode::Observation {
            return Err(Error::access_denied(
                "operation is not authorized for release",
            ));
        }
        self.guard(&prepared, &keys).await?;
        self.accepted(&prepared, &marker, &item).await
    }

    async fn verify_committed_state(
        &self,
        release: &ReleaseRef,
        revision: &str,
        scope_hash: &str,
    ) -> Result<()> {
        let keys = Keys::new(release);
        let prepared = self.load_intent(&keys).await?;
        let (marker, item) = self.marker(&prepared, &keys).await?;
        if prepared.intent.mode != Mode::Atomic || !marker.release_authorized {
            return Err(Error::access_denied("not an authorized atomic commit"));
        }
        // The transaction tested the live guard when publishing the state and event.
        // Proving that past commit must neither require nor renew a live release.
        self.accepted(&prepared, &marker, &item)
            .await?
            .verify_atomic_state(revision, scope_hash)
    }

    fn is_bound_to(&self, backend: &dyn Backend) -> bool {
        std::ptr::addr_eq(Arc::as_ptr(&self.backend), backend as *const dyn Backend)
    }

    async fn search(&self, kind: Option<String>, limit: usize) -> Result<Vec<AuditEvent>> {
        let (start, end) = match &kind {
            Some(kind) => {
                let prefix = format!("/audit/kinds/{}", digest(&[kind]));
                (format!("{prefix}/"), format!("{prefix}0"))
            }
            None => ("/audit/recent/".into(), "/audit/recent0".into()),
        };
        self.scan(start, &end, kind, limit).await
    }
}

fn same_intent(existing: Prepared, proposed: &StoredIntent) -> Result<Prepared> {
    if existing.intent.fingerprint != proposed.fingerprint || existing.intent.mode != proposed.mode
    {
        return Err(Error::already_exists("audit operation payload conflict"));
    }
    Ok(existing)
}

fn page_limit(limit: usize) -> usize {
    if limit == 0 {
        MAX_EVENTS
    } else {
        limit.min(MAX_EVENTS)
    }
}

fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    if bytes.len() > MAX_BYTES {
        return Err(Error::internal("oversized audit record"));
    }
    serde_json::from_slice(bytes).map_err(|_| Error::internal("invalid audit record"))
}

fn validate_event(event: &AuditEvent) -> Result<()> {
    if [
        &event.event_id,
        &event.operation_id,
        &event.phase,
        &event.kind,
    ]
    .iter()
    .any(|value| value.is_empty() || value.len() > 1024)
    {
        return Err(Error::bad_parameter("audit identity is empty or oversized"));
    }
    let id = uuid::Uuid::parse_str(&event.event_id)
        .map_err(|_| Error::bad_parameter("audit event identity must be a UUID"))?;
    if id.hyphenated().encode_lower(&mut [0; 36]).as_bytes() != event.event_id.as_bytes() {
        return Err(Error::bad_parameter(
            "audit event UUID must use canonical lowercase form",
        ));
    }
    if event
        .committed_revision
        .as_ref()
        .is_some_and(|revision| revision.is_empty() || revision == "pending")
    {
        return Err(Error::bad_parameter(
            "audit revision must name a committed state",
        ));
    }
    for (key, value) in &event.fields {
        let key = key.to_ascii_lowercase();
        let reference = ["_id", "_hash", "_fingerprint", "_type", "_code"]
            .iter()
            .any(|suffix| key.ends_with(suffix));
        // Byte counters are bounded numeric metadata, not captured session/request payloads.
        let byte_count = key.split('_').any(|part| part == "bytes") && value.parse::<u64>().is_ok();
        let sensitive = [
            "secret",
            "password",
            "private_key",
            "bearer",
            "authorization",
            "cookie",
            "token",
            "assertion",
            "pem",
            "command",
            "error",
            "body",
        ]
        .iter()
        .any(|word| key.contains(word))
            || (key.contains("bytes") && !byte_count);
        if (sensitive && !reference)
            || value.contains("-----BEGIN ")
            || value
                .get(..7)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("bearer "))
        {
            return Err(Error::bad_parameter(
                "audit fields contain secret material or unstructured payloads",
            ));
        }
    }
    Ok(())
}

struct BoundedWriter {
    bytes: Vec<u8>,
}
impl Write for BoundedWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() > MAX_BYTES - self.bytes.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "audit payload exceeds 1 MiB",
            ));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
fn bounded_json<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let mut writer = BoundedWriter { bytes: Vec::new() };
    serde_json::to_writer(&mut writer, value)
        .map_err(|_| Error::bad_parameter("audit payload exceeds serialization bounds"))?;
    Ok(writer.bytes)
}
