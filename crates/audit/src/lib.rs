//! Structured audit log with a bounded ring buffer (design.md §3.8; Requirement 21.1-2).
//!
//! When the backing buffer is full, the oldest event is dropped and a synthetic
//! `audit.buffer_overflow` event records the loss, so a downstream reader can detect gaps.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use async_trait::async_trait;
use parking_lot::Mutex;
use pw_backend::{Backend, Item};
use pw_errs::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// Well-known audit event type strings.
pub mod events {
    pub const SESSION_START: &str = "session.start";
    pub const SESSION_END: &str = "session.end";
    pub const APP_SESSION_START: &str = "app.session.start";
    pub const APP_SESSION_END: &str = "app.session.end";
    pub const CERT_ISSUED: &str = "cert.issued";
    pub const ACCESS_DENIED: &str = "access.denied";
    pub const AUTH_FAILURE: &str = "auth.failure";
    pub const BOT_JOIN_FAILURE: &str = "bot.join.failure";
    pub const CA_ROTATION: &str = "ca.rotation";
    pub const LOCK_CREATED: &str = "lock.created";
    pub const LOCK_DELETED: &str = "lock.deleted";
    /// A renewable/bot certificate was renewed from a stale generation — suspected credential theft
    /// (teleport-parity-hardening Requirement 1.5). The affected bot is auto-locked.
    pub const CREDENTIAL_THEFT: &str = "credential.theft";
    pub const TUNNEL_RECONNECT: &str = "tunnel.reconnect";
    pub const BUFFER_OVERFLOW: &str = "audit.buffer_overflow";
    /// A database session passed mandatory proxy admission and is about to be relayed.
    pub const DATABASE_SESSION_START: &str = "database.session.start";
    // Pathways lifecycle + access events (specs/pathways; Requirement 13).
    pub const PATHWAY_CREATED: &str = "pathway.created";
    pub const PATHWAY_READY: &str = "pathway.ready";
    pub const PATHWAY_ACCESSED: &str = "pathway.accessed";
    pub const PATHWAY_TERMINATED: &str = "pathway.terminated";
    pub const PATHWAY_DENIED: &str = "pathway.denied";
    pub const PATHWAY_FAILED: &str = "pathway.failed";

    // Trusted clusters / federation (specs/trusted-clusters; Requirement 2.7, 7.5).
    pub const FEDERATION_TOKEN_CREATED: &str = "federation.token.created";
    pub const FEDERATION_JOINED: &str = "federation.joined";
    pub const FEDERATION_JOIN_FAILURE: &str = "federation.join.failure";
    /// Root-side: a root revoked/deleted a connected leaf (remote-cluster record).
    pub const FEDERATION_REMOTE_DELETED: &str = "federation.remote.deleted";
    /// Leaf-side: a leaf removed its trust in a root (trusted-cluster record).
    pub const FEDERATION_TRUSTED_DELETED: &str = "federation.trusted.deleted";

    // Session recording (specs/session-recording; Requirements 3, 6, 8, 9).
    /// A durable recording was opened.
    pub const RECORDING_STARTED: &str = "recording.started";
    /// A recording was finalized normally (carries the close reason).
    pub const RECORDING_CLOSED: &str = "recording.closed";
    /// A recording hit the size cap and was truncated (REQ-004).
    pub const RECORDING_TRUNCATED: &str = "recording.truncated";
    /// A recording write failed mid-session; the failure policy decided the outcome (REQ-020/021).
    pub const RECORDING_FAILED: &str = "recording.failed";
    /// An authorized user viewed a recording's content (REQ-030).
    pub const RECORDING_VIEWED: &str = "recording.viewed";
    /// A recording access request was denied by RBAC (REQ-029).
    pub const RECORDING_ACCESS_DENIED: &str = "recording.access_denied";
    /// A recording was deleted by the retention sweep (REQ-034).
    pub const RECORDING_DELETED: &str = "recording.deleted";

    // Kubernetes access (Requirement 12.4).
    /// A `kubectl exec` (pod exec) request was authorized and forwarded to the API server.
    pub const KUBE_EXEC: &str = "kube.exec";
    /// A previously-started `kubectl exec` session finished.
    pub const KUBE_EXEC_END: &str = "kube.exec.end";
    /// A `kubectl port-forward` request was authorized and forwarded to the API server.
    pub const KUBE_PORTFORWARD: &str = "kube.portforward";

    // Per-session MFA (specs/per-session-mfa-and-ttl; REQ-146/147).
    /// A step-up WebAuthn assertion succeeded and an MFA-verified certificate was issued.
    pub const MFA_VERIFIED: &str = "mfa.verified";
    /// Access was denied because a role required per-session MFA the certificate did not prove;
    /// distinct from an ordinary RBAC denial.
    pub const ACCESS_MFA_REQUIRED: &str = "access.mfa_required";

    // Delegated join (specs/kubernetes-serviceaccount-join; REQ-164).
    /// A resource bootstrapped via a delegated (secretless) join method; carries `method` and the
    /// verified `subject` (e.g. a Kubernetes `namespace:serviceaccount`).
    pub const DELEGATED_JOIN: &str = "join.delegated";
}

/// A structured audit event: a unique id (assigned when persisted), a type, a timestamp, and
/// string-valued fields (Requirement 6.5). `id` is `None` for a freshly-constructed, not-yet-persisted
/// event and is populated by a durable [`Log`] on write.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditEvent {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(rename = "type")]
    pub kind: String,
    pub time: SystemTime,
    #[serde(default)]
    pub fields: BTreeMap<String, String>,
}

impl AuditEvent {
    pub fn new(kind: impl Into<String>) -> Self {
        AuditEvent {
            id: None,
            kind: kind.into(),
            time: SystemTime::now(),
            fields: BTreeMap::new(),
        }
    }
    /// Builder: attach a field.
    pub fn with(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.fields.insert(key.into(), value.into());
        self
    }
}

/// The audit logging contract.
#[async_trait]
pub trait Log: Send + Sync {
    async fn emit(&self, event: AuditEvent) -> Result<()>;
    /// Return up to `limit` recent events, optionally filtered by `kind`.
    async fn search(&self, kind: Option<String>, limit: usize) -> Result<Vec<AuditEvent>>;
}

/// In-memory bounded audit log.
pub struct BufferLog {
    cap: usize,
    events: Mutex<VecDeque<AuditEvent>>,
}

impl BufferLog {
    pub fn new(cap: usize) -> Self {
        BufferLog {
            cap: cap.max(1),
            events: Mutex::new(VecDeque::with_capacity(cap.max(1))),
        }
    }
}

#[async_trait]
impl Log for BufferLog {
    async fn emit(&self, event: AuditEvent) -> Result<()> {
        let mut q = self.events.lock();
        if q.len() >= self.cap {
            // Drop the oldest and record the loss exactly once per overflow episode.
            q.pop_front();
            let already_flagged = q
                .back()
                .map(|e| e.kind == events::BUFFER_OVERFLOW)
                .unwrap_or(false);
            if !already_flagged {
                if q.len() >= self.cap {
                    q.pop_front();
                }
                q.push_back(AuditEvent::new(events::BUFFER_OVERFLOW));
            }
        }
        q.push_back(event);
        Ok(())
    }

    async fn search(&self, kind: Option<String>, limit: usize) -> Result<Vec<AuditEvent>> {
        let q = self.events.lock();
        let out: Vec<AuditEvent> = q
            .iter()
            .filter(|e| kind.as_ref().map(|k| &e.kind == k).unwrap_or(true))
            .take(if limit == 0 { usize::MAX } else { limit })
            .cloned()
            .collect();
        Ok(out)
    }
}

/// A [`Log`] decorator that bumps cumulative [`pw_metrics::Metrics`] counters as a side effect of
/// emission, then delegates to an inner log (specs/admin-web-ui; Requirement 12.1). Because
/// cert-issued, auth-failure, and pathway-created already emit audit events at exactly the right
/// call sites, wrapping the audit log instruments all three with no change to any handler.
pub struct MetricsLog {
    inner: std::sync::Arc<dyn Log>,
    metrics: std::sync::Arc<pw_metrics::Metrics>,
}

impl MetricsLog {
    pub fn new(
        inner: std::sync::Arc<dyn Log>,
        metrics: std::sync::Arc<pw_metrics::Metrics>,
    ) -> Self {
        MetricsLog { inner, metrics }
    }
}

#[async_trait]
impl Log for MetricsLog {
    async fn emit(&self, event: AuditEvent) -> Result<()> {
        match event.kind.as_str() {
            events::CERT_ISSUED => self.metrics.incr_cert_issued(),
            events::AUTH_FAILURE => self.metrics.incr_auth_failure(),
            events::PATHWAY_CREATED => self.metrics.incr_pathway_created(),
            _ => {}
        }
        self.inner.emit(event).await
    }

    async fn search(&self, kind: Option<String>, limit: usize) -> Result<Vec<AuditEvent>> {
        self.inner.search(kind, limit).await
    }
}

/// A durable, append-only [`Log`] backed by the cluster [`Backend`] (Requirement 6.1-6.5). Each event
/// is written once under a time-ordered, collision-free key `/audit/<millis:016x>-<seq:08x>` via
/// `create` — append-only, since a duplicate key errors rather than overwriting (Requirement 6.2).
/// Because every event is persisted synchronously, any in-memory buffer is only ever a read cache and
/// never the system of record, so nothing is silently dropped (Requirement 6.3).
pub struct BackendLog {
    backend: Arc<dyn Backend>,
    seq: AtomicU64,
}

const AUDIT_PREFIX: &str = "/audit/";
/// Exclusive upper bound for a full prefix scan (`'/' + 1 == '0'`).
const AUDIT_END: &str = "/audit0";

impl BackendLog {
    pub fn new(backend: Arc<dyn Backend>) -> Self {
        BackendLog {
            backend,
            seq: AtomicU64::new(0),
        }
    }

    fn millis(t: SystemTime) -> u64 {
        t.duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }

    /// Time-range search with pagination (Requirement 6.4). Returns events in ascending time order
    /// whose keys fall within `[from_millis, to_millis]` and sort strictly after the `after` cursor
    /// (a key returned by a prior page), up to `limit` (0 = no limit).
    pub async fn search_range(
        &self,
        from_millis: u64,
        to_millis: u64,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<AuditEvent>> {
        let start = match after {
            // `~` (0x7e) sorts after every hex digit, so the cursor key itself is excluded while its
            // successor is not (get_range is inclusive-start).
            Some(k) => format!("{k}~"),
            None => format!("{AUDIT_PREFIX}{from_millis:016x}-"),
        };
        // End is exclusive; step to the next millisecond so all of `to_millis` is included.
        let end = format!("{AUDIT_PREFIX}{:016x}-", to_millis.saturating_add(1));
        let items = self.backend.get_range(&start, &end, limit).await?;
        let mut events: Vec<AuditEvent> = Vec::with_capacity(items.len());
        for item in items {
            events.push(
                serde_json::from_slice(&item.value)
                    .map_err(|error| Error::internal(format!("audit decode: {error}")))?,
            );
        }
        Ok(events)
    }
}

#[async_trait]
impl Log for BackendLog {
    async fn emit(&self, mut event: AuditEvent) -> Result<()> {
        let millis = Self::millis(event.time);
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let key = format!("{AUDIT_PREFIX}{millis:016x}-{seq:08x}");
        event.id = Some(key.clone());
        let value = serde_json::to_vec(&event)
            .map_err(|e| Error::internal(format!("audit encode: {e}")))?;
        self.backend.create(Item::new(key, value)).await?;
        Ok(())
    }

    async fn search(&self, kind: Option<String>, limit: usize) -> Result<Vec<AuditEvent>> {
        // Newest-first over the whole durable range (keys sort ascending by time, so reverse).
        let items = self.backend.get_range(AUDIT_PREFIX, AUDIT_END, 0).await?;
        let mut events: Vec<AuditEvent> = Vec::with_capacity(items.len());
        for item in items {
            events.push(
                serde_json::from_slice(&item.value)
                    .map_err(|error| Error::internal(format!("audit decode: {error}")))?,
            );
        }
        events.reverse();
        Ok(events
            .into_iter()
            .filter(|e| kind.as_ref().map(|k| &e.kind == k).unwrap_or(true))
            .take(if limit == 0 { usize::MAX } else { limit })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_test_support::TestResult;

    #[tokio::test]
    async fn metrics_log_counts_by_event_kind_and_delegates() -> TestResult {
        let inner: Arc<dyn Log> = Arc::new(BufferLog::new(16));
        let metrics = Arc::new(pw_metrics::Metrics::new());
        let log = MetricsLog::new(inner.clone(), metrics.clone());

        log.emit(AuditEvent::new(events::CERT_ISSUED)).await?;
        log.emit(AuditEvent::new(events::CERT_ISSUED)).await?;
        log.emit(AuditEvent::new(events::AUTH_FAILURE)).await?;
        log.emit(AuditEvent::new(events::PATHWAY_CREATED)).await?;
        // An unrelated event does not bump any counter.
        log.emit(AuditEvent::new(events::LOCK_CREATED)).await?;

        assert_eq!(metrics.certs_issued(), 2);
        assert_eq!(metrics.auth_failures(), 1);
        assert_eq!(metrics.pathways_created(), 1);
        // Events still reach the inner log.
        assert_eq!(
            log.search(Some(events::CERT_ISSUED.into()), 0).await?.len(),
            2
        );
        assert_eq!(inner.search(None, 0).await?.len(), 5);
        Ok(())
    }
}

#[cfg(test)]
mod event_kind_tests {
    use super::events;

    #[test]
    fn mfa_event_kinds_have_stable_wire_strings() {
        // Downstream services (auth emit, proxy gate, CLI filters) match these exact strings.
        assert_eq!(events::MFA_VERIFIED, "mfa.verified");
        assert_eq!(events::ACCESS_MFA_REQUIRED, "access.mfa_required");
    }

    #[test]
    fn delegated_join_event_kind_has_stable_wire_string() {
        // The auth join handler emits this and CLI/console filters match it verbatim.
        assert_eq!(events::DELEGATED_JOIN, "join.delegated");
    }
}

#[cfg(test)]
mod buffer_tests {
    use super::*;
    use pw_test_support::TestResult;

    #[tokio::test]
    async fn emit_and_search_roundtrip() -> TestResult {
        let log = BufferLog::new(10);
        log.emit(AuditEvent::new(events::CERT_ISSUED).with("user", "alice"))
            .await?;
        let found = log.search(Some(events::CERT_ISSUED.into()), 0).await?;
        assert_eq!(found.len(), 1);
        assert_eq!(
            found[0].fields.get("user").map(String::as_str),
            Some("alice")
        );
        Ok(())
    }

    #[tokio::test]
    async fn search_filters_by_kind() -> TestResult {
        let log = BufferLog::new(10);
        log.emit(AuditEvent::new(events::AUTH_FAILURE)).await?;
        log.emit(AuditEvent::new(events::CERT_ISSUED)).await?;
        assert_eq!(
            log.search(Some(events::AUTH_FAILURE.into()), 0)
                .await?
                .len(),
            1
        );
        assert_eq!(log.search(None, 0).await?.len(), 2);
        Ok(())
    }

    #[tokio::test]
    async fn overflow_drops_oldest_and_records_marker() -> TestResult {
        let log = BufferLog::new(2);
        log.emit(AuditEvent::new("a")).await?;
        log.emit(AuditEvent::new("b")).await?;
        log.emit(AuditEvent::new("c")).await?; // forces a drop of "a"

        let all = log.search(None, 0).await?;
        assert!(
            all.iter().any(|e| e.kind == events::BUFFER_OVERFLOW),
            "overflow must be recorded"
        );
        assert!(
            !all.iter().any(|e| e.kind == "a"),
            "oldest event must be dropped"
        );
        assert!(all.iter().any(|e| e.kind == "c"), "newest retained");
        Ok(())
    }
}

#[cfg(test)]
mod backend_log_tests {
    use super::*;
    use pw_backend::MemoryBackend;
    use pw_test_support::{required, TestResult};

    #[tokio::test]
    async fn persists_durably_with_id_and_survives_a_fresh_handle() -> TestResult {
        let backend = MemoryBackend::new();
        let log = BackendLog::new(backend.clone());
        log.emit(AuditEvent::new(events::CERT_ISSUED).with("user", "alice"))
            .await?;
        log.emit(AuditEvent::new(events::AUTH_FAILURE)).await?;

        // A *fresh* BackendLog over the same backend still sees the events — the record is durable,
        // not process-local (Requirement 6.1).
        let reader = BackendLog::new(backend.clone());
        let all = reader.search(None, 0).await?;
        assert_eq!(all.len(), 2);
        // Newest-first; every persisted event carries a unique id (Requirement 6.5).
        assert_eq!(all[0].kind, events::AUTH_FAILURE);
        assert!(all[0].id.is_some());
        assert_ne!(all[0].id, all[1].id);
        // Kind filter still works.
        let certs = reader.search(Some(events::CERT_ISSUED.into()), 0).await?;
        assert_eq!(certs.len(), 1);
        assert_eq!(
            certs[0].fields.get("user").map(String::as_str),
            Some("alice")
        );
        Ok(())
    }

    #[tokio::test]
    async fn append_only_does_not_overwrite_same_millisecond_events() -> TestResult {
        let backend = MemoryBackend::new();
        let log = BackendLog::new(backend.clone());
        for _ in 0..5 {
            log.emit(AuditEvent::new("x")).await?;
        }
        assert_eq!(
            log.search(None, 0).await?.len(),
            5,
            "seq keeps keys distinct"
        );
        Ok(())
    }

    #[tokio::test]
    async fn search_range_paginates_without_overlap() -> TestResult {
        let backend = MemoryBackend::new();
        let log = BackendLog::new(backend.clone());
        for _ in 0..5 {
            log.emit(AuditEvent::new("e")).await?;
        }
        let page1 = log.search_range(0, u64::MAX, None, 2).await?;
        assert_eq!(page1.len(), 2);
        let cursor = required(page1[1].id.clone(), "persisted audit event has no id")?;
        let page2 = log.search_range(0, u64::MAX, Some(&cursor), 2).await?;
        assert_eq!(page2.len(), 2);
        assert!(
            page2
                .iter()
                .all(|e| e.id.as_deref() != Some(cursor.as_str())),
            "cursor page must not re-include the cursor event"
        );
        assert_ne!(page1[0].id, page2[0].id);
        Ok(())
    }

    #[tokio::test]
    async fn search_range_respects_the_time_window() -> TestResult {
        let backend = MemoryBackend::new();
        let log = BackendLog::new(backend.clone());
        log.emit(AuditEvent::new("in")).await?;
        // A window ending at millis 0 (epoch) excludes a now-stamped event.
        assert!(log.search_range(0, 0, None, 0).await?.is_empty());
        // A window covering all time includes it.
        assert_eq!(log.search_range(0, u64::MAX, None, 0).await?.len(), 1);
        Ok(())
    }
}
