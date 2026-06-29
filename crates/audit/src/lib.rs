//! Structured audit log with a bounded ring buffer (design.md §3.8; Requirement 21.1-2).
//!
//! When the backing buffer is full, the oldest event is dropped and a synthetic
//! `audit.buffer_overflow` event records the loss, so a downstream reader can detect gaps.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use async_trait::async_trait;
use parking_lot::Mutex;
use pw_errs::Result;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::time::SystemTime;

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
    pub const TUNNEL_RECONNECT: &str = "tunnel.reconnect";
    pub const BUFFER_OVERFLOW: &str = "audit.buffer_overflow";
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
}

/// A structured audit event: a type, a timestamp, and string-valued fields.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditEvent {
    #[serde(rename = "type")]
    pub kind: String,
    pub time: SystemTime,
    #[serde(default)]
    pub fields: BTreeMap<String, String>,
}

impl AuditEvent {
    pub fn new(kind: impl Into<String>) -> Self {
        AuditEvent {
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

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[tokio::test]
    async fn metrics_log_counts_by_event_kind_and_delegates() {
        let inner: Arc<dyn Log> = Arc::new(BufferLog::new(16));
        let metrics = Arc::new(pw_metrics::Metrics::new());
        let log = MetricsLog::new(inner.clone(), metrics.clone());

        log.emit(AuditEvent::new(events::CERT_ISSUED)).await.unwrap();
        log.emit(AuditEvent::new(events::CERT_ISSUED)).await.unwrap();
        log.emit(AuditEvent::new(events::AUTH_FAILURE)).await.unwrap();
        log.emit(AuditEvent::new(events::PATHWAY_CREATED)).await.unwrap();
        // An unrelated event does not bump any counter.
        log.emit(AuditEvent::new(events::LOCK_CREATED)).await.unwrap();

        assert_eq!(metrics.certs_issued(), 2);
        assert_eq!(metrics.auth_failures(), 1);
        assert_eq!(metrics.pathways_created(), 1);
        // Events still reach the inner log.
        assert_eq!(log.search(Some(events::CERT_ISSUED.into()), 0).await.unwrap().len(), 2);
        assert_eq!(inner.search(None, 0).await.unwrap().len(), 5);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod buffer_tests {
    use super::*;

    #[tokio::test]
    async fn emit_and_search_roundtrip() {
        let log = BufferLog::new(10);
        log.emit(AuditEvent::new(events::CERT_ISSUED).with("user", "alice"))
            .await
            .unwrap();
        let found = log.search(Some(events::CERT_ISSUED.into()), 0).await.unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].fields.get("user").map(String::as_str), Some("alice"));
    }

    #[tokio::test]
    async fn search_filters_by_kind() {
        let log = BufferLog::new(10);
        log.emit(AuditEvent::new(events::AUTH_FAILURE)).await.unwrap();
        log.emit(AuditEvent::new(events::CERT_ISSUED)).await.unwrap();
        assert_eq!(log.search(Some(events::AUTH_FAILURE.into()), 0).await.unwrap().len(), 1);
        assert_eq!(log.search(None, 0).await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn overflow_drops_oldest_and_records_marker() {
        let log = BufferLog::new(2);
        log.emit(AuditEvent::new("a")).await.unwrap();
        log.emit(AuditEvent::new("b")).await.unwrap();
        log.emit(AuditEvent::new("c")).await.unwrap(); // forces a drop of "a"

        let all = log.search(None, 0).await.unwrap();
        assert!(
            all.iter().any(|e| e.kind == events::BUFFER_OVERFLOW),
            "overflow must be recorded"
        );
        assert!(
            !all.iter().any(|e| e.kind == "a"),
            "oldest event must be dropped"
        );
        assert!(all.iter().any(|e| e.kind == "c"), "newest retained");
    }
}
