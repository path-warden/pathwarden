//! Runtime configuration handle (specs/admin-web-ui; Requirements 10, 11).
//!
//! The loaded [`Root`](crate::Root) is normally immutable for the process lifetime. The admin
//! console needs two things the static loader cannot give:
//!
//! - **Inspect** the effective config (with secrets redacted) — [`ConfigHandle::redacted_value`].
//! - **Modify** a bounded, safe subset live, and stage everything else for the next restart.
//!
//! A [`ConfigHandle`] wraps the effective `Root` in an `ArcSwap` so consumers that read through
//! [`snapshot`](ConfigHandle::snapshot) observe live changes. [`apply`](ConfigHandle::apply)
//! validates every patch through the *same* strict path as load (`deny_unknown_fields` +
//! [`Root::validate`]); a patch on a [`RUNTIME_MUTABLE_PATHS`] field is swapped in immediately, while
//! any other field is persisted to a backend overlay and reported as
//! [`ApplyOutcome::StagedPendingRestart`]. On the next start, [`restore`](ConfigHandle::restore)
//! merges the overlay over the freshly-loaded base. Nothing is ever half-applied: an invalid patch
//! returns an error and touches neither the live snapshot nor the overlay.

use crate::Root;
use arc_swap::ArcSwap;
use pw_audit::{AuditEvent, AuditIntent, Log, ReleaseRef};
use pw_backend::authority::{AdmissionChecks, AuthorityStatus, AuthorityTask, AuthorityWatch};
use pw_backend::{Backend, Batch, Condition, Item, Mutation};
use pw_errs::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

/// Backend prefix under which staged (pending-restart) config patches are persisted.
const OVERLAY_PREFIX: &str = "/config/overlay/";

/// Placeholder substituted for secret-bearing fields in [`ConfigHandle::redacted_value`].
const REDACTED: &str = "***";

/// Config field paths an admin may change **live** (applied without a restart). Everything else is
/// staged pending-restart. A path matches if it equals an entry or is nested beneath one (so
/// `pathways.role_limits.pathway-user.max_vcpus` is covered by `pathways.role_limits`).
pub const RUNTIME_MUTABLE_PATHS: &[&str] = &[
    "pathways.default_backend",
    "pathways.readiness_timeout_secs",
    "pathways.max_total",
    "pathways.host_select_labels",
    "pathways.role_limits",
    "auth.max_join_attempts_per_ip",
    "auth.cert_ttl",
];

const LIVE_AUTHORITY_KEY: &str = "/config/live-authority";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
struct LiveAuthority {
    patches: BTreeMap<String, Value>,
    release_ref: ReleaseRef,
}

/// Whether `path` is in the runtime-mutable subset.
pub fn is_runtime_mutable(path: &str) -> bool {
    RUNTIME_MUTABLE_PATHS
        .iter()
        .any(|p| *p == path || path.starts_with(&format!("{p}.")))
}

/// A single configuration change: a dotted field `path` and its new JSON `value`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ConfigPatch {
    pub path: String,
    pub value: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
struct OverlayEnvelope<P = ConfigPatch> {
    patch: P,
    release_ref: ReleaseRef,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
struct OperationDescriptor {
    patch: ConfigPatch,
    actor: String,
    nonce: String,
    release_ref: ReleaseRef,
    outcome: ApplyOutcome,
}

const BOOTSTRAP_PREFIX: &str = "/config/bootstrap/";
const OPERATION_PREFIX: &str = "/config/operations/";

/// Outcome of [`ConfigHandle::apply`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplyOutcome {
    /// The change was applied to the live snapshot immediately.
    AppliedLive,
    /// The change was persisted and will take effect on the next restart.
    StagedPendingRestart,
}

struct PendingChange {
    descriptor: OperationDescriptor,
    event: AuditEvent,
    checks: Vec<Condition>,
    caller_checks: Vec<Condition>,
    live_authority: Option<LiveAuthority>,
}

impl PendingChange {
    fn batch(&self) -> Result<Batch> {
        let descriptor = &self.descriptor;
        let staged = descriptor.outcome == ApplyOutcome::StagedPendingRestart;
        let mut writes = Vec::with_capacity(2);
        let value = serde_json::to_vec(descriptor)
            .map_err(|e| Error::internal(format!("config operation encode: {e}")))?;
        writes.push(Mutation::Put(Item::new(
            operation_key(&descriptor.release_ref.operation_id),
            value,
        )));
        if staged {
            let envelope = OverlayEnvelope {
                patch: &descriptor.patch,
                release_ref: descriptor.release_ref.clone(),
            };
            let value = serde_json::to_vec(&envelope)
                .map_err(|e| Error::internal(format!("config overlay encode: {e}")))?;
            writes.push(Mutation::Put(Item::new(
                format!("{OVERLAY_PREFIX}{}", descriptor.patch.path),
                value,
            )));
        }
        if let Some(authority) = &self.live_authority {
            let value = serde_json::to_vec(authority)
                .map_err(|e| Error::internal(format!("live authority encode: {e}")))?;
            writes.push(Mutation::Put(Item::new(LIVE_AUTHORITY_KEY, value)));
        }
        let mut checks = self.checks.clone();
        checks.extend(self.caller_checks.clone());
        Ok(Batch {
            operation_id: descriptor.release_ref.operation_id.clone(),
            checks,
            writes,
        })
    }
}

pub struct ConfigHandle {
    current: Arc<ArcSwap<Root>>,
    overlay: Arc<dyn Backend>,
    audit: Arc<dyn Log>,
    pending: Mutex<Option<PendingChange>>,
    uncertain: AtomicBool,
    authority_status: AuthorityStatus,
    authority_monitor: AuthorityTask,
    base: Arc<Root>,
    refresh: Arc<Mutex<()>>,
}

impl Drop for ConfigHandle {
    fn drop(&mut self) {
        self.authority_monitor.cancel();
    }
}

/// Verified restart configuration before any bootstrap evidence or authority is written.
pub struct PreparedRestart {
    pub effective: Arc<Root>,
    base: Root,
    overlay: Arc<dyn Backend>,
    audit: Arc<dyn Log>,
    checks: Vec<Condition>,
}

impl PreparedRestart {
    /// Inspect the same settings as startup without making a fresh backend nonempty.
    pub async fn inspect(&self) -> Result<(Arc<Root>, Condition)> {
        let (root, live, _) =
            fresh_live_snapshot(&self.effective, &self.overlay, &self.audit).await?;
        let mut checks = self.checks.clone();
        checks.push(live.clone());
        self.overlay.watermark(&checks).await?;
        Ok((root, live))
    }

    pub async fn start(self) -> Result<ConfigHandle> {
        let Self {
            effective: base,
            base: source,
            overlay,
            audit,
            checks,
        } = self;
        establish_base_evidence(&source, &overlay, &audit, checks).await?;
        let current = Arc::new(ArcSwap::from(base.clone()));
        let refresh = Arc::new(Mutex::new(()));
        let (authority_status, authority_monitor) = start_authority_monitor(
            overlay.clone(),
            audit.clone(),
            base.clone(),
            current.clone(),
            refresh.clone(),
        )
        .await?;
        Ok(ConfigHandle {
            current,
            overlay,
            audit,
            pending: Mutex::new(None),
            uncertain: AtomicBool::new(false),
            authority_status,
            authority_monitor,
            base,
            refresh,
        })
    }
}

impl ConfigHandle {
    pub async fn new(root: Root, overlay: Arc<dyn Backend>, audit: Arc<dyn Log>) -> Result<Self> {
        if !audit.is_bound_to(overlay.as_ref()) {
            return Err(Error::unavailable(
                "config audit is not bound to config backend",
            ));
        }
        root.validate()?;
        establish_base_evidence(&root, &overlay, &audit, Vec::new()).await?;
        let base = Arc::new(root);
        let current = Arc::new(ArcSwap::from(base.clone()));
        let refresh = Arc::new(Mutex::new(()));
        let (authority_status, authority_monitor) = start_authority_monitor(
            overlay.clone(),
            audit.clone(),
            base.clone(),
            current.clone(),
            refresh.clone(),
        )
        .await?;
        Ok(ConfigHandle {
            current,
            overlay,
            audit,
            pending: Mutex::new(None),
            uncertain: AtomicBool::new(false),
            authority_status,
            authority_monitor,
            base,
            refresh,
        })
    }

    /// Build a handle whose effective config is `base` with staged patches merged over it.
    pub async fn restore(
        base: Root,
        overlay: Arc<dyn Backend>,
        audit: Arc<dyn Log>,
    ) -> Result<Self> {
        Self::prepare_restart(base, overlay, audit)
            .await?
            .start()
            .await
    }

    pub async fn prepare_restart(
        base: Root,
        overlay: Arc<dyn Backend>,
        audit: Arc<dyn Log>,
    ) -> Result<PreparedRestart> {
        if !audit.is_bound_to(overlay.as_ref()) {
            return Err(Error::unavailable(
                "config audit is not bound to config backend",
            ));
        }
        base.validate()?;
        let patches = load_overlay(&overlay, &audit).await?;
        let mut doc = to_doc(&base)?;
        let mut checks = Vec::with_capacity(patches.len());
        for (patch, revision) in patches {
            checks.push(Condition::Revision {
                key: format!("{OVERLAY_PREFIX}{}", patch.path),
                revision,
            });
            set_path(&mut doc, &patch.path, patch.value)?;
        }
        let merged = from_doc(doc)?;
        Ok(PreparedRestart {
            effective: Arc::new(merged),
            base,
            overlay,
            audit,
            checks,
        })
    }

    pub async fn authority_snapshot(&self) -> Result<(Arc<Root>, AdmissionChecks)> {
        if self.uncertain.load(Ordering::Acquire) {
            return Err(Error::unavailable(
                "configuration publication is unresolved",
            ));
        }
        let lease = self.authority_status.wait_ready().await?;
        let (snapshot, condition, _) = lease
            .guard(fresh_live_snapshot(&self.base, &self.overlay, &self.audit))
            .await?;
        if self.uncertain.load(Ordering::Acquire) {
            return Err(Error::unavailable(
                "configuration publication is unresolved",
            ));
        }
        Ok((snapshot, AdmissionChecks::new(vec![condition], lease)))
    }
    /// Current authority continuity state used by health reporting.
    pub fn cache_state(&self) -> pw_backend::authority::CacheState {
        self.authority_status.state()
    }

    /// The current effective configuration. Consumers that want live updates must read through this
    /// on each use rather than caching a clone.
    pub fn snapshot(&self) -> Result<Arc<Root>> {
        let _ = self.authority_status.lease()?;
        if self.uncertain.load(Ordering::Acquire) {
            return Err(Error::unavailable(
                "configuration publication is unresolved",
            ));
        }
        let snapshot = self.current.load_full();
        if self.uncertain.load(Ordering::Acquire) {
            return Err(Error::unavailable(
                "configuration publication is unresolved",
            ));
        }
        Ok(snapshot)
    }

    /// Validate and apply a patch. Runtime-mutable fields take effect immediately; all others are
    /// staged for the next restart.
    pub async fn apply(
        &self,
        patch: ConfigPatch,
        actor: &str,
        operation_id: &str,
        caller_checks: Vec<Condition>,
    ) -> Result<ApplyOutcome> {
        let lease = self.authority_status.wait_ready().await?;
        if operation_id.is_empty() {
            return Err(Error::bad_parameter(
                "config operation ID must not be empty",
            ));
        }
        let mut pending = self.pending.lock().await;
        if let Some(change) = pending.as_ref() {
            if change.descriptor.release_ref.operation_id != operation_id {
                return Err(Error::unavailable(
                    "configuration publication is unresolved; retry its original operation",
                ));
            }
            validate_operation_request(&change.descriptor, &patch, actor, operation_id)?;
            pending
                .as_mut()
                .ok_or_else(|| Error::internal("configuration publication lost its pending state"))?
                .caller_checks = caller_checks;
        } else {
            let key = operation_key(operation_id);
            match lease.guard(self.overlay.get(&key)).await {
                Ok(item) => {
                    let descriptor: OperationDescriptor = serde_json::from_slice(&item.value)
                        .map_err(|e| {
                            Error::access_denied(format!("config operation decode: {e}"))
                        })?;
                    validate_operation_request(&descriptor, &patch, actor, operation_id)?;
                    lease
                        .guard(verify_revision(
                            self.audit.as_ref(),
                            &descriptor.release_ref,
                            &item.revision,
                        ))
                        .await?;
                    lease
                        .guard(refresh_current(
                            &self.base,
                            &self.overlay,
                            &self.audit,
                            &self.current,
                            &self.refresh,
                        ))
                        .await?;
                    return Ok(descriptor.outcome);
                }
                Err(Error::NotFound(_)) => {}
                Err(error) => return Err(error),
            }
            let (live_snapshot, live_condition, live_authority) = lease
                .guard(fresh_live_snapshot(&self.base, &self.overlay, &self.audit))
                .await?;
            let mut doc = to_doc(&live_snapshot)?;
            set_path(&mut doc, &patch.path, patch.value.clone())?;
            from_doc(doc)?;
            let outcome = if is_runtime_mutable(&patch.path) {
                ApplyOutcome::AppliedLive
            } else {
                ApplyOutcome::StagedPendingRestart
            };
            let mut checks = vec![Condition::Absent { key }, live_condition];
            if outcome == ApplyOutcome::StagedPendingRestart {
                let key = format!("{OVERLAY_PREFIX}{}", patch.path);
                checks.push(match lease.guard(self.overlay.get(&key)).await {
                    Ok(item) => Condition::Revision {
                        key,
                        revision: item.revision,
                    },
                    Err(Error::NotFound(_)) => Condition::Absent { key },
                    Err(error) => return Err(error),
                });
            }
            let event = AuditEvent::new("config.changed")
                .with("path", &patch.path)
                .with("actor", actor)
                .with(
                    "outcome",
                    if outcome == ApplyOutcome::AppliedLive {
                        "applied_live"
                    } else {
                        "staged_pending_restart"
                    },
                )
                .for_operation(operation_id, "mutation");
            let descriptor = OperationDescriptor {
                patch,
                actor: actor.to_string(),
                nonce: Uuid::new_v4().to_string(),
                release_ref: event.release_ref(),
                outcome,
            };
            let live_authority = if outcome == ApplyOutcome::AppliedLive {
                let mut authority = live_authority.unwrap_or_else(|| LiveAuthority {
                    patches: BTreeMap::new(),
                    release_ref: event.release_ref(),
                });
                authority.patches.retain(|path, _| {
                    !path
                        .strip_prefix(&descriptor.patch.path)
                        .is_some_and(|suffix| suffix.starts_with('.'))
                });
                authority.patches.insert(
                    descriptor.patch.path.clone(),
                    descriptor.patch.value.clone(),
                );
                authority.release_ref = descriptor.release_ref.clone();
                Some(authority)
            } else {
                None
            };
            *pending = Some(PendingChange {
                descriptor,
                event,
                checks,
                caller_checks,
                live_authority,
            });
            // The handle, not the caller's future, owns an unresolved publication.
            self.uncertain.store(true, Ordering::Release);
        }
        let change = pending
            .as_ref()
            .ok_or_else(|| Error::internal("config publication lost its pending state"))?;
        if let Err(error) = lease
            .guard(self.audit.commit(
                AuditIntent::new(change.event.clone(), Vec::new(), None),
                change.batch()?,
            ))
            .await
        {
            // A definite rejection must not strand the replica. Transport and continuity
            // failures retain the original publication until its outcome is recovered.
            if matches!(error, Error::AlreadyExists(_)) {
                pending.take();
                self.uncertain.store(false, Ordering::Release);
            }
            return Err(error);
        }
        let item = lease
            .guard(self.overlay.get(&operation_key(operation_id)))
            .await?;
        lease
            .guard(verify_revision(
                self.audit.as_ref(),
                &change.descriptor.release_ref,
                &item.revision,
            ))
            .await?;
        lease
            .guard(refresh_current(
                &self.base,
                &self.overlay,
                &self.audit,
                &self.current,
                &self.refresh,
            ))
            .await?;
        let change = pending
            .take()
            .ok_or_else(|| Error::internal("config publication lost its pending state"))?;
        let outcome = change.descriptor.outcome;
        self.uncertain.store(false, Ordering::Release);
        Ok(outcome)
    }

    /// The effective config as JSON with secret-bearing fields redacted (Requirement 10.1).
    pub fn redacted_value(&self) -> Result<Value> {
        let snapshot = self.snapshot()?;
        let mut doc = to_doc(&snapshot)?;
        redact(&mut doc, &["proxy", "join_token"]);
        redact(&mut doc, &["app", "join_token"]);
        if let Some(sso) = doc.get_mut("sso") {
            for source in ["connectors", "resources"] {
                if let Some(connectors) = sso.get_mut(source).and_then(Value::as_array_mut) {
                    for connector in connectors {
                        redact(connector, &["client_secret"]);
                        redact(connector, &["signing_certificates"]);
                        redact(connector, &["signing_key"]);
                        redact(connector, &["signing_certificate"]);
                        redact(connector, &["signing_key_next"]);
                        redact(connector, &["signing_certificate_next"]);
                        redact(connector, &["decryption_key"]);
                    }
                }
            }
        }
        Ok(doc)
    }

    pub async fn pending_paths(&self) -> Result<Vec<String>> {
        Ok(load_overlay(&self.overlay, &self.audit)
            .await?
            .into_iter()
            .map(|(patch, _)| patch.path)
            .collect())
    }
    /// Supervise the owned authority monitor until shutdown or terminal failure.
    pub async fn supervise(&self, shutdown: CancellationToken) -> Result<()> {
        self.authority_monitor.supervise(shutdown).await
    }
}

async fn start_authority_monitor(
    backend: Arc<dyn Backend>,
    audit: Arc<dyn Log>,
    base: Arc<Root>,
    current: Arc<ArcSwap<Root>>,
    refresh: Arc<Mutex<()>>,
) -> Result<(AuthorityStatus, AuthorityTask)> {
    let status = AuthorityStatus::default();
    let task_status = status.clone();
    let task = AuthorityTask::spawn("config authority monitor", move |shutdown| async move {
        loop {
            let result: Result<()> = async {
                let (mut watch, _) = tokio::time::timeout(
                    pw_backend::authority::CONTINUITY_DEADLINE,
                    AuthorityWatch::open(
                        backend.clone(),
                        LIVE_AUTHORITY_KEY,
                        task_status.clone(),
                        Vec::new(),
                    ),
                )
                .await
                .map_err(|_| Error::unavailable("configuration snapshot deadline exceeded"))??;
                loop {
                    tokio::select! {
                        biased;
                        _ = shutdown.cancelled() => return Ok(()),
                        result = tokio::time::timeout(
                            pw_backend::authority::CONTINUITY_DEADLINE,
                            refresh_current(&base, &backend, &audit, &current, &refresh),
                        ) => {
                            result
                                .map_err(|_| Error::unavailable("configuration refresh deadline exceeded"))??;
                        }
                    }
                    watch.applied()?;
                    tokio::select! {
                        biased;
                        _ = shutdown.cancelled() => return Ok(()),
                        result = watch.next() => { result?; }
                    }
                }
            }
            .await;
            match result {
                Ok(()) => return Ok(()),
                Err(Error::Unavailable(_)) | Err(Error::HistoryUnavailable(_)) => {
                    tokio::select! {
                        biased;
                        _ = shutdown.cancelled() => return Ok(()),
                        _ = tokio::time::sleep(std::time::Duration::from_millis(100)) => {}
                    }
                }
                Err(error) => return Err(error),
            }
        }
    });
    task.wait_ready(&status).await?;
    Ok((status, task))
}

async fn refresh_current(
    base: &Arc<Root>,
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    current: &ArcSwap<Root>,
    refresh: &Mutex<()>,
) -> Result<()> {
    let _update = refresh.lock().await;
    let (snapshot, _, _) = fresh_live_snapshot(base, backend, audit).await?;
    current.store(snapshot);
    Ok(())
}

async fn establish_base_evidence(
    root: &Root,
    overlay: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    mut checks: Vec<Condition>,
) -> Result<()> {
    let operation_id = Uuid::new_v4().to_string();
    let nonce = Uuid::new_v4().to_string();
    let event = AuditEvent::new("config.bootstrap")
        .with("actor", "system:bootstrap")
        .for_operation(&operation_id, "base");
    let release_ref = event.release_ref();
    let descriptor = (salted_root_fingerprint(root, &nonce)?, nonce, &release_ref);
    let value = serde_json::to_vec(&descriptor)
        .map_err(|e| Error::internal(format!("config bootstrap encode: {e}")))?;
    let key = format!("{BOOTSTRAP_PREFIX}{operation_id}");
    checks.push(Condition::Absent { key: key.clone() });
    audit
        .commit(
            AuditIntent::new(event, Vec::new(), None),
            Batch {
                operation_id,
                checks,
                writes: vec![Mutation::Put(Item::new(&key, value))],
            },
        )
        .await?;
    let item = overlay.get(&key).await?;
    verify_revision(audit.as_ref(), &release_ref, &item.revision).await
}

fn operation_key(operation_id: &str) -> String {
    format!(
        "{OPERATION_PREFIX}{:x}",
        Sha256::digest(operation_id.as_bytes())
    )
}

fn validate_operation_request(
    descriptor: &OperationDescriptor,
    patch: &ConfigPatch,
    actor: &str,
    operation_id: &str,
) -> Result<()> {
    if descriptor.release_ref.operation_id != operation_id
        || descriptor.release_ref.phase != "mutation"
    {
        return Err(Error::access_denied(
            "config operation identity does not match its record",
        ));
    }
    if descriptor.patch != *patch || descriptor.actor != actor {
        return Err(Error::already_exists(
            "config operation request conflicts with prior request",
        ));
    }
    Ok(())
}

async fn verify_revision(audit: &dyn Log, release: &ReleaseRef, revision: &str) -> Result<()> {
    let receipt = audit.check_release(release).await?;
    if receipt.operation_id != release.operation_id
        || receipt.phase != release.phase
        || receipt.committed_revision != revision
    {
        return Err(Error::access_denied(
            "config revision does not match accepted evidence",
        ));
    }
    Ok(())
}

fn salted_root_fingerprint(root: &Root, nonce: &str) -> Result<String> {
    struct HashWriter<'a>(&'a mut Sha256);
    impl std::io::Write for HashWriter<'_> {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.update(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut digest = Sha256::new();
    digest.update(b"pathwarden.config.base.v1\0");
    digest.update(nonce.as_bytes());
    serde_json::to_writer(HashWriter(&mut digest), root)
        .map_err(|e| Error::internal(format!("config base encode: {e}")))?;
    Ok(format!("{:x}", digest.finalize()))
}

/// Serialize a `Root` to a mutable JSON document.
fn to_doc(root: &Root) -> Result<Value> {
    serde_json::to_value(root).map_err(|e| Error::internal(format!("config encode: {e}")))
}

/// Strictly deserialize+validate a JSON document back into a `Root` (rejects unknown fields and bad
/// types exactly as load does).
fn from_doc(doc: Value) -> Result<Root> {
    let root: Root = serde_json::from_value(doc)
        .map_err(|e| Error::bad_parameter(format!("config patch invalid: {e}")))?;
    root.validate()?;
    Ok(root)
}

/// Set `path` (dotted) within `doc`, creating intermediate objects as needed.
fn set_path(doc: &mut Value, path: &str, value: Value) -> Result<()> {
    let parts: Vec<&str> = path.split('.').collect();
    if parts.iter().any(|p| p.is_empty()) {
        return Err(Error::bad_parameter(format!(
            "config: malformed path '{path}'"
        )));
    }
    let mut cur = doc;
    for seg in &parts[..parts.len() - 1] {
        let obj = cur.as_object_mut().ok_or_else(|| {
            Error::bad_parameter(format!("config: '{path}' traverses non-object"))
        })?;
        cur = obj
            .entry((*seg).to_string())
            .or_insert_with(|| Value::Object(serde_json::Map::new()));
        if cur.is_null() {
            *cur = Value::Object(serde_json::Map::new());
        }
    }
    let last = parts[parts.len() - 1];
    let obj = cur.as_object_mut().ok_or_else(|| {
        Error::bad_parameter(format!("config: parent of '{path}' is not an object"))
    })?;
    obj.insert(last.to_string(), value);
    Ok(())
}

/// Replace a leaf field with the redaction placeholder if present and non-null.
fn redact(doc: &mut Value, path: &[&str]) {
    let mut cur = doc;
    for seg in &path[..path.len() - 1] {
        match cur.get_mut(*seg) {
            Some(next) => cur = next,
            None => return,
        }
    }
    if let Some(obj) = cur.as_object_mut() {
        if let Some(field) = obj.get_mut(path[path.len() - 1]) {
            if !field.is_null() {
                *field = Value::String(REDACTED.to_string());
            }
        }
    }
}

/// Load staged patches only when their exact durable acceptance is still present.
async fn load_overlay(
    overlay: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
) -> Result<Vec<(ConfigPatch, String)>> {
    let (start, end) = prefix_range(OVERLAY_PREFIX);
    let items = overlay.get_range(&start, &end, 0).await?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let envelope: OverlayEnvelope = serde_json::from_slice(&item.value)
            .map_err(|e| Error::access_denied(format!("overlay evidence decode failed: {e}")))?;
        let expected_key = format!("{OVERLAY_PREFIX}{}", envelope.patch.path);
        if item.key != expected_key {
            return Err(Error::access_denied(
                "overlay key does not match patch path",
            ));
        }
        verify_revision(audit.as_ref(), &envelope.release_ref, &item.revision).await?;
        out.push((envelope.patch, item.revision));
    }
    Ok(out)
}

async fn fresh_live_snapshot(
    base: &Arc<Root>,
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
) -> Result<(Arc<Root>, Condition, Option<LiveAuthority>)> {
    let item = match backend.get(LIVE_AUTHORITY_KEY).await {
        Ok(item) => Some(item),
        Err(Error::NotFound(_)) => None,
        Err(error) => return Err(error),
    };
    let (condition, authority) = match item {
        Some(item) => {
            let authority: LiveAuthority = serde_json::from_slice(&item.value)
                .map_err(|e| Error::access_denied(format!("live authority decode failed: {e}")))?;
            verify_revision(audit.as_ref(), &authority.release_ref, &item.revision).await?;
            (
                Condition::Revision {
                    key: LIVE_AUTHORITY_KEY.into(),
                    revision: item.revision,
                },
                Some(authority),
            )
        }
        None => (
            Condition::Absent {
                key: LIVE_AUTHORITY_KEY.into(),
            },
            None,
        ),
    };
    let Some(live) = &authority else {
        return Ok((base.clone(), condition, authority));
    };
    let mut doc = to_doc(base)?;
    {
        for (path, value) in &live.patches {
            if !is_runtime_mutable(path) {
                return Err(Error::access_denied(
                    "live authority contains a staged configuration path",
                ));
            }
            set_path(&mut doc, path, value.clone())?;
        }
    }
    Ok((Arc::new(from_doc(doc)?), condition, authority))
}

/// The half-open `[start, end)` range covering all keys with `prefix`.
fn prefix_range(prefix: &str) -> (String, String) {
    let mut end = prefix.as_bytes().to_vec();
    if let Some(last) = end.last_mut() {
        *last = last.saturating_add(1);
    }
    (
        prefix.to_string(),
        String::from_utf8(end).unwrap_or_else(|_| format!("{prefix}\u{7f}")),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_audit::BackendLog;
    use pw_test_support::{required, TestResult};

    fn audit<B: Backend + 'static>(backend: &Arc<B>) -> Arc<dyn Log> {
        Arc::new(BackendLog::new(backend.clone()))
    }
    const BASE: &str = r#"
version: v1
cluster_name: test-cluster
auth:
  max_join_attempts_per_ip: 10
proxy:
  listen_addr: "0.0.0.0:443"
  public_addr: "cluster.example.com:443"
  join_token: "super-secret-token"
pathways:
  enabled: true
  default_backend: mock
  max_total: 100
"#;

    fn base() -> TestResult<Root> {
        Ok(Root::from_yaml_str(BASE)?)
    }

    #[tokio::test]
    async fn runtime_mutable_patch_applies_live() -> TestResult {
        let backend = pw_backend::MemoryBackend::new();
        let h = ConfigHandle::new(base()?, backend.clone(), audit(&backend)).await?;
        let snapshot = h.snapshot()?;
        assert_eq!(
            required(snapshot.pathways.as_ref(), "pathways section missing")?.max_total,
            Some(100)
        );

        let outcome = h
            .apply(
                ConfigPatch {
                    path: "pathways.max_total".into(),
                    value: serde_json::json!(7),
                },
                "test-actor",
                "test-runtime",
                Vec::new(),
            )
            .await?;
        assert_eq!(outcome, ApplyOutcome::AppliedLive);
        // Live snapshot reflects it immediately; nothing staged.
        let snapshot = h.snapshot()?;
        assert_eq!(
            required(snapshot.pathways.as_ref(), "pathways section missing")?.max_total,
            Some(7)
        );
        assert!(h.pending_paths().await?.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn replica_live_policy_fences_admission_even_with_stale_display_cache() -> TestResult {
        let backend = pw_backend::MemoryBackend::new();
        let writer = ConfigHandle::new(base()?, backend.clone(), audit(&backend)).await?;
        let replica = ConfigHandle::new(base()?, backend.clone(), audit(&backend)).await?;
        let (_, mut admission) = replica.authority_snapshot().await?;
        // Pause display refresh, not authoritative reads. No watch delivery is required to deny
        // either first-record insertion or replacement of a previously read revision.
        let _paused_cache = replica.refresh.lock().await;
        for (operation, limit) in [("live-insert", 7), ("live-replace", 3)] {
            writer
                .apply(
                    ConfigPatch {
                        path: "pathways.max_total".into(),
                        value: serde_json::json!(limit),
                    },
                    "replica-a",
                    operation,
                    Vec::new(),
                )
                .await?;
            let key = format!("/test/admissions/{operation}");
            let publication = admission
                .commit(|checks| {
                    backend.conditional_batch(Batch {
                        operation_id: format!("admit-{operation}"),
                        checks,
                        writes: vec![Mutation::Put(Item::new(&key, b"ready".to_vec()))],
                    })
                })
                .await;
            assert!(
                publication.is_err(),
                "{operation} admitted against old policy"
            );
            assert!(matches!(backend.get(&key).await, Err(Error::NotFound(_))));
            let (fresh, next) = replica.authority_snapshot().await?;
            assert_eq!(
                required(fresh.pathways.as_ref(), "pathways")?.max_total,
                Some(limit)
            );
            admission = next;
        }
        assert_eq!(
            required(replica.snapshot()?.pathways.as_ref(), "cached pathways")?.max_total,
            Some(100)
        );
        Ok(())
    }

    #[tokio::test]
    async fn live_parent_replacement_removes_older_child_overrides_after_restart() -> TestResult {
        let backend = pw_backend::MemoryBackend::new();
        let writer = ConfigHandle::new(base()?, backend.clone(), audit(&backend)).await?;
        for (operation, path, value) in [
            (
                "parent",
                "pathways.host_select_labels",
                serde_json::json!({"zone": "west", "size": "small"}),
            ),
            (
                "child",
                "pathways.host_select_labels.zone",
                serde_json::json!("east"),
            ),
        ] {
            writer
                .apply(
                    ConfigPatch {
                        path: path.into(),
                        value,
                    },
                    "replica-a",
                    operation,
                    Vec::new(),
                )
                .await?;
        }
        let (with_child, _) = writer.authority_snapshot().await?;
        assert_eq!(
            required(with_child.pathways.as_ref(), "pathways")?
                .host_select_labels
                .get("zone")
                .map(String::as_str),
            Some("east")
        );
        writer
            .apply(
                ConfigPatch {
                    path: "pathways.host_select_labels".into(),
                    value: serde_json::json!({"zone": "north"}),
                },
                "replica-a",
                "replace-parent",
                Vec::new(),
            )
            .await?;
        let restored = ConfigHandle::restore(base()?, backend.clone(), audit(&backend)).await?;
        let snapshot = restored.snapshot()?;
        assert_eq!(
            required(snapshot.pathways.as_ref(), "restored pathways")?.host_select_labels,
            BTreeMap::from([("zone".into(), "north".into())])
        );
        Ok(())
    }

    #[tokio::test]
    async fn restored_policy_overrides_v2_file_and_environment_after_restart() -> TestResult {
        let file = include_str!("../../../examples/config/pathwarden.yaml");
        let bootstrap = || {
            Root::load_str_with_env(
                file,
                [(
                    "PATHWARD_PROXY_PUBLIC_ADDR".into(),
                    "bootstrap.example:443".into(),
                )],
            )
        };
        let backend = pw_backend::MemoryBackend::new();
        let handle = ConfigHandle::new(bootstrap()?, backend.clone(), audit(&backend)).await?;
        let outcome = handle
            .apply(
                ConfigPatch {
                    path: "proxy.public_addr".into(),
                    value: serde_json::json!("accepted.example:9443"),
                },
                "admin",
                "change-endpoint",
                Vec::new(),
            )
            .await?;
        assert_eq!(outcome, ApplyOutcome::StagedPendingRestart);
        assert_eq!(
            required(handle.snapshot()?.proxy.as_ref(), "missing proxy")?.public_addr,
            "bootstrap.example:443"
        );
        let restored =
            ConfigHandle::restore(bootstrap()?, backend.clone(), audit(&backend)).await?;
        assert_eq!(
            required(restored.snapshot()?.proxy.as_ref(), "missing proxy")?.public_addr,
            "accepted.example:9443"
        );
        Ok(())
    }

    #[tokio::test]
    async fn non_mutable_patch_stages_and_merges_on_restore() -> TestResult {
        let backend = pw_backend::MemoryBackend::new();
        let h = ConfigHandle::new(base()?, backend.clone(), audit(&backend)).await?;

        let outcome = h
            .apply(
                ConfigPatch {
                    path: "proxy.public_addr".into(),
                    value: serde_json::json!("new.example.com:443"),
                },
                "test-actor",
                "test-staged",
                Vec::new(),
            )
            .await?;
        assert_eq!(outcome, ApplyOutcome::StagedPendingRestart);
        // Live snapshot is unchanged (pending restart)...
        let snapshot = h.snapshot()?;
        assert_eq!(
            required(snapshot.proxy.as_ref(), "proxy section missing")?.public_addr,
            "cluster.example.com:443"
        );
        // ...but it is staged.
        assert_eq!(
            h.pending_paths().await?,
            vec!["proxy.public_addr".to_string()]
        );
        // A fresh handle restored over the same overlay sees the merged value.
        let restored = ConfigHandle::restore(base()?, backend.clone(), audit(&backend)).await?;
        let snapshot = restored.snapshot()?;
        assert_eq!(
            required(snapshot.proxy.as_ref(), "proxy section missing")?.public_addr,
            "new.example.com:443"
        );
        Ok(())
    }

    #[tokio::test]
    async fn invalid_patch_rejected_with_no_write() -> TestResult {
        let backend = pw_backend::MemoryBackend::new();
        let h = ConfigHandle::new(base()?, backend.clone(), audit(&backend)).await?;
        // An unknown field is rejected by deny_unknown_fields.
        assert!(matches!(
            h.apply(
                ConfigPatch {
                    path: "proxy.bogus_field".into(),
                    value: serde_json::json!("x"),
                },
                "test-actor",
                "test-invalid-field",
                Vec::new(),
            )
            .await,
            Err(Error::BadParameter(_))
        ));
        // A validation failure (empty cluster_name) is rejected.
        assert!(matches!(
            h.apply(
                ConfigPatch {
                    path: "cluster_name".into(),
                    value: serde_json::json!(""),
                },
                "test-actor",
                "test-invalid-value",
                Vec::new(),
            )
            .await,
            Err(Error::BadParameter(_))
        ));
        // Neither touched the live snapshot nor the overlay.
        assert_eq!(h.snapshot()?.cluster_name, "test-cluster");
        assert!(h.pending_paths().await?.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn redacted_value_hides_secrets() -> TestResult {
        let backend = pw_backend::MemoryBackend::new();
        let h = ConfigHandle::new(base()?, backend.clone(), audit(&backend)).await?;
        let doc = h.redacted_value()?;
        // Non-secret fields are untouched.
        assert_eq!(doc["cluster_name"], serde_json::json!("test-cluster"));
        assert_eq!(
            doc["proxy"]["public_addr"],
            serde_json::json!("cluster.example.com:443")
        );
        Ok(())
    }

    #[tokio::test]
    async fn redacted_value_hides_sso_client_secrets() -> TestResult {
        const SSO: &str = r#"
version: v1
cluster_name: c
sso:
  connectors:
    - name: okta
      issuer: "https://okta.example.com"
      client_id: "abc"
      client_secret: "TOP-SECRET"
      redirect_uri: "https://proxy/web/sso/oidc/okta/callback"
  resources:
    - schema_version: 1
      revision: 0
      name: saml
      kind: saml
      metadata_url: https://idp.test/metadata
      issuer: https://idp.test
      audience: https://proxy.test/saml
      assertion_consumer_url: https://proxy.test/web/sso/saml/callback
      signing_certificates: ["env:PRIVATE_SAML_REFERENCE"]
      binding: http_post
      username_attribute: username
      mappings: []
"#;
        let backend = pw_backend::MemoryBackend::new();
        let h =
            ConfigHandle::new(Root::from_yaml_str(SSO)?, backend.clone(), audit(&backend)).await?;
        let doc = h.redacted_value()?;
        assert_eq!(
            doc["sso"]["connectors"][0]["client_secret"],
            serde_json::json!(REDACTED)
        );
        // Non-secret connector fields remain.
        assert_eq!(
            doc["sso"]["connectors"][0]["client_id"],
            serde_json::json!("abc")
        );
        assert!(!doc.to_string().contains("TOP-SECRET"));
        assert_eq!(doc["sso"]["resources"][0]["signing_certificates"], REDACTED);
        assert!(!doc.to_string().contains("PRIVATE_SAML_REFERENCE"));
        Ok(())
    }

    #[test]
    fn runtime_mutable_classification() {
        assert!(is_runtime_mutable("pathways.max_total"));
        assert!(is_runtime_mutable(
            "pathways.role_limits.pathway-user.max_vcpus"
        ));
        assert!(is_runtime_mutable("auth.cert_ttl"));
        assert!(!is_runtime_mutable("proxy.public_addr"));
        assert!(!is_runtime_mutable("cluster_name"));
    }
}
