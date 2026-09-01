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
use pw_backend::{Backend, Item};
use pw_errs::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Arc;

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

/// Outcome of [`ConfigHandle::apply`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplyOutcome {
    /// The change was applied to the live snapshot immediately.
    AppliedLive,
    /// The change was persisted and will take effect on the next restart.
    StagedPendingRestart,
}

/// A live, swappable view of the effective configuration plus its pending-restart overlay.
pub struct ConfigHandle {
    current: ArcSwap<Root>,
    overlay: Arc<dyn Backend>,
}

impl ConfigHandle {
    /// Wrap an already-loaded `Root` (no overlay applied). Use [`restore`](Self::restore) at startup
    /// to additionally merge any staged patches.
    pub fn new(root: Root, overlay: Arc<dyn Backend>) -> Self {
        ConfigHandle {
            current: ArcSwap::from_pointee(root),
            overlay,
        }
    }

    /// Build a handle whose effective config is `base` with every staged overlay patch merged over
    /// it (Requirement 11.3). Validates the merged result strictly.
    pub async fn restore(base: Root, overlay: Arc<dyn Backend>) -> Result<Self> {
        let patches = load_overlay(&overlay).await?;
        let mut doc = to_doc(&base)?;
        for p in &patches {
            set_path(&mut doc, &p.path, p.value.clone())?;
        }
        let merged = from_doc(doc)?;
        Ok(ConfigHandle {
            current: ArcSwap::from_pointee(merged),
            overlay,
        })
    }

    /// The current effective configuration. Consumers that want live updates must read through this
    /// on each use rather than caching a clone.
    pub fn snapshot(&self) -> Arc<Root> {
        self.current.load_full()
    }

    /// Validate and apply a patch. Runtime-mutable fields take effect immediately; all others are
    /// staged for the next restart. An invalid patch is rejected with no change to either the live
    /// snapshot or the overlay (Requirement 11.1).
    pub async fn apply(&self, patch: ConfigPatch) -> Result<ApplyOutcome> {
        // Validate the candidate against current + patch (reuses the strict loader semantics).
        let candidate = {
            let cur = self.current.load();
            let mut doc = to_doc(&cur)?;
            set_path(&mut doc, &patch.path, patch.value.clone())?;
            from_doc(doc)?
        };
        if is_runtime_mutable(&patch.path) {
            self.current.store(Arc::new(candidate));
            Ok(ApplyOutcome::AppliedLive)
        } else {
            // Persist only after validation succeeded, so a bad patch never reaches the overlay.
            let key = format!("{OVERLAY_PREFIX}{}", patch.path);
            let value = serde_json::to_vec(&patch)
                .map_err(|e| Error::internal(format!("overlay encode: {e}")))?;
            self.overlay.put(Item::new(key, value)).await?;
            Ok(ApplyOutcome::StagedPendingRestart)
        }
    }

    /// The effective config as JSON with secret-bearing fields redacted (Requirement 10.1).
    pub fn redacted_value(&self) -> Result<Value> {
        let mut doc = to_doc(&self.current.load())?;
        redact(&mut doc, &["proxy", "join_token"]);
        redact(&mut doc, &["app", "join_token"]);
        // Redact every SSO connector's client secret.
        if let Some(connectors) = doc
            .get_mut("sso")
            .and_then(|s| s.get_mut("connectors"))
            .and_then(|c| c.as_array_mut())
        {
            for conn in connectors {
                if let Some(obj) = conn.as_object_mut() {
                    if let Some(secret) = obj.get_mut("client_secret") {
                        if !secret.is_null() {
                            *secret = Value::String(REDACTED.to_string());
                        }
                    }
                }
            }
        }
        Ok(doc)
    }

    /// The field paths currently staged pending-restart (Requirement 11.3 surfacing).
    pub async fn pending_paths(&self) -> Result<Vec<String>> {
        Ok(load_overlay(&self.overlay)
            .await?
            .into_iter()
            .map(|p| p.path)
            .collect())
    }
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

/// Load all staged patches from the overlay store.
async fn load_overlay(overlay: &Arc<dyn Backend>) -> Result<Vec<ConfigPatch>> {
    let (start, end) = prefix_range(OVERLAY_PREFIX);
    let items = overlay.get_range(&start, &end, 0).await?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let patch: ConfigPatch = serde_json::from_slice(&item.value)
            .map_err(|e| Error::internal(format!("overlay decode: {e}")))?;
        out.push(patch);
    }
    Ok(out)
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
    use crate::Root;
    use pw_test_support::{required, TestResult};

    const BASE: &str = r#"
version: v1
cluster_name: test-cluster
auth:
  listen_addr: "0.0.0.0:3025"
  max_join_attempts_per_ip: 10
proxy:
  listen_addr: "0.0.0.0:443"
  public_addr: "cluster.example.com:443"
  auth_addr: "localhost:3025"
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
        let h = ConfigHandle::new(base()?, backend);
        let snapshot = h.snapshot();
        assert_eq!(
            required(snapshot.pathways.as_ref(), "pathways section missing")?.max_total,
            Some(100)
        );

        let outcome = h
            .apply(ConfigPatch {
                path: "pathways.max_total".into(),
                value: serde_json::json!(7),
            })
            .await?;
        assert_eq!(outcome, ApplyOutcome::AppliedLive);
        // Live snapshot reflects it immediately; nothing staged.
        let snapshot = h.snapshot();
        assert_eq!(
            required(snapshot.pathways.as_ref(), "pathways section missing")?.max_total,
            Some(7)
        );
        assert!(h.pending_paths().await?.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn non_mutable_patch_stages_and_merges_on_restore() -> TestResult {
        let backend = pw_backend::MemoryBackend::new();
        let h = ConfigHandle::new(base()?, backend.clone());

        let outcome = h
            .apply(ConfigPatch {
                path: "proxy.public_addr".into(),
                value: serde_json::json!("new.example.com:443"),
            })
            .await?;
        assert_eq!(outcome, ApplyOutcome::StagedPendingRestart);
        // Live snapshot is unchanged (pending restart)...
        let snapshot = h.snapshot();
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
        let restored = ConfigHandle::restore(base()?, backend).await?;
        let snapshot = restored.snapshot();
        assert_eq!(
            required(snapshot.proxy.as_ref(), "proxy section missing")?.public_addr,
            "new.example.com:443"
        );
        Ok(())
    }

    #[tokio::test]
    async fn invalid_patch_rejected_with_no_write() -> TestResult {
        let backend = pw_backend::MemoryBackend::new();
        let h = ConfigHandle::new(base()?, backend);

        // An unknown field is rejected by deny_unknown_fields.
        assert!(matches!(
            h.apply(ConfigPatch {
                path: "proxy.bogus_field".into(),
                value: serde_json::json!("x"),
            })
            .await,
            Err(Error::BadParameter(_))
        ));
        // A validation failure (empty cluster_name) is rejected.
        assert!(matches!(
            h.apply(ConfigPatch {
                path: "cluster_name".into(),
                value: serde_json::json!(""),
            })
            .await,
            Err(Error::BadParameter(_))
        ));
        // Neither touched the live snapshot nor the overlay.
        assert_eq!(h.snapshot().cluster_name, "test-cluster");
        assert!(h.pending_paths().await?.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn redacted_value_hides_secrets() -> TestResult {
        let backend = pw_backend::MemoryBackend::new();
        let h = ConfigHandle::new(base()?, backend);
        let doc = h.redacted_value()?;
        assert_eq!(doc["proxy"]["join_token"], serde_json::json!(REDACTED));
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
"#;
        let backend = pw_backend::MemoryBackend::new();
        let h = ConfigHandle::new(Root::from_yaml_str(SSO)?, backend);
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
