//! Startup fencing for explicitly requested workload-issuer restores.
use pw_backend::{Backend, ChangeCursor, Condition};
use pw_errs::{Error, Result};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::Path;

const ENV_FILE: &str = "PATHWARD_WORKLOAD_RESTORE_ENV_FILE";

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct RetainedCheckpoint {
    pub domain: String,
    pub drain_revision: String,
    pub drain_operation: String,
    pub checkpoint: ChangeCursor,
    pub bundle_sha256: String,
}
pub(crate) async fn validate_domain_pin(backend: &dyn Backend, domain: &str) -> Result<()> {
    let pin = backend
        .get("/workload_identity/trust_domain")
        .await
        .map_err(|e| {
            Error::access_denied(format!(
                "workload restore requires durable trust-domain pin: {e}"
            ))
        })?;
    if pin.value.as_slice() != domain.as_bytes() {
        return Err(Error::access_denied(
            "workload restore trust domain does not match the durable pin",
        ));
    }
    Ok(())
}

/// Ordinary restart needs no external checkpoint. An explicitly specified but
/// unreadable or malformed checkpoint must never fall back to ordinary startup.
pub(crate) fn retained_checkpoint() -> Result<Option<RetainedCheckpoint>> {
    let Some(path) = std::env::var_os(ENV_FILE) else {
        return Ok(None);
    };
    let bytes = std::fs::read(Path::new(&path))
        .map_err(|e| Error::access_denied(format!("read {ENV_FILE}: {e}")))?;
    let checkpoint: RetainedCheckpoint = serde_json::from_slice(&bytes).map_err(|e| {
        Error::access_denied(format!("malformed retained workload checkpoint: {e}"))
    })?;
    Ok(Some(checkpoint))
}

pub(crate) async fn validate_restore(
    backend: &dyn Backend,
    domain: &str,
    bundle: &Value,
    checkpoint: &RetainedCheckpoint,
    mut bundle_checks: Vec<Condition>,
) -> Result<()> {
    if checkpoint.domain != domain {
        return Err(Error::access_denied(
            "workload restore checkpoint domain does not match the configured trust domain",
        ));
    }
    let key = format!("/workload/control/{domain}/drain");
    let drain = backend.get(&key).await.map_err(|e| {
        Error::access_denied(format!(
            "workload restore requires retained drain marker: {e}"
        ))
    })?;
    if drain.revision != checkpoint.drain_revision
        || drain.value.as_slice() != checkpoint.drain_operation.as_bytes()
    {
        return Err(Error::access_denied(
            "workload restore drain marker revision or operation does not match retained checkpoint",
        ));
    }
    bundle_checks.push(Condition::Revision {
        key,
        revision: drain.revision,
    });
    let watermark = backend.watermark(&bundle_checks).await.map_err(|e| {
        Error::access_denied(format!("workload restore high-water check failed: {e}"))
    })?;
    if !watermark.cursor.has_reached(checkpoint.checkpoint) {
        return Err(Error::access_denied(
            "workload restore checkpoint is ahead of the backend generation/high-water mark",
        ));
    }
    let digest = format!(
        "{:x}",
        Sha256::digest(
            serde_json::to_vec(bundle)
                .map_err(|e| Error::internal(format!("encode public workload bundle: {e}")))?
        )
    );
    if digest != checkpoint.bundle_sha256 {
        return Err(Error::access_denied(
            "workload restore public bundle digest does not match retained checkpoint",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_backend::{Item, MemoryBackend};
    use std::sync::Arc;

    type TestResult<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

    async fn fixture() -> TestResult<(Arc<dyn Backend>, RetainedCheckpoint, Value)> {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let drain = backend
            .put(Item::new(
                "/workload/control/prod.example/drain",
                b"op-1".to_vec(),
            ))
            .await?;
        let watermark = backend
            .watermark(&[Condition::Revision {
                key: drain.key.clone(),
                revision: drain.revision.clone(),
            }])
            .await?;
        let bundle = serde_json::json!({"keys": []});
        let checkpoint = RetainedCheckpoint {
            domain: "prod.example".into(),
            drain_revision: drain.revision,
            drain_operation: "op-1".into(),
            checkpoint: watermark.cursor,
            bundle_sha256: format!("{:x}", Sha256::digest(serde_json::to_vec(&bundle)?)),
        };
        Ok((backend, checkpoint, bundle))
    }

    #[tokio::test]
    async fn valid_drained_checkpoint_passes_without_resuming() -> TestResult {
        let (backend, checkpoint, bundle) = fixture().await?;
        validate_restore(
            backend.as_ref(),
            "prod.example",
            &bundle,
            &checkpoint,
            Vec::new(),
        )
        .await?;
        assert_eq!(
            backend
                .get("/workload/control/prod.example/drain")
                .await?
                .value,
            b"op-1"
        );
        Ok(())
    }

    #[tokio::test]
    async fn altered_marker_revision_digest_generation_and_missing_marker_reject() -> TestResult {
        let (backend, checkpoint, bundle) = fixture().await?;
        let mut altered = checkpoint.clone();
        altered.drain_operation = "wrong-op".into();
        assert!(validate_restore(
            backend.as_ref(),
            "prod.example",
            &bundle,
            &altered,
            Vec::new()
        )
        .await
        .is_err());
        let mut altered = checkpoint.clone();
        altered.drain_revision = "wrong-revision".into();
        assert!(validate_restore(
            backend.as_ref(),
            "prod.example",
            &bundle,
            &altered,
            Vec::new()
        )
        .await
        .is_err());
        let mut altered = checkpoint.clone();
        altered.bundle_sha256 = "bad-digest".into();
        assert!(validate_restore(
            backend.as_ref(),
            "prod.example",
            &bundle,
            &altered,
            Vec::new()
        )
        .await
        .is_err());
        let mut altered = checkpoint.clone();
        altered.checkpoint = ChangeCursor::from_backend_parts(
            uuid::Uuid::new_v4(),
            checkpoint.checkpoint.backend_parts().1,
        );
        assert!(validate_restore(
            backend.as_ref(),
            "prod.example",
            &bundle,
            &altered,
            Vec::new()
        )
        .await
        .is_err());
        let mut altered = checkpoint.clone();
        altered.checkpoint = ChangeCursor::from_backend_parts(
            checkpoint.checkpoint.backend_parts().0,
            checkpoint.checkpoint.backend_parts().1.saturating_add(1),
        );
        assert!(validate_restore(
            backend.as_ref(),
            "prod.example",
            &bundle,
            &altered,
            Vec::new()
        )
        .await
        .is_err());
        let empty: Arc<dyn Backend> = MemoryBackend::new();
        assert!(validate_restore(
            empty.as_ref(),
            "prod.example",
            &bundle,
            &checkpoint,
            Vec::new()
        )
        .await
        .is_err());
        Ok(())
    }
}
