//! A workforce scan policy belongs to the accepted enrollment, not a replica's clock or credentials.
use super::{scan, Integration};
use pw_audit::Log;
use pw_backend::Backend;
use pw_errs::{Error, Result};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanPolicy {
    pub interval_secs: u64,
    pub stale_after_secs: u64,
}

impl Default for ScanPolicy {
    fn default() -> Self {
        Self {
            interval_secs: 300,
            stale_after_secs: 900,
        }
    }
}

impl ScanPolicy {
    pub fn validate(self) -> Result<Self> {
        if self.interval_secs == 0 || self.stale_after_secs < self.interval_secs {
            return Err(Error::bad_parameter(
                "workforce scan requires 0 < interval_secs <= stale_after_secs",
            ));
        }
        Ok(self)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkforceSync {
    pub interval_secs: u64,
    pub stale_after_secs: u64,
    pub last_success_at: Option<u64>,
    pub age_secs: Option<u64>,
    pub stale: bool,
    pub pending: bool,
    pub pages_staged: usize,
    pub failed_attempts: u32,
    pub retry_not_before: Option<u64>,
}

impl WorkforceSync {
    /// Zero, not an unlimited deadline, when no trustworthy observation exists.
    pub(super) fn grant_deadline(&self) -> u64 {
        if self.stale {
            0
        } else {
            self.last_success_at
                .unwrap_or(0)
                .saturating_add(self.stale_after_secs)
        }
    }
}

pub(super) async fn health(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    e: &Integration,
) -> Result<WorkforceSync> {
    let policy = e.prerequisites.scan_policy.unwrap_or_default().validate()?;
    let progress = scan::schedule_status(backend, audit, e).await?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::unavailable("workforce clock unavailable"))?
        .as_secs();
    let age_secs = progress.last_success_at.and_then(|at| now.checked_sub(at));
    Ok(WorkforceSync {
        interval_secs: policy.interval_secs,
        stale_after_secs: policy.stale_after_secs,
        last_success_at: progress.last_success_at,
        age_secs,
        stale: age_secs.is_none_or(|age| age >= policy.stale_after_secs),
        pending: progress.pending,
        pages_staged: progress.pages_staged,
        failed_attempts: progress.failed_attempts,
        retry_not_before: progress.retry_not_before,
    })
}
