//! Unified audit-log search (specs/resources-console; Requirement 9). Both the CLI (`/auth/v1/audit`)
//! and the web console (`/admin/v1/audit`) search the same log with the same default limit.

use pw_audit::{AuditEvent, Log};
use pw_errs::Result;
use std::sync::Arc;

pub const DEFAULT_LIMIT: usize = 100;

/// Search the audit log. `limit == None` applies [`DEFAULT_LIMIT`].
pub async fn search(
    audit: &Arc<dyn Log>,
    kind: Option<String>,
    limit: Option<usize>,
) -> Result<Vec<AuditEvent>> {
    audit.search(kind, limit.unwrap_or(DEFAULT_LIMIT)).await
}
