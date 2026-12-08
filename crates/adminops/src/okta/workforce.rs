//! Authority snapshot for certificate-initiated workforce operations. The caller
//! passes the enrollment fence to the actual lifecycle transaction after provider I/O.
use super::{accepted, key, Integration, OktaAuthority, Privilege, RevisionTarget};
use pw_audit::Log;
use pw_backend::{Backend, Condition};
use pw_errs::{Error, Result};
use std::sync::Arc;

pub async fn enrollment(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    operator: &OktaAuthority,
    target: RevisionTarget<'_>,
    privilege: Privilege,
) -> Result<(Integration, Condition)> {
    let RevisionTarget {
        cluster,
        tenant,
        integration_id,
        expected_revision,
    } = target;
    let mut admission = operator
        .authorize(backend, privilege, cluster, tenant, integration_id)
        .await?;
    let item = backend.get(&key(cluster, tenant, integration_id)).await?;
    let fence = Condition::Revision {
        key: item.key.clone(),
        revision: item.revision.clone(),
    };
    let integration = accepted(backend, audit, item, cluster, tenant, integration_id).await?;
    if integration.revision != expected_revision {
        return Err(Error::already_exists("integration revision changed"));
    }
    if integration.lifecycle != super::Lifecycle::Active || (!integration.enabled && privilege != Privilege::Publish) {
        return Err(Error::access_denied("integration is not active"));
    }
    admission.add_conditions(vec![fence.clone()]);
    admission
        .commit(|checks| async move {
            backend.watermark(&checks).await?;
            Ok(())
        })
        .await?;
    Ok((integration, fence))
}
