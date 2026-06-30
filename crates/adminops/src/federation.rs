//! Unified federation operations (specs/resources-console; Requirement 9): mint a trusted-cluster
//! join token and list/delete remote (leaf) and trusted (root) clusters. Shared by the CLI
//! (`/auth/v1/federation/*`) and the web console (`/admin/v1/federation/*`). The previously
//! copy-pasted `random_token` helper and default-TTL constant now live here once.

use crate::random_token;
use pw_audit::{events, AuditEvent, Log};
use pw_errs::{Error, Result};
use pw_federation::{FederationTokens, RemoteCluster, TrustStore, TrustedCluster};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

/// Default trusted-cluster join-token lifetime when the caller does not specify one.
pub const DEFAULT_FED_TOKEN_TTL_SECS: u64 = 3600;

/// Mint a single-use trusted-cluster join token, returned once. Refused when the CA is not durable.
/// `ttl_secs == 0` applies [`DEFAULT_FED_TOKEN_TTL_SECS`]. Audits `FEDERATION_TOKEN_CREATED`.
pub async fn mint_token(
    fed_tokens: &Arc<FederationTokens>,
    audit: &Arc<dyn Log>,
    actor: &str,
    persistent_ca: bool,
    ttl_secs: u64,
) -> Result<String> {
    if !persistent_ca {
        return Err(Error::bad_parameter(
            "trusted clusters require a persistent CA: start without --dev and with a stable \
             PATHWARD_ENCRYPTION_KEY",
        ));
    }
    let ttl = if ttl_secs == 0 {
        DEFAULT_FED_TOKEN_TTL_SECS
    } else {
        ttl_secs
    };
    let token = random_token()?;
    fed_tokens
        .mint(&token, Some(SystemTime::now() + Duration::from_secs(ttl)))
        .await?;
    let _ = audit
        .emit(AuditEvent::new(events::FEDERATION_TOKEN_CREATED).with("actor", actor))
        .await;
    Ok(token)
}

/// List remote (leaf) clusters connected to this root.
pub async fn list_remote(trust: &TrustStore) -> Result<Vec<RemoteCluster>> {
    trust.list_remote().await
}

/// List trusted (root) clusters this leaf trusts.
pub async fn list_trusted(trust: &TrustStore) -> Result<Vec<TrustedCluster>> {
    trust.list_trusted().await
}

/// Revoke a remote (leaf) cluster. Audits `FEDERATION_REMOTE_DELETED`.
pub async fn delete_remote(
    trust: &TrustStore,
    audit: &Arc<dyn Log>,
    actor: &str,
    name: &str,
) -> Result<()> {
    trust.delete_remote(name).await?;
    let _ = audit
        .emit(
            AuditEvent::new(events::FEDERATION_REMOTE_DELETED)
                .with("leaf", name)
                .with("actor", actor),
        )
        .await;
    Ok(())
}

/// Remove trust in a root. Audits `FEDERATION_TRUSTED_DELETED`.
pub async fn delete_trusted(
    trust: &TrustStore,
    audit: &Arc<dyn Log>,
    actor: &str,
    name: &str,
) -> Result<()> {
    trust.delete_trusted(name).await?;
    let _ = audit
        .emit(
            AuditEvent::new(events::FEDERATION_TRUSTED_DELETED)
                .with("root", name)
                .with("actor", actor),
        )
        .await;
    Ok(())
}
