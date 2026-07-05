//! Root→leaf administration over the trusted-cluster tunnel (Requirement 16).
//!
//! A leaf accepts administrative operations ONLY from its trusted root. The reverse tunnel is already
//! mutually authenticated — the leaf verified the root against the root host CA when it dialed — so an
//! operation arriving on that tunnel is provably from the root. [`authorize_root_admin`] is the
//! explicit fail-closed check the leaf applies before executing any [`LeafAdminOp`], defending against
//! a misrouted or spoofed request naming a different cluster. The op is then executed against the
//! leaf's OWN stores via the shared adminops cores, so behavior and audit match a locally-issued
//! operation (the executor lives in the leaf server, where adminops is available).

use crate::TrustedCluster;
use pw_errs::{Error, Result};
use serde::{Deserialize, Serialize};

/// An administrative operation a root performs on one of its leaves (Requirement 16.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LeafAdminOp {
    /// Create or replace a role on the leaf (`allow_json` is the serialized allow-rule set).
    PutRole { name: String, allow_json: String },
    /// Delete a role on the leaf.
    DeleteRole { name: String },
    /// Lock a principal on the leaf (`ttl_secs == 0` means no expiry).
    CreateLock {
        target: String,
        reason: String,
        ttl_secs: u64,
    },
    /// Unlock a principal on the leaf.
    DeleteLock { target: String },
    /// Provision (create-or-replace) a root-administered SSO/OIDC connector on the leaf, so the
    /// leaf's web login offers it (Requirement 17). `config_json` is the connector config.
    PutSsoConnector { name: String, config_json: String },
    /// Remove a provisioned SSO connector from the leaf.
    DeleteSsoConnector { name: String },
}

/// An admin request delivered over the federation tunnel: the operation plus the cluster that claims
/// to originate it (the root's own cluster name, carried in the tunnel's authenticated identity).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeafAdminRequest {
    /// The root cluster issuing the op; must equal the leaf's trusted root.
    pub from_cluster: String,
    pub op: LeafAdminOp,
}

/// Authorize a root-originated admin op on a leaf: `requesting_cluster` must be exactly the leaf's
/// trusted root and that trust must be enabled. Fails **closed** (Requirement 16.2): if the leaf has
/// no trusted root, the requester names a different cluster, the name is empty, or the trust is
/// disabled, the operation is denied.
pub fn authorize_root_admin(
    trusted_root: Option<&TrustedCluster>,
    requesting_cluster: &str,
) -> Result<()> {
    match trusted_root {
        Some(root)
            if root.enabled
                && !requesting_cluster.is_empty()
                && root.name == requesting_cluster =>
        {
            Ok(())
        }
        _ => Err(Error::access_denied(
            "leaf admin operations are accepted only from the enabled trusted root",
        )),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::RoleMap;
    use std::time::SystemTime;

    fn trusted(name: &str, enabled: bool) -> TrustedCluster {
        TrustedCluster {
            name: name.to_string(),
            root_proxy_addr: "root:443".to_string(),
            tunnel_addr: "root:3024".to_string(),
            enabled,
            role_map: RoleMap(Vec::new()),
            root_user_ca_pems: Vec::new(),
            root_host_ca_pems: Vec::new(),
            created_at: SystemTime::UNIX_EPOCH,
        }
    }

    #[test]
    fn authorizes_only_the_enabled_trusted_root() {
        let root = trusted("hq", true);
        assert!(authorize_root_admin(Some(&root), "hq").is_ok());
    }

    #[test]
    fn denies_a_different_cluster() {
        let root = trusted("hq", true);
        assert!(authorize_root_admin(Some(&root), "evil").is_err());
    }

    #[test]
    fn denies_when_no_trusted_root() {
        assert!(authorize_root_admin(None, "hq").is_err());
    }

    #[test]
    fn denies_a_disabled_root_and_empty_requester() {
        let disabled = trusted("hq", false);
        assert!(authorize_root_admin(Some(&disabled), "hq").is_err());
        let root = trusted("hq", true);
        assert!(authorize_root_admin(Some(&root), "").is_err());
    }
}
