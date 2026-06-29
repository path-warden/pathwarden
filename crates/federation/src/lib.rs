//! Trusted-cluster (root–leaf) federation primitives (specs/trusted-clusters).
//!
//! This crate is intentionally pure: records, the role-map translation, and a backend-backed
//! [`TrustStore`]. It performs no networking — the handshake, tunnel, and routing live in the
//! services/binaries — so the security-critical [`map_roles`] translation and the trust records can
//! be unit-tested in isolation.
//!
//! Trust is **one-directional**: a leaf stores a [`TrustedCluster`] naming each root it trusts
//! (including the root's *user* and *host* CA public certs); a root stores a [`RemoteCluster`] for
//! each connected leaf (only the leaf's *host* CA — never a leaf user CA). The root therefore can
//! never authenticate a leaf-signed user identity (Requirement 12).
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use pw_backend::{Backend, Item};
use pw_errs::{Error, Result};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::SystemTime;

/// Leaf-side keyspace: one record per trusted root.
pub const TRUSTED_PREFIX: &str = "/trusted_clusters/";
/// Root-side keyspace: one record per connected leaf.
pub const REMOTE_PREFIX: &str = "/remote_clusters/";

/// One mapping from a root role-name pattern to a set of leaf-local role names.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RoleMapEntry {
    /// A root role-name pattern: exact match, or `*` to match any root role.
    pub remote: String,
    /// Leaf-local role names activated when `remote` matches.
    pub local: Vec<String>,
}

/// The leaf-owned translation table from root roles to local roles (Requirement 4).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(transparent)]
pub struct RoleMap(pub Vec<RoleMapEntry>);

/// Whether a role-map `pattern` matches a concrete root `role`. Deterministic: `*` matches any
/// role; otherwise an exact string match. Keeping this total and side-effect-free is what makes
/// [`map_roles`] order-independent and predictable for two administrators reading the map.
fn pattern_matches(pattern: &str, role: &str) -> bool {
    pattern == "*" || pattern == role
}

/// Translate root role names into leaf-local role names by applying every matching [`RoleMapEntry`]
/// and taking the **union** of their `local` lists (Requirement 4.2). Unmatched root roles
/// contribute nothing (4.3); the result may be empty, in which case the caller denies (4.5).
///
/// Output order follows the role-map entry order (not the input role order), so the result is
/// deterministic and independent of how the certificate happened to order its roles (4.6).
/// Duplicates across entries are collapsed, first occurrence wins.
pub fn map_roles(role_map: &RoleMap, remote_roles: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for entry in &role_map.0 {
        let matched = remote_roles
            .iter()
            .any(|r| pattern_matches(&entry.remote, r));
        if matched {
            for local in &entry.local {
                if !out.contains(local) {
                    out.push(local.clone());
                }
            }
        }
    }
    out
}

/// Leaf-side record: a root cluster this leaf trusts.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrustedCluster {
    /// Root cluster name (the record key).
    pub name: String,
    /// Root proxy/auth address used for the join handshake.
    pub root_proxy_addr: String,
    /// Root tunnel address the leaf dials for the reverse tunnel.
    pub tunnel_addr: String,
    pub enabled: bool,
    pub role_map: RoleMap,
    /// Root's USER CA public certs — validate root-signed user certs routed to this leaf. Public.
    pub root_user_ca_pems: Vec<String>,
    /// Root's HOST CA public certs — authenticate the root proxy in the tunnel. Public.
    pub root_host_ca_pems: Vec<String>,
    pub created_at: SystemTime,
}

/// Root-side record: a leaf cluster connected to this root.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RemoteCluster {
    /// Leaf cluster name (the record key).
    pub name: String,
    /// Leaf's HOST CA public certs — verify the leaf's reverse-tunnel client cert. Public. The root
    /// never stores a leaf USER CA, which is what makes the trust one-directional (Requirement 12).
    pub leaf_host_ca_pems: Vec<String>,
    pub enabled: bool,
    pub created_at: SystemTime,
}

/// Validate a cluster name is safe as a backend-key segment (Requirement 13.5): non-empty and
/// limited to `[A-Za-z0-9._-]` so it can never contain a `/` and escape its key prefix. Dots are
/// allowed so DNS-style cluster names (`root.example.com`) work.
fn validate_cluster_name(name: &str) -> Result<()> {
    if name.is_empty() {
        return Err(Error::bad_parameter("cluster name must not be empty"));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        return Err(Error::bad_parameter(format!(
            "cluster name '{name}' has invalid characters (allowed: A-Z a-z 0-9 . - _)"
        )));
    }
    Ok(())
}

fn trusted_key(name: &str) -> String {
    format!("{TRUSTED_PREFIX}{name}")
}

fn remote_key(name: &str) -> String {
    format!("{REMOTE_PREFIX}{name}")
}

/// The half-open `[start, end)` range covering every key under `prefix`.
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

/// Backend-backed store for trust records. Establishment uses [`Backend::create`] (no clobber) and
/// enable/disable uses [`Backend::compare_and_swap`] (no lost updates), so concurrent trust
/// operations are race-free (Requirement 13.5).
pub struct TrustStore {
    backend: Arc<dyn Backend>,
}

impl TrustStore {
    pub fn new(backend: Arc<dyn Backend>) -> Self {
        TrustStore { backend }
    }

    async fn list_under<T: DeserializeOwned>(&self, prefix: &str) -> Result<Vec<T>> {
        let (start, end) = prefix_range(prefix);
        let items = self.backend.get_range(&start, &end, 0).await?;
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            let rec: T = serde_json::from_slice(&item.value)
                .map_err(|e| Error::internal(format!("federation decode: {e}")))?;
            out.push(rec);
        }
        Ok(out)
    }

    // --- trusted clusters (leaf side) -----------------------------------------------------------

    /// Persist a new trusted-cluster record. Fails if one already exists for the root name, so an
    /// establish never silently clobbers an existing trust (Requirement 2.6).
    pub async fn create_trusted(&self, tc: TrustedCluster) -> Result<()> {
        validate_cluster_name(&tc.name)?;
        let value = serde_json::to_vec(&tc)
            .map_err(|e| Error::internal(format!("federation encode: {e}")))?;
        match self.backend.create(Item::new(trusted_key(&tc.name), value)).await {
            Ok(_) => Ok(()),
            Err(Error::AlreadyExists(_)) => Err(Error::already_exists(format!(
                "trusted cluster '{}' already exists",
                tc.name
            ))),
            Err(e) => Err(e),
        }
    }

    pub async fn get_trusted(&self, name: &str) -> Result<Option<TrustedCluster>> {
        match self.backend.get(&trusted_key(name)).await {
            Ok(item) => {
                let tc: TrustedCluster = serde_json::from_slice(&item.value)
                    .map_err(|e| Error::internal(format!("federation decode: {e}")))?;
                Ok(Some(tc))
            }
            Err(Error::NotFound(_)) => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub async fn list_trusted(&self) -> Result<Vec<TrustedCluster>> {
        self.list_under(TRUSTED_PREFIX).await
    }

    /// Flip the `enabled` flag with a compare-and-swap so a concurrent edit cannot be lost.
    pub async fn set_trusted_enabled(&self, name: &str, on: bool) -> Result<()> {
        let key = trusted_key(name);
        let current = self
            .backend
            .get(&key)
            .await
            .map_err(|_| Error::not_found(format!("trusted cluster '{name}' not found")))?;
        let mut tc: TrustedCluster = serde_json::from_slice(&current.value)
            .map_err(|e| Error::internal(format!("federation decode: {e}")))?;
        if tc.enabled == on {
            return Ok(());
        }
        tc.enabled = on;
        let value = serde_json::to_vec(&tc)
            .map_err(|e| Error::internal(format!("federation encode: {e}")))?;
        self.backend
            .compare_and_swap(current, Item::new(key, value))
            .await?;
        Ok(())
    }

    pub async fn delete_trusted(&self, name: &str) -> Result<()> {
        self.backend.delete(&trusted_key(name)).await
    }

    // --- remote clusters (root side) ------------------------------------------------------------

    /// Persist a new remote-cluster record (root accepting a leaf). No-clobber on the leaf name.
    pub async fn create_remote(&self, rc: RemoteCluster) -> Result<()> {
        validate_cluster_name(&rc.name)?;
        let value = serde_json::to_vec(&rc)
            .map_err(|e| Error::internal(format!("federation encode: {e}")))?;
        match self.backend.create(Item::new(remote_key(&rc.name), value)).await {
            Ok(_) => Ok(()),
            Err(Error::AlreadyExists(_)) => Err(Error::already_exists(format!(
                "remote cluster '{}' already exists",
                rc.name
            ))),
            Err(e) => Err(e),
        }
    }

    pub async fn get_remote(&self, name: &str) -> Result<Option<RemoteCluster>> {
        match self.backend.get(&remote_key(name)).await {
            Ok(item) => {
                let rc: RemoteCluster = serde_json::from_slice(&item.value)
                    .map_err(|e| Error::internal(format!("federation decode: {e}")))?;
                Ok(Some(rc))
            }
            Err(Error::NotFound(_)) => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub async fn list_remote(&self) -> Result<Vec<RemoteCluster>> {
        self.list_under(REMOTE_PREFIX).await
    }

    pub async fn set_remote_enabled(&self, name: &str, on: bool) -> Result<()> {
        let key = remote_key(name);
        let current = self
            .backend
            .get(&key)
            .await
            .map_err(|_| Error::not_found(format!("remote cluster '{name}' not found")))?;
        let mut rc: RemoteCluster = serde_json::from_slice(&current.value)
            .map_err(|e| Error::internal(format!("federation decode: {e}")))?;
        if rc.enabled == on {
            return Ok(());
        }
        rc.enabled = on;
        let value = serde_json::to_vec(&rc)
            .map_err(|e| Error::internal(format!("federation encode: {e}")))?;
        self.backend
            .compare_and_swap(current, Item::new(key, value))
            .await?;
        Ok(())
    }

    pub async fn delete_remote(&self, name: &str) -> Result<()> {
        self.backend.delete(&remote_key(name)).await
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use pw_backend::MemoryBackend;

    fn entry(remote: &str, local: &[&str]) -> RoleMapEntry {
        RoleMapEntry {
            remote: remote.into(),
            local: local.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn roles(rs: &[&str]) -> Vec<String> {
        rs.iter().map(|s| s.to_string()).collect()
    }

    // --- map_roles (mutation-grade) -------------------------------------------------------------

    #[test]
    fn exact_match_maps_to_local() {
        let rm = RoleMap(vec![entry("admin", &["readonly"])]);
        assert_eq!(map_roles(&rm, &roles(&["admin"])), roles(&["readonly"]));
    }

    #[test]
    fn no_match_yields_empty() {
        let rm = RoleMap(vec![entry("admin", &["readonly"])]);
        assert!(map_roles(&rm, &roles(&["developer"])).is_empty());
    }

    #[test]
    fn star_matches_any_nonempty_role_set() {
        let rm = RoleMap(vec![entry("*", &["guest"])]);
        assert_eq!(map_roles(&rm, &roles(&["anything"])), roles(&["guest"]));
        // ...but an empty role set matches nothing (no role to match against).
        assert!(map_roles(&rm, &[]).is_empty());
    }

    #[test]
    fn union_across_entries_with_dedup() {
        let rm = RoleMap(vec![
            entry("admin", &["readonly", "auditor"]),
            entry("ops", &["auditor", "deployer"]),
        ]);
        // auditor appears in both entries but is collapsed; order follows entry order.
        assert_eq!(
            map_roles(&rm, &roles(&["admin", "ops"])),
            roles(&["readonly", "auditor", "deployer"])
        );
    }

    #[test]
    fn output_order_is_independent_of_input_role_order() {
        let rm = RoleMap(vec![
            entry("admin", &["a"]),
            entry("ops", &["b"]),
        ]);
        let one = map_roles(&rm, &roles(&["admin", "ops"]));
        let two = map_roles(&rm, &roles(&["ops", "admin"]));
        assert_eq!(one, two, "result must not depend on cert role ordering");
        assert_eq!(one, roles(&["a", "b"]));
    }

    #[test]
    fn unknown_local_role_passes_through_unfiltered() {
        // map_roles does not know the leaf catalog; an unknown local name is returned and RBAC
        // (deny-by-default) drops it later.
        let rm = RoleMap(vec![entry("admin", &["nonexistent-leaf-role"])]);
        assert_eq!(
            map_roles(&rm, &roles(&["admin"])),
            roles(&["nonexistent-leaf-role"])
        );
    }

    #[test]
    fn empty_role_map_maps_nothing() {
        let rm = RoleMap::default();
        assert!(map_roles(&rm, &roles(&["admin"])).is_empty());
    }

    // --- TrustStore -----------------------------------------------------------------------------

    fn sample_trusted(name: &str) -> TrustedCluster {
        TrustedCluster {
            name: name.into(),
            root_proxy_addr: "root.example.com:443".into(),
            tunnel_addr: "root.example.com:443".into(),
            enabled: true,
            role_map: RoleMap(vec![entry("admin", &["readonly"])]),
            root_user_ca_pems: vec!["USER-CA".into()],
            root_host_ca_pems: vec!["HOST-CA".into()],
            created_at: SystemTime::UNIX_EPOCH,
        }
    }

    fn sample_remote(name: &str) -> RemoteCluster {
        RemoteCluster {
            name: name.into(),
            leaf_host_ca_pems: vec!["LEAF-HOST-CA".into()],
            enabled: true,
            created_at: SystemTime::UNIX_EPOCH,
        }
    }

    #[tokio::test]
    async fn trusted_create_get_list_roundtrip() {
        let store = TrustStore::new(MemoryBackend::new());
        store.create_trusted(sample_trusted("root1")).await.unwrap();
        let got = store.get_trusted("root1").await.unwrap().unwrap();
        assert_eq!(got, sample_trusted("root1"));
        assert!(store.get_trusted("missing").await.unwrap().is_none());
        store.create_trusted(sample_trusted("root2")).await.unwrap();
        let listed = store.list_trusted().await.unwrap();
        assert_eq!(listed.len(), 2);
    }

    #[tokio::test]
    async fn trusted_create_rejects_duplicate() {
        let store = TrustStore::new(MemoryBackend::new());
        store.create_trusted(sample_trusted("root1")).await.unwrap();
        assert!(matches!(
            store.create_trusted(sample_trusted("root1")).await,
            Err(Error::AlreadyExists(_))
        ));
    }

    #[tokio::test]
    async fn trusted_enable_disable_via_cas() {
        let store = TrustStore::new(MemoryBackend::new());
        store.create_trusted(sample_trusted("root1")).await.unwrap();
        store.set_trusted_enabled("root1", false).await.unwrap();
        assert!(!store.get_trusted("root1").await.unwrap().unwrap().enabled);
        store.set_trusted_enabled("root1", true).await.unwrap();
        assert!(store.get_trusted("root1").await.unwrap().unwrap().enabled);
    }

    #[tokio::test]
    async fn trusted_delete_removes() {
        let store = TrustStore::new(MemoryBackend::new());
        store.create_trusted(sample_trusted("root1")).await.unwrap();
        store.delete_trusted("root1").await.unwrap();
        assert!(store.get_trusted("root1").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn invalid_cluster_name_rejected_with_no_write() {
        let store = TrustStore::new(MemoryBackend::new());
        let mut bad = sample_trusted("../etc");
        bad.name = "../etc".into();
        assert!(matches!(
            store.create_trusted(bad).await,
            Err(Error::BadParameter(_))
        ));
        assert!(store.list_trusted().await.unwrap().is_empty());
        // Empty name too.
        let mut empty = sample_trusted("x");
        empty.name = "".into();
        assert!(matches!(
            store.create_remote(RemoteCluster { name: "".into(), ..sample_remote("x") }).await,
            Err(Error::BadParameter(_))
        ));
        let _ = empty;
    }

    #[tokio::test]
    async fn remote_create_get_list_enable_delete() {
        let store = TrustStore::new(MemoryBackend::new());
        store.create_remote(sample_remote("leaf1")).await.unwrap();
        assert_eq!(
            store.get_remote("leaf1").await.unwrap().unwrap(),
            sample_remote("leaf1")
        );
        assert!(matches!(
            store.create_remote(sample_remote("leaf1")).await,
            Err(Error::AlreadyExists(_))
        ));
        store.set_remote_enabled("leaf1", false).await.unwrap();
        assert!(!store.get_remote("leaf1").await.unwrap().unwrap().enabled);
        assert_eq!(store.list_remote().await.unwrap().len(), 1);
        store.delete_remote("leaf1").await.unwrap();
        assert!(store.get_remote("leaf1").await.unwrap().is_none());
    }
}
