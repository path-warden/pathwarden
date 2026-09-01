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

pub mod admin;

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
/// Root-side keyspace: single-use trusted-cluster join tokens, keyed by SHA-256 of the secret.
pub const FED_TOKEN_PREFIX: &str = "/federation_tokens/";

/// Upper bound on the number of CA PEMs a cluster will accept/retain for a single peer. A handful
/// suffices even across rotations (newest-first multi-key grace); the cap stops a misbehaving or
/// compromised peer from unboundedly growing a backend record over repeated exchanges.
pub const MAX_PEER_CA_PEMS: usize = 16;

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
pub fn validate_cluster_name(name: &str) -> Result<()> {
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
        // Topology (Requirement 12.3-12.4): a root cannot become a leaf, and a leaf attaches to at
        // most one root.
        if !self.list_remote().await?.is_empty() {
            return Err(Error::bad_parameter(
                "this cluster is a root (it has attached leaves); a root cannot become a leaf of another root",
            ));
        }
        if self.list_trusted().await?.iter().any(|t| t.name != tc.name) {
            return Err(Error::bad_parameter(
                "this cluster already trusts a root; a leaf may attach to at most one root",
            ));
        }
        let value = serde_json::to_vec(&tc)
            .map_err(|e| Error::internal(format!("federation encode: {e}")))?;
        match self
            .backend
            .create(Item::new(trusted_key(&tc.name), value))
            .await
        {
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

    /// Merge newly-observed root CA public certs into a trusted cluster, additively and deduped, so
    /// a root CA rotation propagates to the leaf while the old key is retained for the grace period
    /// (Requirement 9.1, 9.3, 9.4). In pathwarden the TLS CA is both the user and host CA, so the
    /// certs are merged into both sets. Only public certs cross (Requirement 9.5). Returns whether
    /// anything changed.
    pub async fn merge_root_cas(&self, name: &str, new_pems: &[String]) -> Result<bool> {
        let key = trusted_key(name);
        let current = self
            .backend
            .get(&key)
            .await
            .map_err(|_| Error::not_found(format!("trusted cluster '{name}' not found")))?;
        let mut tc: TrustedCluster = serde_json::from_slice(&current.value)
            .map_err(|e| Error::internal(format!("federation decode: {e}")))?;
        let mut changed = false;
        for p in new_pems {
            if !tc.root_user_ca_pems.contains(p) && tc.root_user_ca_pems.len() < MAX_PEER_CA_PEMS {
                tc.root_user_ca_pems.push(p.clone());
                changed = true;
            }
            if !tc.root_host_ca_pems.contains(p) && tc.root_host_ca_pems.len() < MAX_PEER_CA_PEMS {
                tc.root_host_ca_pems.push(p.clone());
                changed = true;
            }
        }
        if !changed {
            return Ok(false);
        }
        let value = serde_json::to_vec(&tc)
            .map_err(|e| Error::internal(format!("federation encode: {e}")))?;
        self.backend
            .compare_and_swap(current, Item::new(key, value))
            .await?;
        Ok(true)
    }

    // --- remote clusters (root side) ------------------------------------------------------------

    /// Persist a new remote-cluster record (root accepting a leaf). No-clobber on the leaf name.
    pub async fn create_remote(&self, rc: RemoteCluster) -> Result<()> {
        validate_cluster_name(&rc.name)?;
        // Topology (Requirement 12.3): a leaf cannot become a root of its own leaves.
        if !self.list_trusted().await?.is_empty() {
            return Err(Error::bad_parameter(
                "this cluster is a leaf (it trusts a root); a leaf cannot accept its own leaves",
            ));
        }
        let value = serde_json::to_vec(&rc)
            .map_err(|e| Error::internal(format!("federation encode: {e}")))?;
        match self
            .backend
            .create(Item::new(remote_key(&rc.name), value))
            .await
        {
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

// --- authorization (leaf role mapping + root cluster gate) ------------------------------------

use pw_identity::Identity;
use pw_rbac::{Action, Checker, Labels, ResourceKind};

/// Leaf-side authorization for a root user routed over the trust boundary (Requirement 5.4):
/// translate the root roles into local roles via the trusted cluster's role map, then run the
/// leaf's own [`Checker`]. Denies (fail-closed) when the mapped local-role set is empty
/// (Requirement 4.5). Traits carry through unchanged for label interpolation.
pub fn authorize(
    checker: &dyn Checker,
    tc: &TrustedCluster,
    root_identity: &Identity,
    kind: ResourceKind,
    action: Action,
    labels: &Labels,
) -> Result<()> {
    let local_roles = map_roles(&tc.role_map, &root_identity.roles);
    if local_roles.is_empty() {
        return Err(Error::access_denied(
            "no leaf-local roles mapped from the root user's roles",
        ));
    }
    let local = Identity {
        username: root_identity.username.clone(),
        roles: local_roles,
        traits: root_identity.traits.clone(),
        // Carry the root user's per-session MFA status across the cluster boundary, so a leaf role
        // requiring MFA is satisfied by a root-side step-up (specs/per-session-mfa-and-ttl).
        mfa_verified: root_identity.mfa_verified,
    };
    checker.check_access(&local, kind, action, labels)
}

/// Root-side gate (Requirement 8): may this root user route to leaf `cluster_name` at all? Checks
/// `ResourceKind::Cluster` with a `cluster: <name>` label against the user's root roles. This is an
/// independent, additional gate to the leaf's own role map + RBAC.
pub fn cluster_route_allowed(
    checker: &dyn Checker,
    root_identity: &Identity,
    cluster_name: &str,
) -> Result<()> {
    let mut labels = Labels::new();
    labels.insert("cluster".to_string(), cluster_name.to_string());
    checker.check_access(root_identity, ResourceKind::Cluster, Action::Read, &labels)
}

// --- handshake (leaf joins root, public CAs exchanged) ----------------------------------------

/// The leaf's request to a root during the join handshake. Carries only the leaf's *host* CA public
/// certs (never a user CA), keeping trust one-directional (Requirement 12).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JoinRequest {
    pub leaf_name: String,
    pub leaf_host_ca_pems: Vec<String>,
}

/// What the root returns to the leaf on a successful join: the root's *public* user and host CAs.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JoinAccepted {
    pub root_user_ca_pems: Vec<String>,
    pub root_host_ca_pems: Vec<String>,
}

/// Leaf-side inputs for the trusted-cluster record, known before the handshake completes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedClusterInput {
    pub name: String,
    pub root_proxy_addr: String,
    pub tunnel_addr: String,
    pub role_map: RoleMap,
}

/// Root side of the handshake: persist a [`RemoteCluster`] for the joining leaf and return the
/// root's public CAs to hand back. The caller has already validated/consumed the join token; this
/// function only performs the trust-record side effects. Fails (without persisting) on a duplicate
/// leaf name (Requirement 2.6).
pub async fn accept_leaf(
    store: &TrustStore,
    req: JoinRequest,
    root_user_ca_pems: Vec<String>,
    root_host_ca_pems: Vec<String>,
    now: SystemTime,
) -> Result<JoinAccepted> {
    validate_cluster_name(&req.leaf_name)?;
    if req.leaf_host_ca_pems.is_empty() {
        return Err(Error::bad_parameter(
            "leaf must present at least one host CA",
        ));
    }
    if req.leaf_host_ca_pems.len() > MAX_PEER_CA_PEMS {
        return Err(Error::bad_parameter(format!(
            "leaf presented too many host CAs (max {MAX_PEER_CA_PEMS})"
        )));
    }
    store
        .create_remote(RemoteCluster {
            name: req.leaf_name,
            leaf_host_ca_pems: req.leaf_host_ca_pems,
            enabled: true,
            created_at: now,
        })
        .await?;
    Ok(JoinAccepted {
        root_user_ca_pems,
        root_host_ca_pems,
    })
}

/// Leaf side of the handshake: persist the [`TrustedCluster`] record from the local inputs plus the
/// root CAs returned by [`accept_leaf`]. Fails (without persisting) on a duplicate root name.
pub async fn complete_trusted(
    store: &TrustStore,
    input: TrustedClusterInput,
    accepted: JoinAccepted,
    now: SystemTime,
) -> Result<()> {
    store
        .create_trusted(TrustedCluster {
            name: input.name,
            root_proxy_addr: input.root_proxy_addr,
            tunnel_addr: input.tunnel_addr,
            enabled: true,
            role_map: input.role_map,
            root_user_ca_pems: accepted.root_user_ca_pems,
            root_host_ca_pems: accepted.root_host_ca_pems,
            created_at: now,
        })
        .await
}

// --- single-use trusted-cluster join tokens (root side) ---------------------------------------

/// Persisted token record. Only an expiry is stored; the secret itself lives only as the key hash.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct FedTokenRecord {
    /// Unix seconds; `None` means no expiry.
    expires_at: Option<u64>,
}

fn fed_token_key(plaintext: &str) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, plaintext.as_bytes());
    format!("{FED_TOKEN_PREFIX}{}", hex::encode(digest.as_ref()))
}

fn unix_secs(t: SystemTime) -> u64 {
    t.duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Backend-stored, single-use trusted-cluster join tokens. A token's secret is never persisted —
/// only the SHA-256 of it is the key — so the store cannot leak token values (Requirement 1.6).
/// Living in its own keyspace, these tokens are usable only by the federation join path and a
/// node/bot join (which checks the static token list) can never consume one, and vice versa
/// (Requirement 1.2).
pub struct FederationTokens {
    backend: Arc<dyn Backend>,
}

impl FederationTokens {
    pub fn new(backend: Arc<dyn Backend>) -> Self {
        FederationTokens { backend }
    }

    /// Persist a freshly-minted token secret with an optional expiry. The caller generates the
    /// random secret and shows it to the operator exactly once.
    pub async fn mint(&self, plaintext: &str, expires_at: Option<SystemTime>) -> Result<()> {
        let record = FedTokenRecord {
            expires_at: expires_at.map(unix_secs),
        };
        let value = serde_json::to_vec(&record)
            .map_err(|e| Error::internal(format!("federation token encode: {e}")))?;
        self.backend
            .create(Item::new(fed_token_key(plaintext), value))
            .await?;
        Ok(())
    }

    /// Validate and atomically consume a token (single-use). Returns a generic [`Error::AccessDenied`]
    /// for an unknown, expired, or already-used token without revealing which (Requirement 1.5).
    pub async fn consume(&self, plaintext: &str, now: SystemTime) -> Result<()> {
        let key = fed_token_key(plaintext);
        let item = match self.backend.get(&key).await {
            Ok(item) => item,
            Err(_) => return Err(Error::access_denied("invalid join token")),
        };
        let record: FedTokenRecord = serde_json::from_slice(&item.value)
            .map_err(|e| Error::internal(format!("federation token decode: {e}")))?;
        if let Some(exp) = record.expires_at {
            if unix_secs(now) >= exp {
                match self.backend.delete(&key).await {
                    Ok(()) | Err(Error::NotFound(_)) => {}
                    Err(error) => {
                        return Err(Error::unavailable(format!(
                            "expired federation token cleanup: {error}"
                        )))
                    }
                }
                return Err(Error::access_denied("invalid join token"));
            }
        }
        // Deleting is the atomic single-use gate: a concurrent consumer that loses the race sees
        // NotFound and is rejected.
        self.backend
            .delete(&key)
            .await
            .map_err(|_| Error::access_denied("invalid join token"))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_backend::MemoryBackend;
    use pw_test_support::{required, TestResult};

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
        let rm = RoleMap(vec![entry("admin", &["a"]), entry("ops", &["b"])]);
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
    async fn trusted_create_get_list_roundtrip() -> TestResult {
        let store = TrustStore::new(MemoryBackend::new());
        store.create_trusted(sample_trusted("root1")).await?;
        let got = required(store.get_trusted("root1").await?, "created trusted cluster")?;
        assert_eq!(got, sample_trusted("root1"));
        assert!(store.get_trusted("missing").await?.is_none());
        // A leaf trusts at most one root (Requirement 12.4), so the list holds exactly one; the
        // second-root rejection is covered by `topology_leaf_attaches_to_at_most_one_root`.
        let listed = store.list_trusted().await?;
        assert_eq!(listed.len(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn trusted_create_rejects_duplicate() -> TestResult {
        let store = TrustStore::new(MemoryBackend::new());
        store.create_trusted(sample_trusted("root1")).await?;
        assert!(matches!(
            store.create_trusted(sample_trusted("root1")).await,
            Err(Error::AlreadyExists(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn trusted_enable_disable_via_cas() -> TestResult {
        let store = TrustStore::new(MemoryBackend::new());
        store.create_trusted(sample_trusted("root1")).await?;
        store.set_trusted_enabled("root1", false).await?;
        assert!(
            !required(
                store.get_trusted("root1").await?,
                "disabled trusted cluster"
            )?
            .enabled
        );
        store.set_trusted_enabled("root1", true).await?;
        assert!(required(store.get_trusted("root1").await?, "enabled trusted cluster")?.enabled);
        Ok(())
    }

    #[tokio::test]
    async fn merge_root_cas_is_additive_and_idempotent() -> TestResult {
        let store = TrustStore::new(MemoryBackend::new());
        store.create_trusted(sample_trusted("root1")).await?;
        // sample_trusted starts with user/host CA = ["USER-CA"]/["HOST-CA"].
        // Rotation: root now advertises old + new.
        let changed = store
            .merge_root_cas(
                "root1",
                &["USER-CA".into(), "HOST-CA".into(), "NEW-CA".into()],
            )
            .await?;
        assert!(changed, "new CA should be merged");
        let tc = required(store.get_trusted("root1").await?, "merged trusted cluster")?;
        // Old retained for grace + new added; deduped.
        assert!(tc.root_user_ca_pems.contains(&"USER-CA".to_string()));
        assert!(tc.root_user_ca_pems.contains(&"NEW-CA".to_string()));
        assert!(tc.root_host_ca_pems.contains(&"NEW-CA".to_string()));
        // Re-merging the same set changes nothing.
        assert!(!store.merge_root_cas("root1", &["NEW-CA".into()]).await?);
        Ok(())
    }

    #[tokio::test]
    async fn trusted_delete_removes() -> TestResult {
        let store = TrustStore::new(MemoryBackend::new());
        store.create_trusted(sample_trusted("root1")).await?;
        store.delete_trusted("root1").await?;
        assert!(store.get_trusted("root1").await?.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn invalid_cluster_name_rejected_with_no_write() -> TestResult {
        let store = TrustStore::new(MemoryBackend::new());
        let mut bad = sample_trusted("../etc");
        bad.name = "../etc".into();
        assert!(matches!(
            store.create_trusted(bad).await,
            Err(Error::BadParameter(_))
        ));
        assert!(store.list_trusted().await?.is_empty());
        // Empty name too.
        let mut empty = sample_trusted("x");
        empty.name = "".into();
        assert!(matches!(
            store.create_trusted(empty).await,
            Err(Error::BadParameter(_))
        ));
        assert!(matches!(
            store
                .create_remote(RemoteCluster {
                    name: "".into(),
                    ..sample_remote("x")
                })
                .await,
            Err(Error::BadParameter(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn remote_create_get_list_enable_delete() -> TestResult {
        let store = TrustStore::new(MemoryBackend::new());
        store.create_remote(sample_remote("leaf1")).await?;
        assert_eq!(
            required(store.get_remote("leaf1").await?, "created remote cluster")?,
            sample_remote("leaf1")
        );
        assert!(matches!(
            store.create_remote(sample_remote("leaf1")).await,
            Err(Error::AlreadyExists(_))
        ));
        store.set_remote_enabled("leaf1", false).await?;
        assert!(!required(store.get_remote("leaf1").await?, "disabled remote cluster")?.enabled);
        assert_eq!(store.list_remote().await?.len(), 1);
        store.delete_remote("leaf1").await?;
        assert!(store.get_remote("leaf1").await?.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn topology_root_cannot_become_a_leaf() -> TestResult {
        // A cluster that has accepted a leaf (a root) may not trust a root (become a leaf) — Req 12.3.
        let store = TrustStore::new(MemoryBackend::new());
        store.create_remote(sample_remote("leaf1")).await?;
        assert!(matches!(
            store.create_trusted(sample_trusted("root1")).await,
            Err(Error::BadParameter(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn topology_leaf_cannot_become_a_root() -> TestResult {
        // A cluster that trusts a root (a leaf) may not accept its own leaves — Req 12.3.
        let store = TrustStore::new(MemoryBackend::new());
        store.create_trusted(sample_trusted("root1")).await?;
        assert!(matches!(
            store.create_remote(sample_remote("leaf1")).await,
            Err(Error::BadParameter(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn topology_leaf_attaches_to_at_most_one_root() -> TestResult {
        let store = TrustStore::new(MemoryBackend::new());
        store.create_trusted(sample_trusted("root1")).await?;
        // A second, different root is rejected (Req 12.4)...
        assert!(matches!(
            store.create_trusted(sample_trusted("root2")).await,
            Err(Error::BadParameter(_))
        ));
        // ...but re-establishing the same root is idempotent (existing already-exists behavior).
        assert!(matches!(
            store.create_trusted(sample_trusted("root1")).await,
            Err(Error::AlreadyExists(_))
        ));
        Ok(())
    }

    // --- handshake ------------------------------------------------------------------------------

    fn t0() -> SystemTime {
        SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000)
    }

    #[tokio::test]
    async fn handshake_persists_both_records_and_only_public_cas_cross() -> TestResult {
        // Two independent backends model the two clusters.
        let root = TrustStore::new(MemoryBackend::new());
        let leaf = TrustStore::new(MemoryBackend::new());

        let req = JoinRequest {
            leaf_name: "leaf-east".into(),
            leaf_host_ca_pems: vec!["LEAF-HOST-CA".into()],
        };
        // Root accepts, returning its PUBLIC user + host CAs.
        let accepted = accept_leaf(
            &root,
            req,
            vec!["ROOT-USER-CA".into()],
            vec!["ROOT-HOST-CA".into()],
            t0(),
        )
        .await?;

        // Leaf records the trust with the role map and the returned root CAs.
        let input = TrustedClusterInput {
            name: "root-main".into(),
            root_proxy_addr: "root:443".into(),
            tunnel_addr: "root:443".into(),
            role_map: RoleMap(vec![entry("admin", &["readonly"])]),
        };
        complete_trusted(&leaf, input, accepted, t0()).await?;

        // Root side: a remote cluster with ONLY the leaf host CA (no user CA stored anywhere).
        let rc = required(root.get_remote("leaf-east").await?, "accepted leaf cluster")?;
        assert_eq!(rc.leaf_host_ca_pems, vec!["LEAF-HOST-CA".to_string()]);
        assert!(rc.enabled);

        // Leaf side: a trusted cluster with the root's user + host CAs and the role map.
        let tc = required(
            leaf.get_trusted("root-main").await?,
            "completed trusted root",
        )?;
        assert_eq!(tc.root_user_ca_pems, vec!["ROOT-USER-CA".to_string()]);
        assert_eq!(tc.root_host_ca_pems, vec!["ROOT-HOST-CA".to_string()]);
        assert_eq!(
            map_roles(&tc.role_map, &roles(&["admin"])),
            roles(&["readonly"])
        );

        // The exchanged material is exactly the public PEMs we passed — no private key crossed.
        assert!(!format!("{rc:?}{tc:?}").contains("PRIVATE"));
        Ok(())
    }

    #[tokio::test]
    async fn accept_leaf_duplicate_does_not_persist_twice() -> TestResult {
        let root = TrustStore::new(MemoryBackend::new());
        let req = || JoinRequest {
            leaf_name: "leaf1".into(),
            leaf_host_ca_pems: vec!["CA".into()],
        };
        accept_leaf(&root, req(), vec!["U".into()], vec!["H".into()], t0()).await?;
        assert!(matches!(
            accept_leaf(&root, req(), vec!["U".into()], vec!["H".into()], t0()).await,
            Err(Error::AlreadyExists(_))
        ));
        assert_eq!(root.list_remote().await?.len(), 1);
        Ok(())
    }

    // --- federation tokens ----------------------------------------------------------------------

    #[tokio::test]
    async fn token_mint_then_consume_once() -> TestResult {
        let toks = FederationTokens::new(MemoryBackend::new());
        toks.mint("s3cret-token", None).await?;
        // First consume succeeds...
        toks.consume("s3cret-token", t0()).await?;
        // ...second is rejected (single use).
        assert!(matches!(
            toks.consume("s3cret-token", t0()).await,
            Err(Error::AccessDenied(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn token_unknown_is_access_denied() {
        let toks = FederationTokens::new(MemoryBackend::new());
        assert!(matches!(
            toks.consume("never-minted", t0()).await,
            Err(Error::AccessDenied(_))
        ));
    }

    // --- authorization (role mapping + cluster gate) --------------------------------------------

    use pw_rbac::{LabelSelector, Role, RoleChecker, Rule};

    fn ident(roles: &[&str]) -> Identity {
        Identity {
            username: "u".into(),
            roles: roles.iter().map(|s| s.to_string()).collect(),
            traits: Default::default(),
            mfa_verified: false,
        }
    }

    #[test]
    fn authorize_maps_root_roles_then_runs_leaf_rbac() {
        // Leaf "readonly" grants App Read only.
        let readonly = Role {
            name: "readonly".into(),
            allow: vec![Rule {
                resources: vec![ResourceKind::App],
                actions: vec![Action::Read],
                labels: LabelSelector::default(),
            }],
            deny: vec![],
            session_ttl: None,
            require_mfa: false,
        };
        let checker = RoleChecker::new(vec![readonly]);
        let tc = sample_trusted("root"); // role_map: admin -> readonly

        // Root admin -> mapped to readonly -> App Read allowed.
        assert!(authorize(
            &checker,
            &tc,
            &ident(&["admin"]),
            ResourceKind::App,
            Action::Read,
            &Labels::new()
        )
        .is_ok());
        // App Write denied (readonly has no write).
        assert!(authorize(
            &checker,
            &tc,
            &ident(&["admin"]),
            ResourceKind::App,
            Action::Write,
            &Labels::new()
        )
        .is_err());
        // An unmapped root role yields an empty local set -> deny-by-default.
        assert!(authorize(
            &checker,
            &tc,
            &ident(&["developer"]),
            ResourceKind::App,
            Action::Read,
            &Labels::new()
        )
        .is_err());
    }

    #[test]
    fn cluster_gate_allows_only_with_matching_role() {
        let mut m = std::collections::BTreeMap::new();
        m.insert("cluster".to_string(), "leaf-east".to_string());
        let gate = Role {
            name: "router".into(),
            allow: vec![Rule {
                resources: vec![ResourceKind::Cluster],
                actions: vec![Action::Read],
                labels: LabelSelector(m),
            }],
            deny: vec![],
            session_ttl: None,
            require_mfa: false,
        };
        let checker = RoleChecker::new(vec![gate]);
        assert!(cluster_route_allowed(&checker, &ident(&["router"]), "leaf-east").is_ok());
        // Wrong leaf name -> denied.
        assert!(cluster_route_allowed(&checker, &ident(&["router"]), "leaf-west").is_err());
        // No granting role -> deny by default.
        assert!(cluster_route_allowed(&checker, &ident(&["nobody"]), "leaf-east").is_err());
    }

    #[tokio::test]
    async fn token_expired_is_rejected_and_cleaned() -> TestResult {
        let toks = FederationTokens::new(MemoryBackend::new());
        let exp = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(10);
        toks.mint("expiring", Some(exp)).await?;
        // now (t0 = 1_000_000s) is well past expiry.
        assert!(matches!(
            toks.consume("expiring", t0()).await,
            Err(Error::AccessDenied(_))
        ));
        // The record was cleaned up; a re-mint of the same secret succeeds (no leftover key).
        toks.mint("expiring", None).await?;
        Ok(())
    }
}
