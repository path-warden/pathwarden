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

use pw_audit::{AuditEvent, AuditIntent, AuditReceipt, BackendLog, Log};
use pw_backend::authority::{AdmissionChecks, AuthorityStatus, AuthorityTask, AuthorityWatch};
use pw_backend::{Backend, Batch, Condition, Event, Item, Mutation};
use pw_ca::{CaType, SignedTrustView, TrustView};
use pw_errs::{Error, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::sync::Arc;
use std::time::SystemTime;
use tokio_util::sync::CancellationToken;

/// Leaf-side keyspace: one record per trusted root.
pub const TRUSTED_PREFIX: &str = "/trusted_clusters/";
/// Root-side keyspace: one record per connected leaf.
pub const REMOTE_PREFIX: &str = "/remote_clusters/";
/// Root-side keyspace: single-use trusted-cluster join tokens, keyed by SHA-256 of the secret.
pub const FED_TOKEN_PREFIX: &str = "/federation_tokens/";
const FED_JOIN_PREFIX: &str = "/federation_joins/";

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

/// Parse the operator role-map syntax `remote=local1,local2;remote2=local3`.
///
/// Empty or malformed chunks are errors rather than being discarded. This keeps
/// environment and CLI callers from silently persisting a partial policy.
pub fn parse_role_map(text: &str) -> Result<RoleMap> {
    if text.trim().is_empty() {
        return Ok(RoleMap::default());
    }
    let mut entries = Vec::new();
    for (index, chunk) in text.split(';').enumerate() {
        let (remote, locals) = chunk.split_once('=').ok_or_else(|| {
            Error::bad_parameter(format!("role_map[{index}]: expected remote=local1,local2"))
        })?;
        let remote = remote.trim().to_string();
        let local: Vec<String> = locals
            .split(',')
            .map(str::trim)
            .map(str::to_owned)
            .collect();
        let entry = RoleMapEntry { remote, local };
        validate_role_map_entry(&entry)?;
        entries.push(entry);
    }
    Ok(RoleMap(entries))
}

/// Validate the role-map grammar at the trust publication boundary.
///
/// A remote pattern is either the literal `*` or one RBAC role name. Local names are
/// RBAC role names. Typed API callers must meet the same grammar as CLI and startup input.
pub fn validate_role_map(role_map: &RoleMap) -> Result<()> {
    for entry in &role_map.0 {
        validate_role_map_entry(entry)?;
    }
    Ok(())
}

fn validate_role_map_entry(entry: &RoleMapEntry) -> Result<()> {
    if entry.remote != "*" {
        validate_role_name(&entry.remote, "remote role pattern")?;
    }
    if entry.local.is_empty() {
        return Err(Error::bad_parameter(
            "role-map entry must map to at least one local role",
        ));
    }
    for local in &entry.local {
        validate_role_name(local, "local role")?;
    }
    Ok(())
}

fn validate_role_name(name: &str, kind: &str) -> Result<()> {
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(Error::bad_parameter(format!(
            "role_map: invalid {kind} (expected [A-Za-z0-9_-]+; only a remote role may be literal *)"
        )));
    }
    Ok(())
}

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
    pub name: String,
    pub root_proxy_addr: String,
    pub tunnel_addr: String,
    pub enabled: bool,
    pub role_map: RoleMap,
    /// Signed, finite live trust view; never treated as an indefinite root bundle.
    pub root_trust: SignedTrustView,
    /// Independently enrolled recovery CA pin.
    pub root_recovery_ca_pem: String,
    pub created_at: SystemTime,
}

/// Root-side record: a leaf cluster connected to this root.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RemoteCluster {
    pub name: String,
    pub leaf_trust: SignedTrustView,
    pub leaf_recovery_ca_pem: String,
    pub enabled: bool,
    pub created_at: SystemTime,
}

impl TrustedCluster {
    /// Verify the enrolled recovery signature and finite scope of the current root view.
    pub fn live_trust(&self, now: SystemTime) -> Result<TrustView> {
        self.root_trust
            .clone()
            .verify(&self.root_recovery_ca_pem, &self.name, CaType::Tls, now)
    }
}

impl RemoteCluster {
    /// Verify the enrolled recovery signature and finite scope of the current leaf view.
    pub fn live_trust(&self, now: SystemTime) -> Result<TrustView> {
        self.leaf_trust
            .clone()
            .verify(&self.leaf_recovery_ca_pem, &self.name, CaType::Tls, now)
    }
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
    authority_status: AuthorityStatus,
    authority_monitor: AuthorityTask,
}

fn validate_remote_authority(item: &Item) -> Result<()> {
    let remote: RemoteCluster = serde_json::from_slice(&item.value)
        .map_err(|error| Error::bad_parameter(format!("remote cluster decode: {error}")))?;
    validate_cluster_name(&remote.name)?;
    if item.key != remote_key(&remote.name) {
        return Err(Error::bad_parameter("remote cluster key/name mismatch"));
    }
    Ok(())
}

impl TrustStore {
    pub fn new(backend: Arc<dyn Backend>) -> Self {
        let authority_status = AuthorityStatus::default();
        let monitor_backend = backend.clone();
        let monitor_status = authority_status.clone();
        let authority_monitor = AuthorityTask::spawn(
            "trust authority monitor",
            move |cancel| async move {
                loop {
                    let result: Result<()> = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => return Ok(()),
                        result = async {
                            let (mut watch, snapshot) = AuthorityWatch::open(
                                monitor_backend.clone(), REMOTE_PREFIX, monitor_status.clone(), Vec::new(),
                            ).await?;
                            for item in &snapshot.items {
                                validate_remote_authority(item)?;
                            }
                            watch.applied()?;
                            loop {
                                let change = watch.next().await?;
                                if let Event::Put(item) = change.event {
                                    validate_remote_authority(&item)?;
                                }
                                watch.applied()?;
                            }
                        } => result,
                    };
                    match result {
                        Err(Error::Unavailable(_)) | Err(Error::HistoryUnavailable(_)) => {
                            tokio::select! {
                                biased;
                                _ = cancel.cancelled() => return Ok(()),
                                _ = tokio::time::sleep(std::time::Duration::from_millis(100)) => {}
                            }
                        }
                        Err(error) => return Err(error),
                        Ok(()) => return Err(Error::internal("trust authority monitor returned")),
                    }
                }
            },
        );
        TrustStore {
            backend,
            authority_status,
            authority_monitor,
        }
    }

    pub async fn supervise(&self, shutdown: CancellationToken) -> Result<()> {
        self.authority_monitor.supervise(shutdown).await
    }

    pub fn cache_state(&self) -> pw_backend::authority::CacheState {
        self.authority_status.state()
    }

    async fn ensure_authority_monitor(&self) -> Result<()> {
        self.authority_status.wait_ready().await.map(|_| ())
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

    /// Persist a new trusted-cluster record as one durable audited conditional publication. Fails
    /// if one already exists for the root name, so an establish never silently clobbers an existing
    /// trust (Requirement 2.6).
    pub async fn create_trusted(
        &self,
        tc: TrustedCluster,
        audit: Arc<dyn Log>,
        intent: AuditIntent,
    ) -> Result<AuditReceipt> {
        validate_cluster_name(&tc.name)?;
        validate_role_map(&tc.role_map)?;
        if !audit.is_bound_to(self.backend.as_ref()) {
            return Err(Error::bad_parameter(
                "audit log is not bound to trust backend",
            ));
        }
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
        let key = trusted_key(&tc.name);
        let value = serde_json::to_vec(&tc)
            .map_err(|e| Error::internal(format!("federation encode: {e}")))?;
        let operation_id = intent.event.operation_id.clone();
        let mut checks = intent.checks.clone();
        checks.push(Condition::Absent { key: key.clone() });
        audit
            .commit(
                intent,
                Batch {
                    operation_id,
                    checks,
                    writes: vec![Mutation::Put(Item::new(key, value))],
                },
            )
            .await
            .map_err(|e| match e {
                Error::AlreadyExists(_) => {
                    Error::already_exists(format!("trusted cluster '{}' already exists", tc.name))
                }
                other => other,
            })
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

    pub async fn delete_trusted_audited(
        &self,
        name: &str,
        audit: Arc<dyn Log>,
        intent: AuditIntent,
    ) -> Result<AuditReceipt> {
        let key = trusted_key(name);
        let current = self.backend.get(&key).await?;
        let release = intent.release_ref();
        let batch = Batch {
            operation_id: intent.event.operation_id.clone(),
            checks: vec![pw_backend::Condition::Revision {
                key: key.clone(),
                revision: current.revision.clone(),
            }],
            writes: vec![Mutation::Delete {
                key,
                expected_revision: Some(current.revision),
            }],
        };
        audit.stage(intent, batch).await?;
        audit.accept(&release).await
    }

    pub async fn delete_trusted(&self, name: &str) -> Result<()> {
        self.backend.delete(&trusted_key(name)).await
    }

    /// Install an authenticated trust view by exact replacement. Active roots are never merged.
    pub async fn install_root_view(&self, name: &str, view: SignedTrustView) -> Result<bool> {
        validate_cluster_name(name)?;
        let key = trusted_key(name);
        let current = self
            .backend
            .get(&key)
            .await
            .map_err(|_| Error::not_found(format!("trusted cluster '{name}' not found")))?;
        let mut tc: TrustedCluster = serde_json::from_slice(&current.value)
            .map_err(|e| Error::internal(format!("federation decode: {e}")))?;
        let candidate = view.clone().verify(
            &tc.root_recovery_ca_pem,
            name,
            CaType::Tls,
            SystemTime::now(),
        )?;
        let previous = &tc.root_trust;
        previous.check_replacement(candidate.as_signed())?;
        if tc.root_trust == view {
            return Ok(false);
        }
        tc.root_trust = view.clone();
        let value = serde_json::to_vec(&tc)
            .map_err(|e| Error::internal(format!("federation encode: {e}")))?;
        // One rotation produces multiple finite renewals and phase publications.
        let publication = ring::digest::digest(&ring::digest::SHA256, &value);
        let operation_id = format!(
            "federation-trust-view:{name}:{}:{}",
            view.operation_id,
            hex::encode(publication.as_ref()),
        );
        let audit = BackendLog::new(self.backend.clone());
        let event = AuditEvent::new("federation.trust_view_replaced")
            .for_operation(&operation_id, "commit");
        audit
            .commit(
                AuditIntent::new(
                    event,
                    vec![Condition::Revision {
                        key: key.clone(),
                        revision: current.revision.clone(),
                    }],
                    None,
                ),
                Batch {
                    operation_id,
                    checks: vec![Condition::Revision {
                        key: key.clone(),
                        revision: current.revision,
                    }],
                    writes: vec![Mutation::Put(Item::new(key, value))],
                },
            )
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

    /// Return the currently enabled remote grant and predicates that keep it authoritative until
    /// the caller's conditional credential publication commits.
    pub async fn remote_authority(&self, name: &str) -> Result<(RemoteCluster, AdmissionChecks)> {
        validate_cluster_name(name)?;
        self.ensure_authority_monitor().await?;
        let key = remote_key(name);
        let item = self.backend.get(&key).await.map_err(|error| match error {
            Error::NotFound(_) => {
                Error::access_denied(format!("remote cluster '{name}' is not authorized"))
            }
            other => other,
        })?;
        let remote: RemoteCluster = serde_json::from_slice(&item.value)
            .map_err(|e| Error::internal(format!("federation decode: {e}")))?;
        validate_cluster_name(&remote.name)?;
        if remote.name != name {
            return Err(Error::internal(
                "remote cluster record name does not match its key",
            ));
        }
        if !remote.enabled {
            return Err(Error::access_denied(format!(
                "remote cluster '{name}' is disabled"
            )));
        }
        let lease = self.authority_status.lease()?;
        Ok((
            remote,
            AdmissionChecks::new(
                vec![Condition::Revision {
                    key,
                    revision: item.revision,
                }],
                lease,
            ),
        ))
    }
    /// Install a leaf's signed trust view by replacement, rejecting rollback and same-generation
    /// cutoff extension. The caller supplies authenticated peer/authority predicates; the record
    /// revision is added here so publication cannot race revocation or another refresh.
    pub async fn install_leaf_view(
        &self,
        name: &str,
        view: SignedTrustView,
        mut checks: Vec<Condition>,
    ) -> Result<bool> {
        validate_cluster_name(name)?;
        let key = remote_key(name);
        let current = self
            .backend
            .get(&key)
            .await
            .map_err(|_| Error::not_found(format!("remote cluster '{name}' not found")))?;
        let mut rc: RemoteCluster = serde_json::from_slice(&current.value)
            .map_err(|e| Error::internal(format!("federation decode: {e}")))?;
        let candidate = view.clone().verify(
            &rc.leaf_recovery_ca_pem,
            name,
            CaType::Tls,
            SystemTime::now(),
        )?;
        let previous = &rc.leaf_trust;
        previous.check_replacement(candidate.as_signed())?;
        if rc.leaf_trust == view {
            return Ok(false);
        }
        rc.leaf_trust = view.clone();
        let value = serde_json::to_vec(&rc)
            .map_err(|e| Error::internal(format!("federation encode: {e}")))?;
        checks.push(Condition::Revision {
            key: key.clone(),
            revision: current.revision,
        });
        let publication = ring::digest::digest(&ring::digest::SHA256, &value);
        let operation_id = format!(
            "federation-leaf-trust-refresh:{name}:{}:{}",
            view.operation_id,
            hex::encode(publication.as_ref()),
        );
        let audit = BackendLog::new(self.backend.clone());
        let event = AuditEvent::new("federation.trust_view_replaced")
            .for_operation(&operation_id, "commit");
        audit
            .commit(
                AuditIntent::new(event, checks.clone(), None),
                Batch {
                    operation_id,
                    checks,
                    writes: vec![Mutation::Put(Item::new(key, value))],
                },
            )
            .await?;
        Ok(true)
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
    pub async fn delete_remote_audited(
        &self,
        name: &str,
        audit: Arc<dyn Log>,
        intent: AuditIntent,
    ) -> Result<AuditReceipt> {
        let key = remote_key(name);
        let current = self.backend.get(&key).await?;
        let release = intent.release_ref();
        let batch = Batch {
            operation_id: intent.event.operation_id.clone(),
            checks: vec![pw_backend::Condition::Revision {
                key: key.clone(),
                revision: current.revision.clone(),
            }],
            writes: vec![Mutation::Delete {
                key,
                expected_revision: Some(current.revision),
            }],
        };
        // Revocation is safety-critical: stage the deletion first, then accept the
        // audit evidence. If acceptance fails, the remote record remains deleted.
        audit.stage(intent, batch).await?;
        audit.accept(&release).await
    }
}

/// Common scope validation for issuance and both routing boundaries.
pub fn validate_application_route(
    root_cluster: &str,
    destination: &str,
    route: &pw_identity::RouteToApp,
) -> Result<()> {
    validate_cluster_name(root_cluster)?;
    validate_cluster_name(destination)?;
    if root_cluster == destination
        || route.cluster != destination
        || route.name.is_empty()
        || route.name.starts_with("pathway/")
        || route.name.chars().any(char::is_control)
        || route.session_id.is_empty()
    {
        return Err(Error::access_denied(
            "application route does not describe a supported leaf resource",
        ));
    }
    Ok(())
}

/// Validate the only supported cross-cluster resource scope. ALPN is checked separately at both
/// forwarding boundaries; a route must never turn an unsupported protocol into an app request.
pub fn application_destination(
    certificate: &pw_identity::CertIdentity,
) -> Result<&pw_identity::RouteToApp> {
    let destination = certificate
        .route_to_cluster
        .as_deref()
        .ok_or_else(|| Error::access_denied("cross-cluster destination required"))?;
    let route = certificate
        .route_to_app
        .as_ref()
        .ok_or_else(|| Error::access_denied("cross-cluster application required"))?;
    validate_application_route(&certificate.cluster, destination, route)?;
    if certificate.identity.username.is_empty()
        || certificate.identity.roles.is_empty()
        || certificate.route_to_database.is_some()
        || certificate.renewable
        || certificate.bot_name.is_some()
        || certificate.bot_instance.is_some()
        || certificate.generation.is_some()
    {
        return Err(Error::access_denied(
            "certificate does not describe a scoped cross-cluster application user",
        ));
    }
    Ok(route)
}

/// Verify the root proof against current trust and produce leaf-local policy input.
///
/// The result is decoded policy data, NOT a credential or authenticated local context. The caller
/// must fence the trust revision, authorize the exact local target, enforce local locks and limits,
/// and obtain a destination-signed certificate before forwarding anything.
pub fn leaf_policy_identity(
    trusted: &TrustedCluster,
    root: &pw_identity::AuthContext,
    leaf_cluster: &str,
) -> Result<pw_identity::CertIdentity> {
    validate_cluster_name(leaf_cluster)?;
    if !trusted.enabled {
        return Err(Error::access_denied("root trust is disabled"));
    }
    let view = trusted.live_trust(SystemTime::now())?;
    root.verify_issuer(view.public_keys())?;
    let certificate = root
        .certificate()
        .ok_or_else(|| Error::unauthenticated("verified root user certificate required"))?;
    let route = application_destination(certificate)?;
    if certificate.cluster != trusted.name || route.cluster != leaf_cluster {
        return Err(Error::access_denied(
            "root issuer or application destination does not match this trust boundary",
        ));
    }
    let local_roles = map_roles(&trusted.role_map, &certificate.identity.roles);
    if local_roles.is_empty() {
        return Err(Error::access_denied(
            "no leaf-local roles mapped from the root user's roles",
        ));
    }
    let mut local = certificate.clone();
    local.identity.roles = local_roles;
    local.cluster = leaf_cluster.to_owned();
    local.route_to_cluster = None;
    local.pinned_ip = None;
    // Root account generations are foreign authority, never predicates in the leaf's backend.
    local.subject_authority.clear();
    local.not_after = root
        .expires_at()
        .min(root.source_expires_at())
        .min(view.valid_until());
    Ok(local)
}

// --- authorization (leaf role mapping + root cluster gate) ------------------------------------

use pw_identity::Identity;
use pw_rbac::{Action, Checker, Labels, ResourceKind};

/// Root-side gate (Requirement 8): may this root user route to leaf `cluster_name` at all? Checks
/// `ResourceKind::Cluster` with a `cluster: <name>` label against the user's root roles. This is an
/// independent, additional gate to the leaf's own role map + RBAC.
pub async fn cluster_route_allowed(
    checker: &dyn Checker,
    root_identity: &Identity,
    cluster_name: &str,
) -> Result<AdmissionChecks> {
    let mut labels = Labels::new();
    labels.insert("cluster".to_string(), cluster_name.to_string());
    checker
        .check_access(root_identity, ResourceKind::Cluster, Action::Read, &labels)
        .await
}

// --- handshake (leaf joins root, public CAs exchanged) ----------------------------------------

/// The leaf's request to a root during join, carrying finite signed TLS trust and its independent
/// recovery anchor. User CAs are never exchanged.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct JoinRequest {
    pub leaf_name: String,
    pub leaf_trust: SignedTrustView,
    pub leaf_recovery_ca_pem: String,
}
/// Inputs and root authority for accepting a leaf join.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinAcceptanceRequest {
    pub request: JoinRequest,
    pub root_trust: SignedTrustView,
    pub root_recovery_ca_pem: String,
}


/// What the root returns to the leaf on a successful join.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct JoinAccepted {
    pub root_trust: SignedTrustView,
    pub root_recovery_ca_pem: String,
}

/// Leaf-side inputs for the trusted-cluster record, known before the handshake completes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedClusterInput {
    pub name: String,
    pub root_proxy_addr: String,
    pub tunnel_addr: String,
    pub role_map: RoleMap,
    pub root_recovery_ca_pem: String,
}

/// Leaf side of the handshake: persist the [`TrustedCluster`] record from the local inputs plus the
/// accepted root trust view. Exact retries require the original accepted receipt and unchanged trust.
pub async fn complete_trusted(
    store: &TrustStore,
    input: TrustedClusterInput,
    accepted: JoinAccepted,
    now: SystemTime,
    audit: Arc<dyn Log>,
    intent: AuditIntent,
) -> Result<AuditReceipt> {
    if !audit.is_bound_to(store.backend.as_ref()) {
        return Err(Error::bad_parameter(
            "audit log is not bound to trust backend",
        ));
    }
    if input.root_recovery_ca_pem != accepted.root_recovery_ca_pem {
        return Err(Error::access_denied(
            "configured root recovery anchor differs from accepted enrollment anchor",
        ));
    }
    accepted.root_trust.clone().verify(
        &accepted.root_recovery_ca_pem,
        &input.name,
        CaType::Tls,
        now,
    )?;
    let key = trusted_key(&input.name);
    match store.backend.get(&key).await {
        Ok(item) => {
            let existing: TrustedCluster = serde_json::from_slice(&item.value)
                .map_err(|_| Error::internal("invalid stored federation trust"))?;
            if !existing.enabled
                || existing.name != input.name
                || existing.root_proxy_addr != input.root_proxy_addr
                || existing.tunnel_addr != input.tunnel_addr
                || existing.role_map != input.role_map
                || existing.root_trust != accepted.root_trust
                || existing.root_recovery_ca_pem != accepted.root_recovery_ca_pem
            {
                return Err(Error::already_exists(
                    "different federation trust already exists",
                ));
            }
            let receipt = audit.check_release(&intent.release_ref()).await?;
            if receipt.committed_revision != item.revision {
                return Err(Error::access_denied("federation trust release changed"));
            }
            let mut checks = intent.checks;
            checks.push(Condition::Revision {
                key,
                revision: item.revision,
            });
            store.backend.watermark(&checks).await?;
            return Ok(receipt);
        }
        Err(Error::NotFound(_)) => {}
        Err(error) => return Err(error),
    }
    store
        .create_trusted(
            TrustedCluster {
                name: input.name,
                root_proxy_addr: input.root_proxy_addr,
                tunnel_addr: input.tunnel_addr,
                enabled: true,
                role_map: input.role_map,
                root_trust: accepted.root_trust,
                root_recovery_ca_pem: accepted.root_recovery_ca_pem,
                created_at: now,
            },
            audit,
            intent,
        )
        .await
}

// --- single-use trusted-cluster join tokens (root side) ---------------------------------------

#[derive(Serialize, Deserialize)]
struct FedTokenRecord {
    /// Unix seconds; `None` means no expiry.
    #[serde(default)]
    expires_at: Option<u64>,
    #[serde(default)]
    audit_operation_id: Option<String>,
    #[serde(default)]
    audit_phase: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct FederationJoinReceipt {
    request: JoinRequest,
    accepted: JoinAccepted,
    source: pw_audit::ReleaseRef,
    source_revision: String,
    expires: Option<SystemTime>,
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

    /// Atomically publish a federation token and its accepted audit outcome.
    pub async fn mint_audited(
        &self,
        plaintext: &str,
        expires_at: Option<SystemTime>,
        audit: Arc<dyn Log>,
        mut intent: AuditIntent,
    ) -> Result<AuditReceipt> {
        if !audit.is_bound_to(self.backend.as_ref()) {
            return Err(Error::bad_parameter(
                "audit log is not bound to federation token backend",
            ));
        }
        let key = fed_token_key(plaintext);
        match self.backend.get(&key).await {
            Ok(_) => return Err(Error::already_exists("federation token already exists")),
            Err(Error::NotFound(_)) => {}
            Err(error) => return Err(error),
        }
        let expires_at = match (intent.expires, expires_at) {
            (Some(intent_expiry), Some(token_expiry)) => Some(intent_expiry.min(token_expiry)),
            (Some(intent_expiry), None) => Some(intent_expiry),
            (None, token_expiry) => token_expiry,
        };
        let record = FedTokenRecord {
            expires_at: expires_at.map(unix_secs),
            audit_operation_id: Some(intent.event.operation_id.clone()),
            audit_phase: Some(intent.event.phase.clone()),
        };
        let value = serde_json::to_vec(&record)
            .map_err(|e| Error::internal(format!("federation token encode: {e}")))?;
        // The row TTL and release guard must share the same absolute expiry.
        intent.expires = expires_at;
        let batch = Batch {
            operation_id: intent.event.operation_id.clone(),
            checks: vec![
                Condition::Absent { key: key.clone() },
                Condition::Absent {
                    key: format!("{FED_JOIN_PREFIX}{}", &key[FED_TOKEN_PREFIX.len()..]),
                },
            ],
            writes: vec![Mutation::Put(Item {
                key: key.clone(),
                value,
                revision: String::new(),
                expires: expires_at,
            })],
        };
        let receipt = audit.commit(intent, batch).await?;
        let item = self.backend.get(&key).await?;
        if item.revision != receipt.committed_revision {
            return Err(Error::internal(
                "federation token revision differs from audit receipt",
            ));
        }
        Ok(receipt)
    }
    #[cfg(test)]
    async fn mint_audited_fixture(
        &self,
        plaintext: &str,
        expires_at: Option<SystemTime>,
    ) -> Result<()> {
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(self.backend.clone()));
        let event =
            AuditEvent::new("test.token").for_operation(format!("test-{}", plaintext), "commit");
        self.mint_audited(
            plaintext,
            expires_at,
            audit,
            AuditIntent::new(event, Vec::new(), None),
        )
        .await?;
        Ok(())
    }
    /// for an unknown, expired, or already-used token without revealing which (Requirement 1.5).
    pub async fn consume(&self, plaintext: &str, now: SystemTime) -> Result<()> {
        let key = fed_token_key(plaintext);
        let item = match self.backend.get(&key).await {
            Ok(item) => item,
            Err(_) => return Err(Error::access_denied("invalid join token")),
        };
        let record: FedTokenRecord = serde_json::from_slice(&item.value)
            .map_err(|e| Error::internal(format!("federation token decode: {e}")))?;
        let operation_id = record
            .audit_operation_id
            .as_deref()
            .ok_or_else(|| Error::access_denied("invalid join token"))?;
        let phase = record
            .audit_phase
            .as_deref()
            .ok_or_else(|| Error::access_denied("invalid join token"))?;
        if record.expires_at != item.expires.map(unix_secs) {
            return Err(Error::access_denied("invalid join token"));
        }
        if item.expires.is_some_and(|expiry| now >= expiry) {
            return Err(Error::access_denied("invalid join token"));
        }
        let audit_receipt = BackendLog::new(self.backend.clone())
            .check_release(&pw_audit::ReleaseRef {
                operation_id: operation_id.into(),
                phase: phase.into(),
            })
            .await?;
        if audit_receipt.committed_revision != item.revision {
            return Err(Error::access_denied("invalid join token"));
        }
        // The inspected revision and expiry are both predicates at the deletion commit point.
        let deletion = Batch {
            operation_id: format!("federation-token-consume:{}", item.revision),
            checks: vec![Condition::Revision {
                key: key.clone(),
                revision: item.revision.clone(),
            }],
            writes: vec![Mutation::Delete {
                key,
                expected_revision: Some(item.revision),
            }],
        };
        self.backend
            .conditional_batch(deletion)
            .await
            .map(|_| ())
            .map_err(|_| Error::access_denied("invalid join token"))?;
        Ok(())
    }

    /// Consume a join token and publish the root-side remote trust in one audited conditional
    /// batch. The token revision and remote absence are both predicates of the actual publication.
    pub async fn consume_and_accept_leaf(
        &self,
        store: &TrustStore,
        plaintext: &str,
        acceptance: JoinAcceptanceRequest,
        now: SystemTime,
        audit: Arc<dyn Log>,
    ) -> Result<JoinAccepted> {
        let JoinAcceptanceRequest {
            request: req,
            root_trust,
            root_recovery_ca_pem,
        } = acceptance;
        if !audit.is_bound_to(self.backend.as_ref()) || !audit.is_bound_to(store.backend.as_ref()) {
            return Err(Error::bad_parameter(
                "audit log is not bound to federation backend",
            ));
        }
        validate_cluster_name(&req.leaf_name)?;
        req.leaf_trust.clone().verify(
            &req.leaf_recovery_ca_pem,
            &req.leaf_name,
            CaType::Tls,
            now,
        )?;
        root_trust
            .clone()
            .verify(&root_recovery_ca_pem, &root_trust.cluster, CaType::Tls, now)?;
        let token_key = fed_token_key(plaintext);
        let join_key = format!("{FED_JOIN_PREFIX}{}", &token_key[FED_TOKEN_PREFIX.len()..]);
        let operation_id = format!("federation-join:{}", &token_key[FED_TOKEN_PREFIX.len()..]);
        match self.backend.get(&join_key).await {
            Ok(item) => {
                let committed: FederationJoinReceipt = serde_json::from_slice(&item.value)
                    .map_err(|_| Error::internal("invalid federation join receipt"))?;
                if committed.request != req
                    || committed.expires.is_some_and(|expiry| now >= expiry)
                    || committed.accepted.root_trust != root_trust
                    || committed.accepted.root_recovery_ca_pem != root_recovery_ca_pem
                {
                    return Err(Error::access_denied(
                        "federation join scope or authority changed",
                    ));
                }
                let source = audit.check_release(&committed.source).await?;
                let release = audit
                    .check_release(&pw_audit::ReleaseRef {
                        operation_id,
                        phase: "commit".into(),
                    })
                    .await?;
                if source.committed_revision != committed.source_revision
                    || release.committed_revision != item.revision
                {
                    return Err(Error::access_denied("federation join release changed"));
                }
                self.backend
                    .watermark(&[
                        Condition::Revision {
                            key: join_key,
                            revision: item.revision.clone(),
                        },
                        Condition::Revision {
                            key: remote_key(&req.leaf_name),
                            revision: item.revision,
                        },
                    ])
                    .await?;
                return Ok(committed.accepted);
            }
            Err(Error::NotFound(_)) => {}
            Err(error) => return Err(error),
        }
        let item = self
            .backend
            .get(&token_key)
            .await
            .map_err(|_| Error::access_denied("invalid join token"))?;
        let record: FedTokenRecord = serde_json::from_slice(&item.value)
            .map_err(|e| Error::internal(format!("federation token decode: {e}")))?;
        let source_operation_id = record
            .audit_operation_id
            .as_deref()
            .ok_or_else(|| Error::access_denied("invalid join token"))?;
        let phase = record
            .audit_phase
            .as_deref()
            .ok_or_else(|| Error::access_denied("invalid join token"))?;
        if record.expires_at != item.expires.map(unix_secs)
            || item.expires.is_some_and(|expiry| now >= expiry)
        {
            return Err(Error::access_denied("invalid join token"));
        }
        let release = audit
            .check_release(&pw_audit::ReleaseRef {
                operation_id: source_operation_id.to_string(),
                phase: phase.to_string(),
            })
            .await?;
        if release.committed_revision != item.revision {
            return Err(Error::access_denied("invalid join token"));
        }
        if !store.list_trusted().await?.is_empty() {
            return Err(Error::bad_parameter(
                "this cluster is a leaf (it trusts a root); a leaf cannot accept its own leaves",
            ));
        }
        let remote_key = remote_key(&req.leaf_name);
        let remote = RemoteCluster {
            name: req.leaf_name.clone(),
            leaf_trust: req.leaf_trust.clone(),
            leaf_recovery_ca_pem: req.leaf_recovery_ca_pem.clone(),
            enabled: true,
            created_at: now,
        };
        let value = serde_json::to_vec(&remote)
            .map_err(|e| Error::internal(format!("federation encode: {e}")))?;
        let committed = FederationJoinReceipt {
            request: req,
            accepted: JoinAccepted {
                root_trust,
                root_recovery_ca_pem,
            },
            source: pw_audit::ReleaseRef {
                operation_id: source_operation_id.to_string(),
                phase: phase.to_string(),
            },
            source_revision: item.revision.clone(),
            expires: item.expires,
        };
        let receipt_value = serde_json::to_vec(&committed)
            .map_err(|_| Error::internal("federation join receipt encode"))?;
        let conditions = vec![
            Condition::Revision {
                key: token_key.clone(),
                revision: item.revision.clone(),
            },
            Condition::Absent {
                key: remote_key.clone(),
            },
            Condition::Absent {
                key: join_key.clone(),
            },
        ];
        let event = AuditEvent::new("federation.joined").for_operation(&operation_id, "commit");
        audit
            .commit(
                AuditIntent::new(event, conditions.clone(), None),
                Batch {
                    operation_id,
                    checks: conditions,
                    writes: vec![
                        Mutation::Delete {
                            key: token_key,
                            expected_revision: Some(item.revision),
                        },
                        Mutation::Put(Item::new(remote_key, value)),
                        Mutation::Put(Item::new(join_key, receipt_value)),
                    ],
                },
            )
            .await?;
        Ok(committed.accepted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_backend::MemoryBackend;
    use pw_ca::{CertAuthority, Encryptor};
    use pw_test_support::{required, TestResult};
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct FailingAcceptLog {
        inner: BackendLog,
    }

    #[async_trait::async_trait]
    impl Log for FailingAcceptLog {
        async fn emit(&self, event: AuditEvent) -> Result<AuditReceipt> {
            self.inner.emit(event).await
        }
        async fn stage(
            &self,
            intent: AuditIntent,
            batch: Batch,
        ) -> Result<pw_backend::BatchReceipt> {
            self.inner.stage(intent, batch).await
        }
        async fn accept(&self, _release: &pw_audit::ReleaseRef) -> Result<AuditReceipt> {
            Err(Error::unavailable("audit acceptance unavailable"))
        }
        async fn commit(&self, intent: AuditIntent, batch: Batch) -> Result<AuditReceipt> {
            self.inner.commit(intent, batch).await
        }
        async fn check_release(&self, release: &pw_audit::ReleaseRef) -> Result<AuditReceipt> {
            self.inner.check_release(release).await
        }
        fn is_bound_to(&self, backend: &dyn Backend) -> bool {
            self.inner.is_bound_to(backend)
        }
        async fn search(&self, kind: Option<String>, limit: usize) -> Result<Vec<AuditEvent>> {
            self.inner.search(kind, limit).await
        }
    }

    fn entry(remote: &str, local: &[&str]) -> RoleMapEntry {
        RoleMapEntry {
            remote: remote.into(),
            local: local.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn roles(rs: &[&str]) -> Vec<String> {
        rs.iter().map(|s| s.to_string()).collect()
    }

    static FIXTURE_OP: AtomicUsize = AtomicUsize::new(0);

    fn fixture_audit(store: &TrustStore) -> Arc<dyn Log> {
        Arc::new(BackendLog::new(store.backend.clone()))
    }

    fn fixture_intent() -> AuditIntent {
        let id = format!("test-trust-{}", FIXTURE_OP.fetch_add(1, Ordering::Relaxed));
        AuditIntent::new(
            AuditEvent::new("test.federation.trusted").for_operation(&id, "commit"),
            Vec::new(),
            None,
        )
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

    async fn sample_authority(name: &str) -> TestResult<CertAuthority> {
        let backend = MemoryBackend::new();
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
        Ok(CertAuthority::load_or_init(
            name,
            Encryptor::from_master(name.as_bytes())?,
            backend,
            audit,
        )
        .await?)
    }

    async fn sample_trusted(name: &str) -> TestResult<TrustedCluster> {
        let ca = sample_authority(name).await?;
        Ok(TrustedCluster {
            name: name.into(),
            root_proxy_addr: "root.example.com:443".into(),
            tunnel_addr: "root.example.com:443".into(),
            enabled: true,
            role_map: RoleMap(vec![entry("admin", &["readonly"])]),
            root_trust: ca.trust_view(CaType::Tls).await?.into_signed(),
            root_recovery_ca_pem: ca.recovery_anchor().await?,
            created_at: SystemTime::now(),
        })
    }

    async fn sample_remote(name: &str) -> TestResult<RemoteCluster> {
        let ca = sample_authority(name).await?;
        Ok(RemoteCluster {
            name: name.into(),
            leaf_trust: ca.trust_view(CaType::Tls).await?.into_signed(),
            leaf_recovery_ca_pem: ca.recovery_anchor().await?,
            enabled: true,
            created_at: SystemTime::now(),
        })
    }

    #[tokio::test]
    async fn trusted_create_get_list_roundtrip() -> TestResult {
        let store = TrustStore::new(MemoryBackend::new());
        store
            .create_trusted(
                sample_trusted("root1").await?,
                fixture_audit(&store),
                fixture_intent(),
            )
            .await?;
        let got = required(store.get_trusted("root1").await?, "created trusted cluster")?;
        assert_eq!(got.name, "root1");
        assert_eq!(got.root_trust.cluster, "root1");
        got.live_trust(SystemTime::now())?;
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
        store
            .create_trusted(
                sample_trusted("root1").await?,
                fixture_audit(&store),
                fixture_intent(),
            )
            .await?;
        assert!(matches!(
            store
                .create_trusted(
                    sample_trusted("root1").await?,
                    fixture_audit(&store),
                    fixture_intent()
                )
                .await,
            Err(Error::AlreadyExists(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn trusted_enable_disable_via_cas() -> TestResult {
        let store = TrustStore::new(MemoryBackend::new());
        store
            .create_trusted(
                sample_trusted("root1").await?,
                fixture_audit(&store),
                fixture_intent(),
            )
            .await?;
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
    async fn trusted_delete_removes() -> TestResult {
        let store = TrustStore::new(MemoryBackend::new());
        store
            .create_trusted(
                sample_trusted("root1").await?,
                fixture_audit(&store),
                fixture_intent(),
            )
            .await?;
        store.delete_trusted("root1").await?;
        assert!(store.get_trusted("root1").await?.is_none());
        Ok(())
    }
    #[tokio::test]
    async fn trusted_delete_is_not_rolled_back_when_audit_accept_fails() -> TestResult {
        let backend = MemoryBackend::new();
        let store = TrustStore::new(backend.clone());
        store
            .create_trusted(
                sample_trusted("root1").await?,
                fixture_audit(&store),
                fixture_intent(),
            )
            .await?;
        let audit: Arc<dyn Log> = Arc::new(FailingAcceptLog {
            inner: BackendLog::new(backend),
        });
        let event =
            AuditEvent::new("federation.trusted_deleted").for_operation("delete-root1", "commit");
        assert!(store
            .delete_trusted_audited("root1", audit, AuditIntent::new(event, Vec::new(), None))
            .await
            .is_err());
        assert!(store.get_trusted("root1").await?.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn invalid_cluster_name_rejected_with_no_write() -> TestResult {
        let store = TrustStore::new(MemoryBackend::new());
        let mut bad = sample_trusted("fixture").await?;
        bad.name = "../etc".into();
        assert!(matches!(
            store
                .create_trusted(bad, fixture_audit(&store), fixture_intent())
                .await,
            Err(Error::BadParameter(_))
        ));
        assert!(store.list_trusted().await?.is_empty());
        // Empty name too.
        let mut empty = sample_trusted("x").await?;
        empty.name = "".into();
        assert!(matches!(
            store
                .create_trusted(empty, fixture_audit(&store), fixture_intent())
                .await,
            Err(Error::BadParameter(_))
        ));
        assert!(matches!(
            store
                .create_remote(RemoteCluster {
                    name: "".into(),
                    ..sample_remote("x").await?
                })
                .await,
            Err(Error::BadParameter(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn remote_create_get_list_enable_delete() -> TestResult {
        let backend = MemoryBackend::new();
        let store = TrustStore::new(backend.clone());
        let remote = sample_remote("leaf1").await?;
        store.create_remote(remote).await?;
        let got = required(store.get_remote("leaf1").await?, "created remote cluster")?;
        assert_eq!(got.name, "leaf1");
        assert_eq!(got.leaf_trust.cluster, "leaf1");
        got.live_trust(SystemTime::now())?;
        assert!(matches!(
            store.create_remote(sample_remote("leaf1").await?).await,
            Err(Error::AlreadyExists(_))
        ));
        store.set_remote_enabled("leaf1", false).await?;
        assert!(!required(store.get_remote("leaf1").await?, "disabled remote cluster")?.enabled);
        assert_eq!(store.list_remote().await?.len(), 1);
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend));
        let event =
            AuditEvent::new("federation.remote_deleted").for_operation("delete-leaf1", "commit");
        store
            .delete_remote_audited("leaf1", audit, AuditIntent::new(event, Vec::new(), None))
            .await?;
        assert!(store.get_remote("leaf1").await?.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn remote_authority_rejects_missing_disabled_and_stale_grants() -> TestResult {
        let backend = MemoryBackend::new();
        let store = TrustStore::new(backend.clone());
        assert!(matches!(
            store.remote_authority("missing").await,
            Err(Error::AccessDenied(_))
        ));

        store.create_remote(sample_remote("leaf1").await?).await?;
        let (_remote, checks) = store.remote_authority("leaf1").await?;
        store.set_remote_enabled("leaf1", false).await?;
        assert!(matches!(
            store.remote_authority("leaf1").await,
            Err(Error::AccessDenied(_))
        ));

        let stale = checks.conditions().to_vec();
        let current = backend.get(&remote_key("leaf1")).await?;
        let result = checks
            .commit(|conditions| async move {
                backend
                    .conditional_batch(Batch {
                        operation_id: "stale-remote-authority".into(),
                        checks: conditions,
                        writes: vec![Mutation::Put(current)],
                    })
                    .await
                    .map(|_| ())
            })
            .await;
        assert!(!stale.is_empty());
        assert!(result.is_err());
        Ok(())
    }
    #[tokio::test]
    async fn remote_delete_is_not_rolled_back_when_audit_accept_fails() -> TestResult {
        let backend = MemoryBackend::new();
        let store = TrustStore::new(backend.clone());
        store.create_remote(sample_remote("leaf1").await?).await?;
        let audit: Arc<dyn Log> = Arc::new(FailingAcceptLog {
            inner: BackendLog::new(backend),
        });
        let event =
            AuditEvent::new("federation.remote_deleted").for_operation("delete-leaf1", "commit");
        assert!(store
            .delete_remote_audited("leaf1", audit, AuditIntent::new(event, Vec::new(), None))
            .await
            .is_err());
        assert!(store.get_remote("leaf1").await?.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn topology_root_cannot_become_a_leaf() -> TestResult {
        // A cluster that has accepted a leaf (a root) may not trust a root (become a leaf) — Req 12.3.
        let store = TrustStore::new(MemoryBackend::new());
        store.create_remote(sample_remote("leaf1").await?).await?;
        assert!(matches!(
            store
                .create_trusted(
                    sample_trusted("root1").await?,
                    fixture_audit(&store),
                    fixture_intent()
                )
                .await,
            Err(Error::BadParameter(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn topology_leaf_cannot_become_a_root() -> TestResult {
        // A cluster that trusts a root (a leaf) may not accept its own leaves — Req 12.3.
        let store = TrustStore::new(MemoryBackend::new());
        store
            .create_trusted(
                sample_trusted("root1").await?,
                fixture_audit(&store),
                fixture_intent(),
            )
            .await?;
        assert!(matches!(
            store.create_remote(sample_remote("leaf1").await?).await,
            Err(Error::BadParameter(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn topology_leaf_attaches_to_at_most_one_root() -> TestResult {
        let store = TrustStore::new(MemoryBackend::new());
        store
            .create_trusted(
                sample_trusted("root1").await?,
                fixture_audit(&store),
                fixture_intent(),
            )
            .await?;
        // A second, different root is rejected (Req 12.4)...
        assert!(matches!(
            store
                .create_trusted(
                    sample_trusted("root2").await?,
                    fixture_audit(&store),
                    fixture_intent()
                )
                .await,
            Err(Error::BadParameter(_))
        ));
        // ...but re-establishing the same root is idempotent (existing already-exists behavior).
        assert!(matches!(
            store
                .create_trusted(
                    sample_trusted("root1").await?,
                    fixture_audit(&store),
                    fixture_intent()
                )
                .await,
            Err(Error::AlreadyExists(_))
        ));
        Ok(())
    }

    // --- handshake ------------------------------------------------------------------------------

    fn t0() -> SystemTime {
        SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000)
    }

    // --- federation tokens ----------------------------------------------------------------------

    #[tokio::test]
    async fn token_mint_then_consume_once() -> TestResult {
        let toks = FederationTokens::new(MemoryBackend::new());
        toks.mint_audited_fixture("s3cret-token", None).await?;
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

    use pw_rbac::{BackendRoleStore, LabelSelector, Role, Rule};

    fn ident(roles: &[&str]) -> Identity {
        Identity {
            username: "u".into(),
            roles: roles.iter().map(|s| s.to_string()).collect(),
            traits: Default::default(),
            mfa_verified: false,
        }
    }

    #[tokio::test]
    async fn token_duplicate_mint_is_rejected_without_replacement() -> TestResult {
        let toks = FederationTokens::new(MemoryBackend::new());
        toks.mint_audited_fixture("duplicate", None).await?;
        assert!(matches!(
            toks.mint_audited_fixture("duplicate", None).await,
            Err(Error::AlreadyExists(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn token_audit_must_use_the_token_backend() -> TestResult {
        let token_backend = MemoryBackend::new();
        let audit_backend = MemoryBackend::new();
        let toks = FederationTokens::new(token_backend);
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(audit_backend));
        let event = AuditEvent::new("test.token").for_operation("cross-backend", "commit");
        assert!(matches!(
            toks.mint_audited(
                "cross-backend",
                None,
                audit,
                AuditIntent::new(event, Vec::new(), None),
            )
            .await,
            Err(Error::BadParameter(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn token_tampered_expiry_row_is_rejected() -> TestResult {
        let backend = MemoryBackend::new();
        let toks = FederationTokens::new(backend.clone());
        let key = fed_token_key("tampered");
        let record = FedTokenRecord {
            expires_at: None,
            audit_operation_id: Some("tampered".into()),
            audit_phase: Some("commit".into()),
        };
        backend
            .create(Item {
                key,
                value: serde_json::to_vec(&record)?,
                revision: String::new(),
                expires: Some(t0() + std::time::Duration::from_secs(60)),
            })
            .await?;
        assert!(matches!(
            toks.consume("tampered", t0()).await,
            Err(Error::AccessDenied(_))
        ));
        Ok(())
    }
    #[tokio::test]
    async fn cluster_gate_allows_only_with_matching_role() -> TestResult {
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
            delegated_step_up: Vec::new(),
            require_mfa: false,
        };
        let backend = MemoryBackend::new();
        let audit = Arc::new(pw_audit::BackendLog::new(backend.clone()));
        let checker = BackendRoleStore::new(backend, audit, vec![gate])
            .await?
            .checker();
        assert!(
            cluster_route_allowed(checker.as_ref(), &ident(&["router"]), "leaf-east")
                .await
                .is_ok()
        );
        assert!(
            cluster_route_allowed(checker.as_ref(), &ident(&["router"]), "leaf-west")
                .await
                .is_err()
        );
        assert!(
            cluster_route_allowed(checker.as_ref(), &ident(&["nobody"]), "leaf-east")
                .await
                .is_err()
        );
        Ok(())
    }

    #[tokio::test]
    async fn token_expired_is_rejected() -> TestResult {
        let toks = FederationTokens::new(MemoryBackend::new());
        let exp = SystemTime::now() + std::time::Duration::from_secs(60);
        toks.mint_audited_fixture("expiring", Some(exp)).await?;
        assert!(matches!(
            toks.consume("expiring", exp + std::time::Duration::from_secs(1))
                .await,
            Err(Error::AccessDenied(_))
        ));
        Ok(())
    }
}
