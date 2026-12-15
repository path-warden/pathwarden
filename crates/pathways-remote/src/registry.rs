//! The host-agent registry (design.md §3.5; Requirement 5.4, 5.5).
//!
//! Holds the live control-tunnel `Handle` for each registered host agent plus its advertised
//! capabilities/labels/capacity, and selects an eligible host for a new Pathway (label match +
//! capacity), failing closed when none qualifies.

use pw_backend::{Backend, Condition, Item, Mutation};
use pw_errs::{Error, Result};
use pw_identity::{HostBinding, HostLease};
use pw_pathways::{host_usage_key, Capabilities, Placement, ReservationUsage};
use russh::server::Handle;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::SystemTime;
use tokio::sync::RwLock;
use tokio::sync::Semaphore;

/// The russh **server** handle to one host agent's control tunnel (the proxy is the SSH server and
/// opens channels toward the agent; teleport-parity-hardening Requirement 5).
pub type HostHandle = Handle;

/// One authenticated generation; replacement never reuses its sequence or channels.
pub struct HostConnection {
    pub handle: Arc<HostHandle>,
    pub binding: HostBinding,
    pub source_expires: SystemTime,
    sequence: AtomicU64,
    pub(crate) slots: Arc<Semaphore>,
}

impl HostConnection {
    pub fn new(handle: Arc<HostHandle>, binding: HostBinding, source_expires: SystemTime) -> Self {
        Self {
            handle,
            binding,
            source_expires,
            sequence: AtomicU64::new(0),
            slots: Arc::new(Semaphore::new(64)),
        }
    }

    pub(crate) fn next_sequence(&self) -> Result<u64> {
        self.sequence
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |value| {
                value.checked_add(1)
            })
            .map(|value| value + 1)
            .map_err(|_| Error::unavailable("host RPC sequence exhausted"))
    }
}

/// A registered host agent.
pub struct HostEntry {
    pub connection: Arc<HostConnection>,
    pub caps: Capabilities,
    pub labels: BTreeMap<String, String>,
    pub capacity: u32,
    pub revision: String,
    pub recovery_only: bool,
}

impl HostEntry {
    pub fn new(connection: Arc<HostConnection>, caps: Capabilities, capacity: u32) -> Self {
        HostEntry {
            labels: connection.binding.labels.clone(),
            connection,
            caps,
            capacity,
            revision: String::new(),
            recovery_only: false,
        }
    }
    pub fn set_recovery_only(&mut self, recovery_only: bool) {
        self.recovery_only = recovery_only;
    }
}

fn registration_key(host_id: &str) -> String {
    let mut h = Sha256::new();
    h.update(host_id.as_bytes());
    format!("/pathway_host_registration/{:x}", h.finalize())
}

/// A read-only snapshot of one registered host agent, for the admin console. Carries the advertised
/// capabilities/labels/capacity and current utilization, but no live tunnel handle (specs/admin-web-ui;
/// Requirement 4.1, 16.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostInfo {
    pub host_id: String,
    pub caps: Capabilities,
    pub labels: BTreeMap<String, String>,
    pub capacity: u32,
    pub in_use: u32,
    /// `true` when `capacity == 0` (the host advertises unbounded concurrency).
    pub unbounded: bool,
}

/// Registry of live host agents, keyed by host id (certificate identity).
pub struct HostRegistry {
    backend: Arc<dyn Backend>,
    hosts: RwLock<BTreeMap<String, HostEntry>>,
}
impl HostRegistry {
    pub fn new(backend: Arc<dyn Backend>) -> Self {
        HostRegistry {
            backend,
            hosts: RwLock::new(BTreeMap::new()),
        }
    }

    pub async fn register(
        &self,
        host_id: impl Into<String>,
        mut entry: HostEntry,
    ) -> Result<String> {
        let host_id = host_id.into();
        if host_id != entry.connection.binding.host_id {
            return Err(Error::access_denied(
                "registered host name differs from enrolled identity",
            ));
        }
        let binding_check = self.check_authority(&entry.connection).await?;
        let key = registration_key(&host_id);
        let value = serde_json::to_vec(&(
            &entry.connection.binding,
            &entry.caps,
            &entry.labels,
            entry.capacity,
        ))
        .map_err(|e| Error::internal(format!("host registration: {e}")))?;
        let mut hosts = self.hosts.write().await;
        let previous = match self.backend.get(&key).await {
            Ok(item) => Condition::Revision {
                key: key.clone(),
                revision: item.revision,
            },
            Err(Error::NotFound(_)) => Condition::Absent { key: key.clone() },
            Err(error) => return Err(error),
        };
        let receipt = self
            .backend
            .conditional_batch(pw_backend::Batch {
                operation_id: format!("host-register:{}", uuid::Uuid::new_v4()),
                checks: vec![binding_check, previous],
                writes: vec![Mutation::Put(Item::new(key.clone(), value))],
            })
            .await?;
        let revision = receipt
            .mutations
            .into_iter()
            .find(|mutation| mutation.key == key)
            .ok_or_else(|| Error::internal("host registration revision missing"))?
            .revision;
        entry.revision = revision.clone();
        hosts.insert(host_id, entry);
        Ok(revision)
    }

    pub async fn remove(&self, host_id: &str, revision: &str) -> Result<()> {
        let key = registration_key(host_id);
        self.backend
            .conditional_batch(pw_backend::Batch {
                operation_id: format!("pathways:host-remove:{host_id}:{revision}"),
                checks: vec![Condition::Revision {
                    key: key.clone(),
                    revision: revision.to_owned(),
                }],
                writes: vec![Mutation::Delete {
                    key,
                    expected_revision: Some(revision.to_owned()),
                }],
            })
            .await?;
        let mut hosts = self.hosts.write().await;
        if hosts
            .get(host_id)
            .is_some_and(|entry| entry.revision == revision)
        {
            hosts.remove(host_id);
        }
        Ok(())
    }

    pub async fn handle(&self, host_id: &str) -> Result<Arc<HostHandle>> {
        self.hosts
            .read()
            .await
            .get(host_id)
            .map(|e| e.connection.handle.clone())
            .ok_or_else(|| Error::unavailable(format!("host agent '{host_id}' not connected")))
    }

    pub async fn handle_checked(
        &self,
        host_id: &str,
        checks: &[Condition],
    ) -> Result<(String, Arc<HostConnection>)> {
        let (revision, connection) = {
            let hosts = self.hosts.read().await;
            let entry = hosts.get(host_id).ok_or_else(|| {
                Error::unavailable(format!("host agent '{host_id}' not connected"))
            })?;
            if entry.recovery_only && !checks.is_empty() {
                return Err(Error::unavailable("host placement is recovery-only"));
            }
            (entry.revision.clone(), entry.connection.clone())
        };
        self.check_authority(&connection).await?;
        let current = Condition::Revision {
            key: registration_key(host_id),
            revision: revision.clone(),
        };
        if checks.is_empty() {
            self.backend
                .watermark(std::slice::from_ref(&current))
                .await?;
        } else {
            if !checks.contains(&current) {
                return Err(Error::access_denied(
                    "placement does not own the connected host registration",
                ));
            }
            self.backend.watermark(checks).await?;
        }
        Ok((revision, connection))
    }
    pub async fn recovery_connection(&self, host_id: Option<&str>) -> Result<Arc<HostConnection>> {
        let hosts = self.hosts.read().await;
        if let Some(host_id) = host_id {
            return hosts
                .get(host_id)
                .map(|entry| entry.connection.clone())
                .ok_or_else(|| Error::unavailable("recovery host is not connected"));
        }
        hosts
            .values()
            .next()
            .map(|entry| entry.connection.clone())
            .ok_or_else(|| Error::unavailable("no authenticated recovery host is connected"))
    }
    pub(crate) async fn observe_recovery(
        &self,
        binding: &HostBinding,
        required: bool,
    ) -> Result<()> {
        let mut hosts = self.hosts.write().await;
        let entry = hosts.get_mut(&binding.host_id)
            .ok_or_else(|| Error::unavailable("recovery host is not connected"))?;
        if &entry.connection.binding != binding {
            return Err(Error::access_denied("recovery observation belongs to a replaced host"));
        }
        entry.recovery_only = required;
        Ok(())
    }
    pub(crate) async fn recovery_connections(
        &self,
        labels: &BTreeMap<String, String>,
    ) -> Vec<Arc<HostConnection>> {
        self.hosts.read().await.values()
            .filter(|entry| labels.iter().all(|(key, value)| entry.labels.get(key) == Some(value)))
            .map(|entry| entry.connection.clone())
            .collect()
    }
    pub async fn revision(&self, host_id: &str) -> Result<String> {
        self.hosts
            .read()
            .await
            .get(host_id)
            .map(|e| e.revision.clone())
            .ok_or_else(|| Error::unavailable(format!("host agent '{host_id}' not connected")))
    }

    pub async fn check_authority(&self, connection: &HostConnection) -> Result<Condition> {
        connection.binding.validate(&connection.binding.host_id)?;
        let now = SystemTime::now();
        if now >= connection.source_expires {
            return Err(Error::unauthenticated("host source identity expired"));
        }
        let binding = self
            .backend
            .get(&pw_identity::host_binding_key(&connection.binding.host_id))
            .await?;
        let current: HostBinding = serde_json::from_slice(&binding.value)
            .map_err(|_| Error::access_denied("invalid durable host binding"))?;
        let lease = self
            .backend
            .get(&pw_identity::host_lease_key(&connection.binding.host_id))
            .await?;
        let lease: HostLease = serde_json::from_slice(&lease.value)
            .map_err(|_| Error::access_denied("invalid durable host lease"))?;
        if current != connection.binding
            || lease.binding != current
            || now >= lease.expires_at
            || lease.expires_at > connection.source_expires
        {
            return Err(Error::access_denied(
                "host generation or lease is not current",
            ));
        }
        let condition = Condition::Revision {
            key: binding.key,
            revision: binding.revision,
        };
        self.backend
            .watermark(&[
                condition.clone(),
                Condition::Present {
                    key: pw_identity::host_lease_live_key(
                        &current.host_id,
                        &current.lease_id,
                    ),
                },
            ])
            .await?;
        Ok(condition)
    }

    pub async fn list(&self) -> Result<Vec<HostInfo>> {
        let hosts = self.hosts.read().await;
        let mut out = Vec::with_capacity(hosts.len());
        for (id, e) in hosts.iter() {
            let in_use = u32::try_from(self.usage(id).await?.pathways).map_err(|_| {
                Error::internal("host reservation count exceeds supported capacity")
            })?;
            out.push(HostInfo {
                host_id: id.clone(),
                caps: e.caps.clone(),
                labels: e.labels.clone(),
                capacity: e.capacity,
                in_use,
                unbounded: e.capacity == 0,
            });
        }
        Ok(out)
    }

    async fn usage(&self, host_id: &str) -> Result<ReservationUsage> {
        match self.backend.get(&host_usage_key(host_id)).await {
            Ok(item) => serde_json::from_slice(&item.value).map_err(|error| {
                Error::internal(format!("invalid host reservation usage: {error}"))
            }),
            Err(Error::NotFound(_)) => Ok(ReservationUsage::default()),
            Err(error) => Err(error),
        }
    }

    pub async fn len(&self) -> usize {
        self.hosts.read().await.len()
    }
    pub async fn is_empty(&self) -> bool {
        self.hosts.read().await.is_empty()
    }

    pub async fn placements(&self, required: &BTreeMap<String, String>) -> Result<Vec<Placement>> {
        let hosts = self.hosts.read().await;
        let mut result = Vec::new();
        for (id, entry) in hosts.iter() {
            if entry.recovery_only || !labels_match(required, &entry.labels) {
                continue;
            }
            let authority = match self.check_authority(&entry.connection).await {
                Ok(authority) => authority,
                Err(_) => continue,
            };
            let usage = self.usage(id).await?;
            if entry.capacity != 0 && usage.pathways >= entry.capacity as u64 {
                continue;
            }
            result.push(Placement {
                host_id: id.clone(),
                host_binding: Some(entry.connection.binding.clone()),
                capacity: entry.capacity,
                checks: vec![
                    authority,
                    Condition::Present {
                        key: pw_identity::host_lease_live_key(
                            &entry.connection.binding.host_id,
                            &entry.connection.binding.lease_id,
                        ),
                    },
                    Condition::Revision {
                        key: registration_key(id),
                        revision: entry.revision.clone(),
                    },
                ],
            });
        }
        if result.is_empty() {
            Err(Error::unavailable("no eligible host agent available"))
        } else {
            Ok(result)
        }
    }
}

/// Every key in `required` must be present in `have` with an equal value.
fn labels_match(required: &BTreeMap<String, String>, have: &BTreeMap<String, String>) -> bool {
    required
        .iter()
        .all(|(k, v)| have.get(k).is_some_and(|hv| hv == v))
}
