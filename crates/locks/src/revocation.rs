//! Durable serving ownership. Membership removal is never a stopped acknowledgement.
use pw_audit::{AuditIntent, ReleaseRef};
use pw_backend::{Backend, Batch, Condition, Item, Mutation};
use pw_errs::{Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubjectRevocation {
    pub release_ref: ReleaseRef,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct GuardLedger {
    next_ordinal: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct GuardRecord {
    ordinal: u64,
    owner: String,
    stopped: bool,
}

pub fn subject_key(username: &str) -> String {
    let digest = Sha256::digest(username.as_bytes());
    format!("/web_session_subjects/{digest:x}")
}

/// Shared reservation namespace for mutually exclusive local, SCIM and ordinary SSO labels.
pub const FEDERATED_ALIAS_PREFIX: &str = "/federated_aliases/";

pub fn federated_alias_key(label: &str) -> String {
    format!("{FEDERATED_ALIAS_PREFIX}{label}")
}

/// Durable account tombstone in the subject namespace.
pub fn account_key(subject: &str) -> String {
    format!("{}/account", subject_key(subject))
}

/// Return a canonical subject namespace carried by an epoch predicate.
pub fn subject_epoch_condition(condition: &Condition) -> Option<&str> {
    let (key, valid) = match condition {
        Condition::Absent { key } => (key.as_str(), true),
        Condition::Revision { key, revision } => (key.as_str(), !revision.is_empty()),
        _ => return None,
    };
    let prefix = "/web_session_subjects/";
    let digest = key.strip_prefix(prefix)?;
    if digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    if digest.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return None;
    }
    valid.then_some(key)
}
fn ledger_key(subject: &str) -> String {
    format!("{subject}/guards")
}
fn row_key(subject: &str, ordinal: u64) -> String {
    format!("{}/{}", ledger_key(subject), ordinal)
}
fn decode<T: for<'de> Deserialize<'de>>(item: &Item, what: &str) -> Result<T> {
    serde_json::from_slice(&item.value)
        .map_err(|error| Error::unavailable(format!("invalid {what}: {error}")))
}
fn encode(value: &impl Serialize) -> Result<Vec<u8>> {
    serde_json::to_vec(value)
        .map_err(|error| Error::internal(format!("revocation encode: {error}")))
}

async fn ledger(backend: &Arc<dyn Backend>, subject: &str) -> Result<(GuardLedger, Condition)> {
    let key = ledger_key(subject);
    match backend.get(&key).await {
        Ok(item) => Ok((
            decode(&item, "guard ledger")?,
            Condition::Revision {
                key,
                revision: item.revision,
            },
        )),
        Err(Error::NotFound(_)) => {
            // A deleted ordinal allocator must not reset an existing serving set to empty.
            if !backend
                .get_range(&format!("{key}/"), &format!("{key}0"), 1)
                .await?
                .is_empty()
            {
                return Err(Error::unavailable(
                    "guard ledger missing while serving history remains",
                ));
            }
            Ok((GuardLedger { next_ordinal: 0 }, Condition::Absent { key }))
        }
        Err(error) => Err(error),
    }
}

#[derive(Debug)]
struct GuardMembership {
    key: String,
    revision: String,
    ordinal: u64,
}

/// One serving owner, atomically registered in its subject and every ancestor epoch namespace.
#[derive(Debug)]
pub struct GuardEnrollment {
    owner: String,
    primary: GuardMembership,
    ancestors: Vec<GuardMembership>,
}

impl GuardEnrollment {
    pub fn id(&self) -> &str {
        &self.primary.key
    }

    pub fn conditions(&self) -> Vec<Condition> {
        std::iter::once(&self.primary)
            .chain(&self.ancestors)
            .map(|row| Condition::Revision {
                key: row.key.clone(),
                revision: row.revision.clone(),
            })
            .collect()
    }

    pub async fn acknowledge_stopped(&self, backend: &Arc<dyn Backend>) -> Result<()> {
        let mut batch = Batch {
            operation_id: format!("guard-stop:{}", self.owner),
            checks: Vec::new(),
            writes: Vec::new(),
        };
        for row in std::iter::once(&self.primary).chain(&self.ancestors) {
            let current = backend.get(&row.key).await.map_err(|error| {
                Error::unavailable(format!("guard stopped proof unavailable: {error}"))
            })?;
            let record: GuardRecord = decode(&current, "guard registration")?;
            if record.ordinal != row.ordinal || record.owner != self.owner {
                return Err(Error::access_denied(
                    "guard registration ownership mismatch",
                ));
            }
            if record.stopped {
                continue;
            }
            batch.checks.push(Condition::Revision {
                key: row.key.clone(),
                revision: current.revision,
            });
            batch.writes.push(Mutation::Put(Item::new(
                row.key.clone(),
                encode(&GuardRecord {
                    stopped: true,
                    ..record
                })?,
            )));
        }
        if batch.writes.is_empty() {
            return Ok(());
        }
        backend.conditional_batch(batch).await.map(|_| ())
    }
}

/// Enroll after installing a positioned monitor, using the caller's current authority predicates.
/// An ambiguous backend outcome never exposes a serving owner or authorizes a stream.
pub async fn enroll_guard(
    backend: &Arc<dyn Backend>,
    subject: &str,
    mut checks: Vec<Condition>,
) -> Result<GuardEnrollment> {
    if subject.is_empty() {
        return Err(Error::bad_parameter("subject must not be empty"));
    }
    checks.extend(subject_conditions(backend, subject).await?);
    checks.push(Condition::Absent {
        key: format!("/locks/{subject}"),
    });
    let mut namespaces = vec![subject_key(subject)];
    for condition in &checks {
        if let Some(namespace) = subject_epoch_condition(condition) {
            if !namespaces.iter().any(|existing| existing == namespace) {
                namespaces.push(namespace.to_owned());
            }
        }
    }
    let owner = uuid::Uuid::new_v4().to_string();
    for attempt in 0..16 {
        let mut batch = Batch {
            operation_id: format!("guard-enroll:{owner}:{attempt}"),
            checks: checks.clone(),
            writes: Vec::with_capacity(namespaces.len() * 2),
        };
        let mut rows = Vec::with_capacity(namespaces.len());
        for namespace in &namespaces {
            let (state, membership) = ledger(backend, namespace).await?;
            let ordinal = state.next_ordinal;
            let next_ordinal = ordinal
                .checked_add(1)
                .ok_or_else(|| Error::unavailable("guard ordinal exhausted"))?;
            let key = row_key(namespace, ordinal);
            batch
                .checks
                .extend([membership, Condition::Absent { key: key.clone() }]);
            batch.writes.extend([
                Mutation::Put(Item::new(
                    ledger_key(namespace),
                    encode(&GuardLedger { next_ordinal })?,
                )),
                Mutation::Put(Item::new(
                    key.clone(),
                    encode(&GuardRecord {
                        ordinal,
                        owner: owner.clone(),
                        stopped: false,
                    })?,
                )),
            ]);
            rows.push((key, ordinal));
        }
        match backend.conditional_batch(batch).await {
            Ok(receipt) => {
                let revisions: std::collections::HashMap<_, _> = receipt
                    .mutations
                    .into_iter()
                    .map(|mutation| (mutation.key, mutation.revision))
                    .collect();
                let mut memberships = rows.into_iter().map(|(key, ordinal)| {
                    let revision = revisions.get(&key).cloned().ok_or_else(|| {
                        Error::unavailable("guard enrollment receipt missing row")
                    })?;
                    Ok(GuardMembership {
                        key,
                        revision,
                        ordinal,
                    })
                });
                let primary = memberships
                    .next()
                    .ok_or_else(|| Error::internal("guard enrollment has no primary subject"))??;
                let ancestors = memberships.collect::<Result<Vec<_>>>()?;
                return Ok(GuardEnrollment {
                    owner,
                    primary,
                    ancestors,
                });
            }
            Err(Error::AlreadyExists(_)) => {
                backend.watermark(&checks).await?;
            }
            Err(error) => return Err(error),
        }
    }
    Err(Error::unavailable("serving enrollment contention"))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct RevocationCutoff {
    subject: String,
    binding: Vec<u8>,
    intent: AuditIntent,
    end_ordinal: u64,
}

impl RevocationCutoff {
    pub(crate) fn key(intent: &AuditIntent) -> Result<String> {
        Self::release_key(&intent.release_ref())
    }

    fn release_key(release: &ReleaseRef) -> Result<String> {
        let digest = Sha256::digest(encode(release)?);
        Ok(format!("/lock_revocations/{digest:x}"))
    }

    fn validate(&self, subject: &str, binding: &[u8], intent: &AuditIntent) -> Result<()> {
        if self.subject != subject
            || self.binding != binding
            || self.intent.release_ref() != intent.release_ref()
            || self.intent.event.kind != intent.event.kind
            || self.intent.event.fields != intent.event.fields
        {
            return Err(Error::access_denied(
                "revocation operation reused for a different request",
            ));
        }
        Ok(())
    }

    pub(crate) fn recover(
        item: &Item,
        subject: &str,
        binding: &[u8],
        intent: &AuditIntent,
    ) -> Result<Self> {
        let cutoff: Self = decode(item, "revocation cutoff")?;
        cutoff.validate(subject, binding, intent)?;
        Ok(cutoff)
    }

    async fn capture(
        backend: &Arc<dyn Backend>,
        subject: &str,
        binding: &[u8],
        intent: AuditIntent,
    ) -> Result<(Self, Condition)> {
        let (ledger, condition) = ledger(backend, &subject_key(subject)).await?;
        Ok((
            Self {
                subject: subject.to_string(),
                binding: binding.to_vec(),
                intent,
                end_ordinal: ledger.next_ordinal,
            },
            condition,
        ))
    }

    pub(crate) fn item(&self) -> Result<Item> {
        Ok(Item::new(Self::key(&self.intent)?, encode(self)?))
    }

    pub(crate) async fn wait_stopped(
        &self,
        backend: &Arc<dyn Backend>,
        deadline: Duration,
    ) -> Result<()> {
        let namespace = subject_key(&self.subject);
        tokio::time::timeout(deadline, async {
            loop {
                let mut complete = true;
                for ordinal in 0..self.end_ordinal {
                    let row =
                        backend
                            .get(&row_key(&namespace, ordinal))
                            .await
                            .map_err(|error| {
                                Error::unavailable(format!(
                                    "revocation stopped proof missing: {error}"
                                ))
                            })?;
                    let record: GuardRecord = decode(&row, "guard registration")?;
                    if record.ordinal != ordinal || record.owner.is_empty() {
                        return Err(Error::unavailable(
                            "revocation stopped proof identity mismatch",
                        ));
                    }
                    if !record.stopped {
                        complete = false;
                        break;
                    }
                }
                if complete {
                    return Ok(());
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .map_err(|_| {
            Error::unavailable(
                "revocation acknowledgements incomplete; physical fencing is required",
            )
        })?
    }
}

/// Before reopening a denied account, require stop proofs for the original
/// cutoff. Fence the cutoff and epoch with the same revision as the denial.
pub async fn recovery_checks(
    backend: &Arc<dyn Backend>,
    subject: &str,
    release: &ReleaseRef,
    revision: &str,
) -> Result<[Condition; 2]> {
    let key = RevocationCutoff::release_key(release)?;
    let item = backend.get(&key).await?;
    let cutoff: RevocationCutoff = decode(&item, "revocation cutoff")?;
    if cutoff.subject != subject || cutoff.intent.release_ref() != *release || item.revision != revision {
        return Err(Error::access_denied("revocation cutoff does not match denial"));
    }
    cutoff.wait_stopped(backend, Duration::from_secs(5)).await?;
    Ok([
        Condition::Revision { key, revision: item.revision },
        Condition::Revision { key: subject_key(subject), revision: revision.to_owned() },
    ])
}

/// Return the authoritative account and subject-generation predicates.
pub async fn subject_conditions(
    backend: &Arc<dyn Backend>,
    subject: &str,
) -> Result<Vec<Condition>> {
    let account = account_key(subject);
    let epoch = subject_key(subject);
    let account_condition = match backend.get(&account).await {
        Ok(_) => return Err(Error::access_denied("account is deactivated")),
        Err(Error::NotFound(_)) => Condition::Absent { key: account },
        Err(error) => {
            return Err(Error::unavailable(format!(
                "account state unavailable: {error}"
            )))
        }
    };
    let epoch_condition = match backend.get(&epoch).await {
        Ok(item) => Condition::Revision {
            key: epoch,
            revision: item.revision,
        },
        Err(Error::NotFound(_)) => Condition::Absent { key: epoch },
        Err(error) => {
            return Err(Error::unavailable(format!(
                "subject epoch unavailable: {error}"
            )))
        }
    };
    Ok(vec![account_condition, epoch_condition])
}

/// Atomically publish caller-provided restrictive state with the subject epoch and immutable
/// serving cutoff, then require both audit acceptance and physical stop proofs.
pub async fn revoke_subject<F>(
    backend: &Arc<dyn Backend>,
    audit: Arc<dyn pw_audit::Log>,
    subject: &str,
    binding: &[u8],
    intent: AuditIntent,
    prepare: F,
) -> Result<pw_audit::AuditReceipt>
where
    F: Future<Output = Result<Batch>>,
{
    if !audit.is_bound_to(backend.as_ref()) {
        return Err(Error::unavailable(
            "audit log is not bound to revocation backend",
        ));
    }
    let cutoff_key = RevocationCutoff::key(&intent)?;
    let prepare = async {
        match backend.get(&cutoff_key).await {
            Ok(item) => {
                let cutoff = RevocationCutoff::recover(&item, subject, binding, &intent)?;
                return Ok(cutoff);
            }
            Err(Error::NotFound(_)) => {}
            Err(error) => {
                return Err(Error::unavailable(format!(
                    "revocation cutoff unavailable: {error}"
                )))
            }
        }
        let batch = prepare.await?;
        if batch.operation_id != intent.event.operation_id {
            return Err(Error::access_denied(
                "revocation operation identity mismatch",
            ));
        }
        let owned_epoch = subject_key(subject);
        if batch.writes.iter().any(|write| {
            let key = match write {
                Mutation::Put(item) => &item.key,
                Mutation::Delete { key, .. } => key,
            };
            key == &owned_epoch || key == &cutoff_key
        }) {
            return Err(Error::access_denied(
                "revocation batch collides with owned state",
            ));
        }
        let (cutoff, membership) =
            RevocationCutoff::capture(backend, subject, binding, intent.clone()).await?;
        let epoch_condition = match backend.get(&owned_epoch).await {
            Ok(item) => Condition::Revision {
                key: owned_epoch.clone(),
                revision: item.revision,
            },
            Err(Error::NotFound(_)) => Condition::Absent {
                key: owned_epoch.clone(),
            },
            Err(error) => {
                return Err(Error::unavailable(format!(
                    "subject epoch unavailable: {error}"
                )))
            }
        };
        let mut checks = batch.checks;
        checks.extend([
            membership,
            epoch_condition,
            Condition::Absent {
                key: cutoff_key.clone(),
            },
        ]);
        let mut writes = batch.writes;
        writes.push(Mutation::Put(Item::new(
            owned_epoch,
            encode(&SubjectRevocation {
                release_ref: intent.release_ref(),
            })?,
        )));
        writes.push(Mutation::Put(cutoff.item()?));
        let staged = Batch {
            operation_id: intent.event.operation_id.clone(),
            checks,
            writes,
        };
        if let Err(error) = audit.stage(intent.clone(), staged).await {
            return match backend.get(&cutoff_key).await {
                Ok(item) => RevocationCutoff::recover(&item, subject, binding, &intent),
                Err(_) => Err(error),
            };
        }
        Ok(cutoff)
    };
    let cutoff = tokio::time::timeout(pw_backend::authority::CONTINUITY_DEADLINE, prepare)
        .await
        .map_err(|_| Error::unavailable("revocation publication outcome is uncertain"))??;
    let release = intent.release_ref();
    let (accepted, stopped) = tokio::join!(
        tokio::time::timeout(
            pw_backend::authority::CONTINUITY_DEADLINE,
            audit.accept(&release)
        ),
        cutoff.wait_stopped(backend, Duration::from_secs(5)),
    );
    let receipt =
        accepted.map_err(|_| Error::unavailable("revocation audit acceptance is incomplete"))??;
    stopped?;
    Ok(receipt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_audit::AuditEvent;
    use pw_backend::MemoryBackend;

    fn intent() -> AuditIntent {
        AuditIntent::new(
            AuditEvent::new("lock.created").for_operation("cutoff", "commit"),
            Vec::new(),
            None,
        )
    }

    #[tokio::test]
    async fn distinct_owners_require_independent_stopped_proofs() -> Result<()> {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let (first, second) = tokio::try_join!(
            enroll_guard(&backend, "alice", Vec::new()),
            enroll_guard(&backend, "alice", Vec::new())
        )?;
        assert_ne!(first.id(), second.id());
        let (cutoff, _) = RevocationCutoff::capture(&backend, "alice", b"alice", intent()).await?;
        first.acknowledge_stopped(&backend).await?;
        assert!(cutoff
            .wait_stopped(&backend, Duration::from_millis(30))
            .await
            .is_err());
        second.acknowledge_stopped(&backend).await?;
        cutoff
            .wait_stopped(&backend, Duration::from_millis(30))
            .await?;
        Ok(())
    }

    #[tokio::test]
    async fn deleting_membership_is_not_physical_fencing() -> Result<()> {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let guard = enroll_guard(&backend, "alice", Vec::new()).await?;
        let (cutoff, _) = RevocationCutoff::capture(&backend, "alice", b"alice", intent()).await?;
        backend.delete(&ledger_key(&subject_key("alice"))).await?;
        assert!(cutoff
            .wait_stopped(&backend, Duration::from_millis(30))
            .await
            .is_err());
        backend.delete(guard.id()).await?;
        assert!(guard.acknowledge_stopped(&backend).await.is_err());
        assert!(cutoff
            .wait_stopped(&backend, Duration::from_millis(30))
            .await
            .is_err());
        Ok(())
    }
}
