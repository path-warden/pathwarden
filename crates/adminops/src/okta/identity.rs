//! Durable binding between an Okta immutable user ID and a Pathwarden subject.
//!
//! This is the only identity owner for workforce observations.  Login aliases (including email)
//! are deliberately stored as observations and are never used as the binding key.
use super::super::accounts::AccountLifecycle;
use super::OktaAuthority;
use pw_audit::{AuditEvent, AuditIntent, Log, ReleaseRef};
use pw_backend::{Backend, Batch, Condition, Item, Mutation};
use pw_errs::{Error, Result};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::SystemTime;

const PREFIX: &str = "/okta/subjects/";
const ALIAS_PREFIX: &str = "/okta/subject-aliases/";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum SubjectDisposition {
    Active,
    Denied,
    Ambiguous,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExternalSubject {
    pub cluster: String,
    pub tenant: String,
    pub integration_id: String,
    pub upstream_id: String,
    #[serde(default)]
    pub integration_generation: u64,
    pub subject: String,
    pub login_alias: Option<String>,
    pub requester_eligible: bool,
    pub disposition: SubjectDisposition,
    pub denial_generation: u64,
    pub observed_at: SystemTime,
    pub release_ref: ReleaseRef,
    /// Original denial receipt remains immutable across inactive metadata updates.
    #[serde(default)]
    pub denial_release_ref: Option<ReleaseRef>,
}

#[derive(Clone, Copy)]
pub struct SubjectTarget<'a> {
    pub cluster: &'a str,
    pub tenant: &'a str,
    pub integration: &'a str,
    pub upstream_id: &'a str,
}

pub struct Observation<'a> {
    pub target: SubjectTarget<'a>,
    pub login_alias: Option<String>,
    pub active: bool,
    pub requester_eligible: Option<bool>,
    pub actor: &'a str,
    pub operation_id: &'a str,
    pub caller_checks: Vec<Condition>,
}

pub struct Reactivation<'a> {
    pub target: SubjectTarget<'a>,
    pub login_alias: Option<String>,
    pub requester_eligible: Option<bool>,
    pub expected_denial_generation: u64,
    pub authority: &'a OktaAuthority,
    pub operation_id: &'a str,
    pub caller_checks: Vec<Condition>,
}

pub struct SubjectStore {
    backend: Arc<dyn Backend>,
    audit: Arc<dyn Log>,
    lifecycle: AccountLifecycle,
}

impl SubjectStore {
    pub fn new(backend: Arc<dyn Backend>, audit: Arc<dyn Log>) -> Result<Self> {
        if !audit.is_bound_to(backend.as_ref()) {
            return Err(Error::bad_parameter(
                "subject store audit is bound to another backend",
            ));
        }
        let lifecycle = AccountLifecycle::new(backend.clone(), audit.clone(), None)?;
        Ok(Self {
            backend,
            audit,
            lifecycle,
        })
    }

    fn component(value: &str) -> Result<String> {
        if value.is_empty() || value == "." || value == ".." || value.contains('/') {
            return Err(Error::bad_parameter("invalid Okta subject component"));
        }
        Ok(hex::encode(value.as_bytes()))
    }
    fn key(cluster: &str, tenant: &str, integration: &str, upstream: &str) -> Result<String> {
        Ok(format!(
            "{PREFIX}{}/{}/{}/{}",
            Self::component(cluster)?,
            Self::component(tenant)?,
            Self::component(integration)?,
            Self::component(upstream)?
        ))
    }
    /// Canonical form used to enforce SCIM login-alias uniqueness.
    pub fn canonical_alias(alias: &str) -> String {
        alias.trim().to_lowercase()
    }
    fn alias_key(
        cluster: &str,
        tenant: &str,
        integration: &str,
        generation: u64,
        alias: &str,
    ) -> Result<String> {
        Ok(format!(
            "{ALIAS_PREFIX}{}/{}/{}/{}/{}",
            Self::component(cluster)?,
            Self::component(tenant)?,
            Self::component(integration)?,
            generation,
            Self::component(&Self::canonical_alias(alias))?
        ))
    }
    fn encode<T: Serialize>(v: &T) -> Result<Vec<u8>> {
        serde_json::to_vec(v).map_err(|_| Error::internal("Okta subject encoding failed"))
    }
    fn subject_for(key: &str) -> String {
        // ':' is not a valid local web username character. A local user cannot claim
        // this subject before or after the workforce binding has been established.
        let digest = ring::digest::digest(&ring::digest::SHA256, key.as_bytes());
        format!("okta:{}", hex::encode(digest.as_ref()))
    }
    async fn accepted(&self, item: &Item) -> Result<ExternalSubject> {
        let value: ExternalSubject = serde_json::from_slice(&item.value)
            .map_err(|_| Error::access_denied("invalid Okta subject record"))?;
        if Self::key(
            &value.cluster,
            &value.tenant,
            &value.integration_id,
            &value.upstream_id,
        )? != item.key
            || value.subject != Self::subject_for(&item.key)
            || self
                .audit
                .check_release(&value.release_ref)
                .await?
                .committed_revision
                != item.revision
        {
            return Err(Error::access_denied("unaccepted Okta subject record"));
        }
        Ok(value)
    }
    /// Reserve the canonical lookup name in the same CAS as the subject. A
    /// metadata-free restriction cannot be vetoed by a legacy alias collision.
    async fn reserve_alias(&self, next: &ExternalSubject, previous: Option<&ExternalSubject>,
        checks: &mut Vec<Condition>, writes: &mut Vec<Mutation>) -> Result<()> {
        let Some(name) = next.login_alias.as_deref() else { return Ok(()) };
        let alias = Self::canonical_alias(name);
        let old = previous.filter(|s| s.integration_generation == next.integration_generation)
            .and_then(|s| s.login_alias.as_deref()).map(Self::canonical_alias);
        if old.as_ref() == Some(&alias) { return Ok(()) }
        let key = |name: &str| Self::alias_key(&next.cluster, &next.tenant, &next.integration_id,
                                               next.integration_generation, name);
        let target = key(&alias)?;
        match self.backend.get(&target).await {
            Ok(item) => {
                let owner: String = serde_json::from_slice(&item.value)
                    .map_err(|_|Error::access_denied("invalid alias ownership"))?;
                if owner != next.upstream_id { return Err(Error::already_exists("alias is in use")); }
                checks.push(Condition::Revision {key: target, revision: item.revision});
            }
            Err(Error::NotFound(_)) => {
                // Previous releases persisted subjects but not alias indexes.
                for other in self.list(&next.cluster, &next.tenant, &next.integration_id).await? {
                    if other.integration_generation == next.integration_generation && other.upstream_id != next.upstream_id
                        && other.login_alias.as_deref().is_some_and(|v| Self::canonical_alias(v) == alias) {
                        return Err(Error::already_exists("alias is in use"));
                    }
                }
                checks.push(Condition::Absent {key:target.clone()});
                writes.push(Mutation::Put(Item::new(target,Self::encode(&next.upstream_id)?)));
            }
            Err(e) => return Err(e),
        }
        if let Some(old) = old {
            let key = key(&old)?;
            match self.backend.get(&key).await {
                Ok(item) => {
                    let owner: String = serde_json::from_slice(&item.value)
                        .map_err(|_|Error::access_denied("invalid alias ownership"))?;
                    if owner == next.upstream_id {
                        writes.push(Mutation::Delete {key,expected_revision:Some(item.revision)});
                    }
                }
                Err(Error::NotFound(_)) => (),
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
    async fn denial_checks(&self, record: &ExternalSubject, observed: &Item) -> Result<Vec<Condition>> {
        let account = self.backend.get(&pw_locks::revocation::account_key(&record.subject)).await
            .map_err(|error| match error {
                Error::NotFound(_) => Error::access_denied("subject denial provenance missing"),
                other => other,
            })?;
        let recorded: ReleaseRef = serde_json::from_slice(&account.value)
            .map_err(|_| Error::access_denied("invalid account denial provenance"))?;
        let denial_ref = record.denial_release_ref.as_ref().unwrap_or(&record.release_ref);
        if recorded != *denial_ref
            || account.revision != self.audit.check_release(denial_ref).await?.committed_revision
        {
            return Err(Error::access_denied("subject denial provenance was replaced"));
        }
        let mut checks = Vec::from(pw_locks::revocation::recovery_checks(
            &self.backend, &record.subject, denial_ref, &account.revision,
        ).await?);
        checks.push(Condition::Revision { key: observed.key.clone(), revision: observed.revision.clone() });
        checks.push(Condition::Revision { key: account.key, revision: account.revision });
        Ok(checks)
    }
    pub async fn get(
        &self,
        cluster: &str,
        tenant: &str,
        integration: &str,
        upstream: &str,
    ) -> Result<Option<ExternalSubject>> {
        let key = Self::key(cluster, tenant, integration, upstream)?;
        match self.backend.get(&key).await {
            Ok(item) => Ok(Some(self.accepted(&item).await?)),
            Err(Error::NotFound(_)) => Ok(None),
            Err(e) => Err(e),
        }
    }
    /// Fence decisions based on resource existence (POST) or a prior disposition (PUT/PATCH).
    pub async fn snapshot(&self, cluster: &str, tenant: &str, integration: &str, upstream: &str)
        -> Result<(Option<ExternalSubject>, Condition)> {
        let key = Self::key(cluster, tenant, integration, upstream)?;
        match self.backend.get(&key).await {
            Ok(item) => Ok((Some(self.accepted(&item).await?), Condition::Revision { key, revision: item.revision })),
            Err(Error::NotFound(_)) => Ok((None, Condition::Absent { key })),
            Err(error) => Err(error),
        }
    }
    /// Resolve the exact accepted workforce binding named by a managed connector owner.
    /// The returned subject-record revision must be carried into session issuance.
    pub async fn login_binding(
        &self,
        owner: &str,
        upstream_id: &str,
    ) -> Result<(ExternalSubject, Condition)> {
        let (cluster, tenant, integration) = super::login::owner_coordinates(owner)?;
        let key = Self::key(&cluster, &tenant, &integration, upstream_id)?;
        let item = self
            .backend
            .get(&key)
            .await
            .map_err(|error| match error {
                Error::NotFound(_) => Error::access_denied("workforce subject is not enrolled"),
                other => other,
            })?;
        let value = self.accepted(&item).await?;
        if value.disposition != SubjectDisposition::Active {
            return Err(Error::access_denied("workforce subject is not active"));
        }
        let integration_state = super::get(
            &self.backend, &self.audit, &cluster, &tenant, &integration,
        ).await?.ok_or_else(|| Error::access_denied("integration is unavailable"))?;
        if integration_state.lifecycle != super::Lifecycle::Active
            || !integration_state.enabled
            || value.integration_generation != integration_state.generation
        {
            return Err(Error::access_denied("workforce subject belongs to an inactive enrollment"));
        }
        Ok((
            value,
            Condition::Revision { key: item.key, revision: item.revision },
        ))
    }
    /// Return accepted bindings for one immutable integration. Callers still apply
    /// their own authorization and pagination to the returned, redacted observations.
    pub async fn list(
        &self,
        cluster: &str,
        tenant: &str,
        integration: &str,
    ) -> Result<Vec<ExternalSubject>> {
        let prefix = format!(
            "{PREFIX}{}/{}/{}/",
            Self::component(cluster)?,
            Self::component(tenant)?,
            Self::component(integration)?
        );
        let mut out = Vec::new();
        // Components are hex, so 'g' sorts strictly after any component byte.
        for item in self.backend.get_range(&prefix, &format!("{prefix}g"), 0).await? {
            let value = self.accepted(&item).await?;
            if value.cluster == cluster
                && value.tenant == tenant
                && value.integration_id == integration
            {
                out.push(value);
            }
        }
        Ok(out)
    }


    /// Observe one immutable upstream ID. Subjects are allocated in a dedicated namespace; callers
    /// cannot select a local username or protected administrator as the account subject.
    ///
    /// Inactive observations install the account denial through AccountLifecycle only after the
    /// accepted binding snapshot has been validated.
    pub async fn observe(&self, request: Observation<'_>) -> Result<ExternalSubject> {
        let Observation {
            target: SubjectTarget { cluster, tenant, integration, upstream_id },
            login_alias,
            active,
            requester_eligible,
            actor,
            operation_id,
            caller_checks,
        } = request;
        self.observe_fenced(Observation {
            target: SubjectTarget { cluster, tenant, integration, upstream_id },
            login_alias,
            active,
            requester_eligible,
            actor,
            operation_id,
            caller_checks,
        }).await
    }

    /// Apply an observation only while all caller-owned predicates remain true.
    pub async fn observe_fenced(&self, request: Observation<'_>) -> Result<ExternalSubject> {
        let Observation {
            target: SubjectTarget { cluster, tenant, integration, upstream_id },
            login_alias,
            active,
            requester_eligible,
            actor,
            operation_id,
            mut caller_checks,
        } = request;
        if actor.is_empty() || operation_id.is_empty() {
            return Err(Error::bad_parameter("subject observation identity is required"));
        }
        let (integration_state, fence) = super::accepted_snapshot(
            &self.backend, &self.audit, cluster, tenant, integration,
        ).await?.ok_or_else(|| Error::access_denied("integration is unavailable"))?;
        if integration_state.lifecycle != super::Lifecycle::Active || !integration_state.enabled {
            return Err(Error::access_denied("integration is not active"));
        }
        caller_checks.push(fence);
        let integration_generation = integration_state.generation;
        let key = Self::key(cluster, tenant, integration, upstream_id)?;
        let subject = Self::subject_for(&key);
        let current = match self.backend.get(&key).await {
            Ok(item) => Some((item.clone(), self.accepted(&item).await?)),
            Err(Error::NotFound(_)) => None,
            Err(e) => return Err(e),
        };
        if active && current.as_ref().is_some_and(|(_, r)| r.disposition != SubjectDisposition::Active) {
            return Err(Error::access_denied("a denied subject requires verified reactivation"));
        }
        let previous = current.as_ref().map(|(_, record)| record);
        let denied = current.as_ref().filter(|(_, r)| !active && r.disposition == SubjectDisposition::Denied);
        let denied_alias_update = denied.is_some_and(|(_,r)| login_alias.as_ref().is_some_and(|new| Some(new) != r.login_alias.as_ref()));
        if let Some((observed, record)) = denied.filter(|_| !denied_alias_update) {
            let mut checks = caller_checks;
            checks.extend(self.denial_checks(record, observed).await?);
            self.backend.watermark(&checks).await?;
            return Ok(record.clone());
        }
        let generation = previous.map(|record| record.denial_generation).unwrap_or(0);
        let denial_generation = if active || denied_alias_update {
            generation
        } else {
            generation.checked_add(1).ok_or_else(|| Error::bad_parameter("denial generation exhausted"))?
        };
        let kind = if denied_alias_update { "okta.subject.renamed" } else if active { "okta.subject.observed" } else { "okta.subject.denied" };
        let event = AuditEvent::new(kind)
            .for_operation(operation_id, "commit").with("actor", actor)
            .with("cluster", cluster).with("tenant", tenant).with("integration", integration)
            .with("upstream_id", upstream_id).with("subject", &subject)
            .with("denial_generation", denial_generation.to_string());
        let value = ExternalSubject {
            cluster: cluster.into(), tenant: tenant.into(), integration_id: integration.into(),
            upstream_id: upstream_id.into(), integration_generation, subject,
            login_alias: login_alias.or_else(|| previous.and_then(|r| r.login_alias.clone())),
            requester_eligible: active && requester_eligible.or_else(|| previous.map(|r| r.requester_eligible)).unwrap_or(false),
            disposition: if active { SubjectDisposition::Active } else { SubjectDisposition::Denied },
            denial_generation,
            observed_at: SystemTime::now(),
            release_ref: event.release_ref(),
            denial_release_ref: if active {
                None
            } else if denied_alias_update {
                previous.map(|r| r.denial_release_ref.as_ref().unwrap_or(&r.release_ref).clone())
            } else {
                Some(event.release_ref())
            },
        };
        let mut checks = caller_checks;
        checks.push(match current.as_ref() {
            Some((item, _)) => Condition::Revision { key: item.key.clone(), revision: item.revision.clone() },
            None => Condition::Absent { key: key.clone() },
        });
        if denied_alias_update {
            if let Some((observed, record)) = current.as_ref() {
                checks.extend(self.denial_checks(record, observed).await?);
            }
        } else if !active {
            let account_key = pw_locks::revocation::account_key(&value.subject);
            match self.backend.get(&account_key).await {
                Ok(_) => return Err(Error::access_denied("account is already deactivated")),
                Err(Error::NotFound(_)) => checks.push(Condition::Absent { key: account_key }),
                Err(error) => return Err(error),
            }
        }
        let mut writes = vec![Mutation::Put(Item::new(key, Self::encode(&value)?))];
        self.reserve_alias(&value, previous, &mut checks, &mut writes).await?;
        let batch = Batch { operation_id: operation_id.into(), checks: checks.clone(), writes };
        let intent = AuditIntent::new(event, checks, None);
        if active || denied_alias_update {
            self.audit.commit(intent, batch).await?;
        } else {
            let binding = Self::encode(&(cluster, tenant, integration, upstream_id, &value.login_alias))?;
            self.lifecycle.deny_prepared(&value.subject, &binding, intent, async { Ok(batch) }).await?;
        }
        Ok(value)
    }
    /// Reactivate only the exact denied immutable binding after an authorized,
    /// generation-matched decision. Clearing the account tombstone is performed
    /// by AccountLifecycle in the same batch as the new observation.
    pub async fn reactivate(&self, request: Reactivation<'_>) -> Result<ExternalSubject> {
        let Reactivation {
            target,
            login_alias,
            requester_eligible,
            expected_denial_generation,
            authority,
            operation_id,
            caller_checks,
        } = request;
        self.reactivate_fenced(Reactivation {
            target,
            login_alias,
            requester_eligible,
            expected_denial_generation,
            authority,
            operation_id,
            caller_checks,
        }).await
    }
    pub async fn reactivate_fenced(&self, request: Reactivation<'_>) -> Result<ExternalSubject> {
        let Reactivation {
            target: SubjectTarget { cluster, tenant, integration, upstream_id },
            login_alias,
            requester_eligible,
            expected_denial_generation,
            authority,
            operation_id,
            caller_checks,
        } = request;
        if operation_id.is_empty() {
            return Err(Error::bad_parameter("subject reactivation identity is required"));
        }
        let (integration_state, fence) = super::accepted_snapshot(
            &self.backend, &self.audit, cluster, tenant, integration,
        ).await?.ok_or_else(|| Error::access_denied("integration is unavailable"))?;
        if integration_state.lifecycle != super::Lifecycle::Active || !integration_state.enabled {
            return Err(Error::access_denied("integration is not active"));
        }
        let admission = authority.authorize(
            &self.backend, super::Privilege::Reactivate, cluster, tenant, integration,
        ).await?;
        let key = Self::key(cluster, tenant, integration, upstream_id)?;
        let item = self.backend.get(&key).await.map_err(|error| match error {
            Error::NotFound(_) => Error::access_denied("subject has no denial"),
            other => other,
        })?;
        let current = self.accepted(&item).await?;
        if current.disposition != SubjectDisposition::Denied {
            return Err(Error::access_denied("subject is not denied and cannot be reactivated"));
        }
        if current.denial_generation != expected_denial_generation {
            return Err(Error::access_denied("subject denial generation is stale"));
        }
        let value = ExternalSubject {
            cluster: cluster.into(), tenant: tenant.into(), integration_id: integration.into(),
            upstream_id: upstream_id.into(), integration_generation: integration_state.generation,
            subject: current.subject.clone(),
            login_alias: login_alias.or_else(|| current.login_alias.clone()),
            requester_eligible: requester_eligible.unwrap_or(current.requester_eligible),
            disposition: SubjectDisposition::Active,
            denial_generation: current.denial_generation,
            observed_at: SystemTime::now(),
            release_ref: AuditEvent::new("okta.subject.reactivated")
                .for_operation(operation_id, "commit").release_ref(),
            denial_release_ref: None,
        };
        let recovery = self.denial_checks(&current, &item).await?;
        let mut checks = caller_checks;
        checks.push(fence);
        checks.extend(recovery);
        let mut writes = vec![Mutation::Put(Item::new(key, Self::encode(&value)?))];
        self.reserve_alias(&value, Some(&current), &mut checks, &mut writes).await?;
        let batch = Batch {
            operation_id: operation_id.into(), checks: checks.clone(), writes,
        };
        admission.commit(|conditions| async {
            self.lifecycle.reactivate_external(
                &current.subject,
                match current.denial_release_ref.as_ref() {
                    Some(reference) => reference,
                    None => &current.release_ref,
                },
                authority.actor(), operation_id,
                [conditions, checks.clone()].concat(), async { Ok(batch) },
            ).await
        }).await?;
        Ok(value)
    }
    /// Install restrictive subject/account cutoffs for every active workforce subject while
    /// an enrollment is paused or disabled. Existing denial records are preserved.
    pub(super) async fn deny_paused(
        &self,
        ctx: &super::governance::Governance<'_>,
    ) -> Result<()> {
        let (integration, admission) = ctx.lifecycle_admit(super::Privilege::Cleanup).await?;
        if matches!(integration.lifecycle, super::Lifecycle::Active) {
            return Err(Error::access_denied("integration is not paused"));
        }
        let prefix = format!(
            "{PREFIX}{}/{}/{}/",
            Self::component(&integration.cluster)?,
            Self::component(&integration.tenant)?,
            Self::component(&integration.integration_id)?,
        );
        let items = self.backend.get_range(&prefix, &format!("{prefix}g"), 0).await?;
        for item in items {
            let current = self.accepted(&item).await?;
            match current.disposition {
                SubjectDisposition::Denied => {
                    // A durable denial can predate the serving guard's stop acknowledgement.
                    let conditions = self.denial_checks(&current, &item).await?;
                    let mut fence = admission.clone();
                    fence.add_conditions(conditions);
                    fence.commit(|checks| async move { self.backend.watermark(&checks).await.map(|_| ()) }).await?;
                    continue;
                }
                SubjectDisposition::Ambiguous => return Err(Error::access_denied("ambiguous workforce identity requires review")),
                SubjectDisposition::Active => (),
            }
            if current.integration_generation != integration.generation {
                return Err(Error::access_denied("active subject belongs to another enrollment generation"));
            }
            let operation_id = crate::random_token()?;
            let event = AuditEvent::new("okta.subject.paused")
                .with("actor", ctx.actor())
                .with("cluster", &integration.cluster)
                .with("tenant", &integration.tenant)
                .with("integration", &integration.integration_id)
                .with("upstream_id", &current.upstream_id)
                .for_operation(&operation_id, "commit");
            let denied = ExternalSubject {
                disposition: SubjectDisposition::Denied,
                requester_eligible: false,
                denial_generation: current.denial_generation
                    .checked_add(1)
                    .ok_or_else(|| Error::bad_parameter("denial generation exhausted"))?,
                observed_at: SystemTime::now(),
                release_ref: event.release_ref(),
                ..current.clone()
            };
            let binding = Self::encode(&(
                &integration.cluster,
                &integration.tenant,
                &integration.integration_id,
                &current.upstream_id,
                &denied.login_alias,
            ))?;
            admission.clone().commit(|mut checks| async move {
                checks.push(Condition::Revision { key: item.key.clone(), revision: item.revision });
                // Never replace an independent account tombstone with this integration's denial.
                checks.push(Condition::Absent { key: pw_locks::revocation::account_key(&current.subject) });
                let batch = Batch {
                    operation_id,
                    checks: checks.clone(),
                    writes: vec![Mutation::Put(Item::new(item.key, Self::encode(&denied)?))],
                };
                self.lifecycle.deny_prepared(&current.subject, &binding,
                    AuditIntent::new(event, checks, None), async { Ok(batch) }).await
            }).await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_audit::BackendLog;
    use pw_backend::MemoryBackend;

    #[tokio::test]
    async fn immutable_id_allocates_non_local_subject() -> Result<()> {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
        let integration = super::super::tests::integration();
        let operator = super::super::tests::operator(
            backend.clone(),
            audit.clone(),
            vec![pw_rbac::Action::OktaPublish],
            vec!["okta-operator".into()],
        )
        .await?;
        super::super::put(
            &backend,
            &audit,
            super::super::Integration {
                cluster: "c".into(),
                tenant: "t".into(),
                integration_id: "i".into(),
                ..integration
            },
            0,
            &operator,
            "identity-seed",
        )
        .await?;
        let store = SubjectStore::new(backend.clone(), audit.clone())?;
        let first = store.observe(Observation {
            target: SubjectTarget { cluster: "c", tenant: "t", integration: "i", upstream_id: "00u-a" },
            login_alias: Some("old@example.test".into()), active: true, requester_eligible: Some(false),
            actor: "sync", operation_id: "op-1", caller_checks: Vec::new(),
        }).await?;
        let second = store.observe(Observation {
            target: SubjectTarget { cluster: "c", tenant: "t", integration: "i", upstream_id: "00u-a" },
            login_alias: Some("new@example.test".into()), active: true, requester_eligible: Some(false),
            actor: "sync", operation_id: "op-2", caller_checks: Vec::new(),
        }).await?;
        assert_eq!(first.subject, second.subject);
        assert!(first.subject.starts_with("okta:"));
        assert_eq!(second.login_alias.as_deref(), Some("new@example.test"));
        let owner = "/okta/integrations/63/74/69"; // c/t/i, encoded as in a published connector
        assert_eq!(store.login_binding(owner, "00u-a").await?.0.subject, first.subject);
        assert!(store.login_binding(owner, "new@example.test").await.is_err());
        use pw_locks::revocation::{enroll_guard, subject_conditions};
        let before_denial = subject_conditions(&backend, &first.subject).await?;
        let guard = enroll_guard(&backend, &first.subject, before_denial.clone()).await?;
        assert!(store.observe(Observation {
            target: SubjectTarget { cluster: "c", tenant: "t", integration: "i", upstream_id: "00u-a" },
            login_alias: None, active: false, requester_eligible: Some(true),
            actor: "sync", operation_id: "op-3", caller_checks: Vec::new(),
        }).await.is_err());
        let store = SubjectStore::new(backend.clone(), audit.clone())?;
        let denied = store.get("c", "t", "i", "00u-a").await?
            .ok_or_else(|| Error::internal("missing restrictive observation"))?;
        let tombstone = backend
            .get(&pw_locks::revocation::account_key(&first.subject))
            .await?;
        assert_eq!(denied.disposition, SubjectDisposition::Denied);
        assert!(!denied.requester_eligible);
        assert_eq!(
            denied.release_ref,
            serde_json::from_slice::<ReleaseRef>(&tombstone.value)
                .map_err(|_| Error::internal("bad tombstone"))?
        );
        assert!(store.login_binding(owner, "00u-a").await.is_err());
        // A duplicate cannot acknowledge a serving owner that the first request failed to drain.
        assert!(store.observe(Observation {
            target: SubjectTarget { cluster: "c", tenant: "t", integration: "i", upstream_id: "00u-a" },
            login_alias: None, active: false, requester_eligible: Some(true),
            actor: "sync", operation_id: "op-repeat", caller_checks: Vec::new(),
        }).await.is_err());
        assert!(store.observe(Observation {
            target: SubjectTarget { cluster: "c", tenant: "t", integration: "i", upstream_id: "00u-a" },
            login_alias: None, active: true, requester_eligible: Some(true),
            actor: "sync", operation_id: "op-4", caller_checks: Vec::new(),
        }).await.is_err());
        let operator = super::super::tests::operator(
            backend.clone(), audit.clone(), vec![pw_rbac::Action::OktaReview], vec!["okta-operator".into()]
        ).await?;
        assert!(store.reactivate(Reactivation {
            target: SubjectTarget { cluster: "c", tenant: "t", integration: "i", upstream_id: "00u-a" },
            login_alias: None, requester_eligible: Some(true), expected_denial_generation: denied.denial_generation,
            authority: &operator, operation_id: "no-recovery-privilege", caller_checks: Vec::new(),
        }).await.is_err());
        let operator = super::super::tests::operator(
            backend.clone(), audit.clone(), vec![pw_rbac::Action::OktaReactivate], vec!["okta-operator".into()]
        ).await?;
        assert!(store.reactivate(Reactivation {
            target: SubjectTarget { cluster: "c", tenant: "t", integration: "i", upstream_id: "00u-a" },
            login_alias: None, requester_eligible: Some(true), expected_denial_generation: 0,
            authority: &operator, operation_id: "stale-generation", caller_checks: Vec::new(),
        }).await.is_err());
        assert!(store.reactivate(Reactivation {
            target: SubjectTarget { cluster: "c", tenant: "t", integration: "i", upstream_id: "00u-a" },
            login_alias: None, requester_eligible: Some(true), expected_denial_generation: denied.denial_generation,
            authority: &operator, operation_id: "serving-owner-not-stopped", caller_checks: Vec::new(),
        }).await.is_err());
        guard.acknowledge_stopped(&backend).await?;
        let repeated = store.observe(Observation {
            target: SubjectTarget { cluster: "c", tenant: "t", integration: "i", upstream_id: "00u-a" },
            login_alias: None, active: false, requester_eligible: Some(true),
            actor: "sync", operation_id: "op-repeat-after-stop", caller_checks: Vec::new(),
        }).await?;
        assert_eq!(repeated.denial_generation, denied.denial_generation);
        assert_eq!(repeated.login_alias, denied.login_alias);
        let active = store
            .reactivate(Reactivation {
                target: SubjectTarget { cluster: "c", tenant: "t", integration: "i", upstream_id: "00u-a" },
                login_alias: Some("restored@example.test".into()), requester_eligible: Some(true),
                expected_denial_generation: denied.denial_generation, authority: &operator,
                operation_id: "op-5", caller_checks: Vec::new(),
            })
            .await?;
        assert_eq!(active.subject, denied.subject);
        assert_eq!(active.disposition, SubjectDisposition::Active);
        assert!(active.requester_eligible);
        assert!(enroll_guard(&backend, &active.subject, before_denial).await.is_err());
        let fresh = enroll_guard(&backend, &active.subject, vec![]).await?;
        fresh.acknowledge_stopped(&backend).await?;
        assert!(store
            .reactivate(Reactivation {
                target: SubjectTarget { cluster: "c", tenant: "t", integration: "i", upstream_id: "00u-a" },
                login_alias: None, requester_eligible: Some(false),
                expected_denial_generation: denied.denial_generation, authority: &operator,
                operation_id: "op-6", caller_checks: Vec::new(),
            })
            .await
            .is_err());
        Ok(())
    }
}
