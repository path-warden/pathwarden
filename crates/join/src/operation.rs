use crate::{Granted, JoinCtx};
use pw_audit::{events, AuditEvent, AuditIntent, Log, ReleaseRef};
use pw_backend::{Backend, Batch, Condition, Item, Mutation};
use pw_errs::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const PREFIX: &str = "/join/operations/";
const USED_PREFIX: &str = "/join_tokens/used/";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JoinOperationState {
    Pending,
    EffectStarted,
    Committed,
    Failed,
    Indeterminate,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinPublicOutcome {
    pub cert_pem: String,
    pub ca_cert_pem: String,
    pub credential_id: String,
    pub expires: SystemTime,
    pub signing_release: ReleaseRef,
    #[serde(default)]
    pub release_checks: Vec<Condition>,
}

#[derive(Debug, Clone)]
pub struct PreparedJoin {
    pub(crate) granted: Granted,
    pub(crate) actor: String,
    pub(crate) request_hash: String,
    pub(crate) token_hash: String,
    pub(crate) source: Source,
    pub(crate) source_expires: Option<SystemTime>,
    pub(crate) delegated_subject: Option<String>,
    authority_checks: Vec<Condition>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Source {
    Static {
        single_use: bool,
        authority_key: String,
        authority_revision: String,
    },
    Dynamic {
        single_use: bool,
        revision: String,
    },
}

impl PreparedJoin {
    pub(crate) fn static_source(
        granted: Granted,
        ctx: &JoinCtx,
        single_use: bool,
        authority_key: String,
        authority_revision: String,
        expires: Option<SystemTime>,
    ) -> Self {
        Self {
            granted,
            actor: ctx.actor(),
            request_hash: request_hash(ctx),
            token_hash: digest(&ctx.token),
            source: Source::Static {
                single_use,
                authority_key,
                authority_revision,
            },
            source_expires: expires,
            delegated_subject: None,
            authority_checks: Vec::new(),
        }
    }

    pub(crate) fn dynamic_source(
        granted: Granted,
        actor: String,
        request_hash: String,
        token: &str,
        single_use: bool,
        revision: String,
        expires: Option<u64>,
    ) -> Result<Self> {
        let source_expires = expires
            .map(|seconds| {
                UNIX_EPOCH
                    .checked_add(Duration::from_secs(seconds))
                    .ok_or_else(|| Error::access_denied("join source expiry overflow"))
            })
            .transpose()?;
        Ok(Self {
            granted,
            actor,
            request_hash,
            token_hash: digest(token),
            source: Source::Dynamic {
                single_use,
                revision,
            },
            source_expires,
            delegated_subject: None,
            authority_checks: Vec::new(),
        })
    }

    pub fn granted(&self) -> &Granted {
        &self.granted
    }

    pub fn delegated_subject(&self) -> Option<&str> {
        self.delegated_subject.as_deref()
    }

    pub fn with_authority(mut self, checks: Vec<Condition>) -> Self {
        self.authority_checks.extend(checks);
        self
    }

}

impl std::ops::Deref for PreparedJoin {
    type Target = Granted;
    fn deref(&self) -> &Granted {
        &self.granted
    }
}

#[derive(Debug, Clone)]
pub struct JoinOperation {
    record: Stored,
}

impl JoinOperation {
    pub fn operation_id(&self) -> &str {
        &self.record.operation_id
    }
    pub fn actor(&self) -> &str {
        &self.record.actor
    }
    pub fn request_hash(&self) -> &str {
        &self.record.request_hash
    }
    pub fn state(&self) -> JoinOperationState {
        self.record.state
    }
    pub fn granted(&self) -> &Granted {
        &self.record.granted
    }
    pub fn instance_id(&self) -> Option<&str> {
        self.record.instance_id.as_deref()
    }
    pub fn delegated_subject(&self) -> Option<&str> {
        self.record.delegated_subject.as_deref()
    }
    pub fn created(&self) -> SystemTime {
        self.record.created
    }
    pub fn expires(&self) -> SystemTime {
        self.record.expires
    }
    pub fn ttl(&self) -> Duration {
        self.record.ttl
    }
    pub fn release_ref(&self) -> &ReleaseRef {
        &self.record.release_ref
    }
    pub fn outcome(&self) -> Option<&JoinPublicOutcome> {
        self.record.outcome.as_ref()
    }
    pub fn authority_checks(&self) -> &[Condition] {
        &self.record.authority_checks
    }
    pub(crate) fn token_hash(&self) -> &str {
        &self.record.token_hash
    }
    pub(crate) fn source_is_single_use(&self) -> bool {
        match self.record.source {
            Source::Static { single_use, .. } | Source::Dynamic { single_use, .. } => single_use,
        }
    }
    pub(crate) fn source_revision(&self) -> &str {
        match &self.record.source {
            Source::Static {
                authority_revision, ..
            } => authority_revision,
            Source::Dynamic { revision, .. } => revision,
        }
    }
    pub(crate) fn source_authority_key(&self) -> Option<&str> {
        match &self.record.source {
            Source::Static { authority_key, .. } => Some(authority_key),
            Source::Dynamic { .. } => None,
        }
    }
    pub(crate) fn has_accepted_effect(&self) -> bool {
        self.record.accepted && self.record.effect_release.is_some()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Stored {
    operation_id: String,
    actor: String,
    request_hash: String,
    token_hash: String,
    state: JoinOperationState,
    accepted: bool,
    granted: Granted,
    instance_id: Option<String>,
    delegated_subject: Option<String>,
    authority_checks: Vec<Condition>,
    created: SystemTime,
    expires: SystemTime,
    ttl: Duration,
    release_ref: ReleaseRef,
    source: Source,
    outcome: Option<JoinPublicOutcome>,
    intent_release: Option<ReleaseRef>,
    effect_release: Option<ReleaseRef>,
    terminal_release: Option<ReleaseRef>,
    commit_batch_hash: Option<String>,
}

pub struct JoinOperationStore {
    backend: Arc<dyn Backend>,
    audit: Arc<dyn Log>,
}

impl JoinOperationStore {
    pub fn new(backend: Arc<dyn Backend>, audit: Arc<dyn Log>) -> Result<Self> {
        if !audit.is_bound_to(backend.as_ref()) {
            return Err(Error::bad_parameter(
                "audit log is bound to a different backend",
            ));
        }
        Ok(Self { backend, audit })
    }

    fn key(id: &str) -> String {
        format!("{PREFIX}{}", digest(id))
    }

    fn item(record: &Stored) -> Result<Item> {
        let value = serde_json::to_vec(record)
            .map_err(|error| Error::internal(format!("join operation encode: {error}")))?;
        // Operation IDs remain non-reusable after source and credential expiry.
        Ok(Item::new(Self::key(&record.operation_id), value))
    }

    async fn load(&self, id: &str) -> Result<(Item, Stored)> {
        let item = self.backend.get(&Self::key(id)).await?;
        let record: Stored = serde_json::from_slice(&item.value)
            .map_err(|_| Error::access_denied("invalid join operation"))?;
        if record.operation_id != id {
            return Err(Error::access_denied("join operation key mismatch"));
        }
        Ok((item, record))
    }

    async fn verify_record(&self, item: &Item, record: &Stored) -> Result<()> {
        if !record.accepted {
            if record.state == JoinOperationState::Pending
                && record.outcome.is_none()
                && record.effect_release.is_none()
                && record.terminal_release.is_none()
            {
                // A raw proposal is diagnostic state, never effect authorization.
                return Ok(());
            }
            return Err(Error::access_denied("unaccepted join transition"));
        }
        let release = match record.state {
            JoinOperationState::Pending => record.intent_release.as_ref(),
            JoinOperationState::EffectStarted => record.effect_release.as_ref(),
            JoinOperationState::Committed => Some(&record.release_ref),
            JoinOperationState::Failed | JoinOperationState::Indeterminate => {
                record.terminal_release.as_ref()
            }
        }
        .ok_or_else(|| Error::access_denied("join receipt unavailable"))?;
        let receipt = self.audit.check_release(release).await?;
        if receipt.operation_id != record.operation_id
            || item.revision.is_empty()
            || receipt.committed_revision != item.revision
        {
            return Err(Error::access_denied("join operation release mismatch"));
        }
        Ok(())
    }

    async fn check_authority(&self, record: &Stored) -> Result<()> {
        if record.authority_checks.is_empty() {
            return Err(Error::access_denied("join account authority is missing"));
        }
        match self.backend.watermark(&record.authority_checks).await {
            Ok(_) => Ok(()),
            Err(Error::AlreadyExists(_) | Error::NotFound(_)) => {
                Err(Error::access_denied("join account authority changed"))
            }
            Err(error) => Err(error),
        }
    }

    pub async fn lookup(&self, id: &str, ctx: &JoinCtx) -> Result<Option<JoinOperation>> {
        ctx.validate()?;
        let (item, record) = match self.load(id).await {
            Ok(value) => value,
            Err(Error::NotFound(_)) => return Ok(None),
            Err(error) => return Err(error),
        };
        if record.actor != ctx.actor() {
            return Err(Error::access_denied("join operation not authorized"));
        }
        if record.request_hash != request_hash(ctx) {
            return Err(Error::already_exists("join operation request conflicts"));
        }
        self.check_authority(&record).await?;
        if SystemTime::now() >= record.expires {
            let terminal = match record.state {
                JoinOperationState::Pending => Some(JoinOperationState::Failed),
                JoinOperationState::EffectStarted => Some(JoinOperationState::Indeterminate),
                _ => None,
            };
            if let Some(state) = terminal {
                return Ok(Some(
                    self.mark_terminal(&JoinOperation { record }, state).await?,
                ));
            }
        }
        self.verify_record(&item, &record).await?;
        Ok(Some(JoinOperation { record }))
    }

    pub async fn begin(
        &self,
        id: &str,
        ctx: &JoinCtx,
        prepared: PreparedJoin,
        ttl: Duration,
    ) -> Result<JoinOperation> {
        ctx.validate()?;
        if id.is_empty()
            || prepared.actor != ctx.actor()
            || prepared.request_hash != request_hash(ctx)
            || ttl.is_zero()
        {
            return Err(Error::access_denied("join preparation mismatch"));
        }
        let (item, record) = match self.load(id).await {
            Ok(value) => value,
            Err(Error::NotFound(_)) => {
                let mut authority_checks = prepared.authority_checks;
                let mut account_checks =
                    pw_locks::revocation::subject_conditions(&self.backend, ctx.target.name())
                        .await?;
                if let Some(subject) = prepared.delegated_subject.as_deref() {
                    if subject != ctx.target.name() {
                        account_checks.extend(
                            pw_locks::revocation::subject_conditions(&self.backend, subject)
                                .await?,
                        );
                    }
                }
                for check in account_checks {
                    if !authority_checks.contains(&check) {
                        authority_checks.push(check);
                    }
                }
                let now = SystemTime::now();
                let requested = now
                    .checked_add(ttl)
                    .ok_or_else(|| Error::bad_parameter("join ttl overflow"))?;
                let record = Stored {
                    operation_id: id.into(),
                    actor: prepared.actor.clone(),
                    request_hash: prepared.request_hash.clone(),
                    token_hash: prepared.token_hash.clone(),
                    state: JoinOperationState::Pending,
                    accepted: false,
                    granted: prepared.granted.clone(),
                    instance_id: if !matches!(ctx.target, crate::JoinTarget::TrustedCluster(_)) {
                        Some(nonce()?)
                    } else {
                        None
                    },
                    delegated_subject: prepared.delegated_subject.clone(),
                    authority_checks,
                    created: now,
                    expires: prepared
                        .source_expires
                        .map_or(requested, |expiry| expiry.min(requested)),
                    ttl,
                    source: prepared.source.clone(),
                    outcome: None,
                    release_ref: ReleaseRef {
                        operation_id: id.into(),
                        phase: "join.outcome".into(),
                    },
                    intent_release: None,
                    effect_release: None,
                    terminal_release: None,
                    commit_batch_hash: None,
                };
                // Freeze every nondeterministic byte before BackendLog prepares its fingerprint.
                match self.backend.create(Self::item(&record)?).await {
                    Ok(item) => (item, record),
                    Err(Error::AlreadyExists(_)) => self.load(id).await?,
                    Err(error) => return Err(error),
                }
            }
            Err(error) => return Err(error),
        };
        if record.actor != prepared.actor || record.token_hash != prepared.token_hash {
            return Err(Error::access_denied("join operation not authorized"));
        }
        if record.request_hash != prepared.request_hash || record.ttl != ttl {
            return Err(Error::already_exists("join operation request conflicts"));
        }
        if record.granted != prepared.granted
            || record.source != prepared.source
            || record.delegated_subject != prepared.delegated_subject
        {
            return Err(Error::access_denied("join operation authority changed"));
        }
        self.check_authority(&record).await?;
        self.accept_intent(item, record).await
    }

    async fn accept_intent(&self, item: Item, mut record: Stored) -> Result<JoinOperation> {
        if record.accepted {
            self.verify_record(&item, &record).await?;
            return Ok(JoinOperation { record });
        }
        self.verify_record(&item, &record).await?;
        if SystemTime::now() >= record.expires {
            return self
                .mark_terminal(&JoinOperation { record }, JoinOperationState::Failed)
                .await;
        }
        if matches!(
            record.source,
            Source::Static {
                single_use: true,
                ..
            }
        ) {
            match self
                .backend
                .get(&format!("{USED_PREFIX}{}", record.token_hash))
                .await
            {
                Ok(_) => {
                    self.mark_terminal(&JoinOperation { record }, JoinOperationState::Failed)
                        .await?;
                    return Err(Error::access_denied("token_already_used"));
                }
                Err(Error::NotFound(_)) => {}
                Err(error) => return Err(error),
            }
        }
        let (source_checks, _) = Self::source_checks(&record);
        record.accepted = true;
        record.intent_release = Some(ReleaseRef {
            operation_id: record.operation_id.clone(),
            phase: "join.intent".into(),
        });
        let event = AuditEvent::new("join.intent")
            .for_operation(&record.operation_id, "join.intent")
            .with("actor", record.actor.clone())
            .with("request_hash", record.request_hash.clone());
        let mut checks = source_checks.clone();
        checks.push(Condition::Revision {
            key: item.key,
            revision: item.revision,
        });
        self.audit
            .commit(
                AuditIntent::new(event, source_checks, Some(record.expires)),
                Batch {
                    operation_id: format!("join:intent:{}", record.operation_id),
                    checks,
                    writes: vec![Mutation::Put(Self::item(&record)?)],
                },
            )
            .await?;
        let (item, record) = self.load(&record.operation_id).await?;
        self.verify_record(&item, &record).await?;
        Ok(JoinOperation { record })
    }

    fn source_checks(record: &Stored) -> (Vec<Condition>, Vec<Mutation>) {
        let mut checks = record.authority_checks.clone();
        let mut writes = Vec::new();
        match &record.source {
            Source::Static {
                authority_key,
                authority_revision,
                single_use,
            } => {
                checks.push(Condition::Revision {
                    key: authority_key.clone(),
                    revision: authority_revision.clone(),
                });
                if *single_use {
                    let key = format!("{USED_PREFIX}{}", record.token_hash);
                    checks.push(Condition::Absent { key: key.clone() });
                    writes.push(Mutation::Put(Item::new(
                        key,
                        record.operation_id.as_bytes().to_vec(),
                    )));
                }
            }
            Source::Dynamic {
                revision,
                single_use,
            } => {
                let key = format!("/node_join_tokens/{}", record.token_hash);
                checks.push(Condition::Revision {
                    key: key.clone(),
                    revision: revision.clone(),
                });
                if *single_use {
                    writes.push(Mutation::Delete {
                        key,
                        expected_revision: Some(revision.clone()),
                    });
                }
            }
        }
        (checks, writes)
    }

    fn consumed(record: Stored) -> Result<JoinOperation> {
        match record.state {
            JoinOperationState::EffectStarted => Ok(JoinOperation { record }),
            JoinOperationState::Committed | JoinOperationState::Indeterminate => {
                Err(Error::indeterminate(record.operation_id))
            }
            JoinOperationState::Pending | JoinOperationState::Failed => {
                Err(Error::access_denied("join effect is not authorized"))
            }
        }
    }

    pub async fn consume(&self, operation: &JoinOperation) -> Result<JoinOperation> {
        let (item, record) = self.load(operation.operation_id()).await?;
        if SystemTime::now() >= record.expires
            && matches!(
                record.state,
                JoinOperationState::Pending | JoinOperationState::EffectStarted
            )
        {
            let state = if record.state == JoinOperationState::Pending {
                JoinOperationState::Failed
            } else {
                JoinOperationState::Indeterminate
            };
            let terminal = self.mark_terminal(&JoinOperation { record }, state).await?;
            return Self::consumed(terminal.record);
        }
        self.check_authority(&record).await?;
        if record.state != JoinOperationState::Pending {
            self.verify_record(&item, &record).await?;
            return Self::consumed(record);
        }
        if !record.accepted {
            self.accept_intent(item, record).await?;
        } else {
            self.verify_record(&item, &record).await?;
        }
        let (item, mut record) = self.load(operation.operation_id()).await?;
        if record.state != JoinOperationState::Pending {
            self.verify_record(&item, &record).await?;
            return Self::consumed(record);
        }
        self.verify_record(&item, &record).await?;
        let (mut checks, mut writes) = Self::source_checks(&record);
        // Mutated source preconditions belong only to the transaction. Audit bindings
        // establish their postconditions; untouched authority guards remain live at release.
        let guards: Vec<_> = checks
            .iter()
            .filter(|check| {
                let key = match check {
                    Condition::Revision { key, .. }
                    | Condition::Absent { key }
                    | Condition::Present { key } => key,
                };
                !writes.iter().any(|mutation| match mutation {
                    Mutation::Put(item) => &item.key == key,
                    Mutation::Delete { key: deleted, .. } => deleted == key,
                })
            })
            .cloned()
            .collect();
        checks.push(Condition::Revision {
            key: item.key,
            revision: item.revision,
        });
        record.state = JoinOperationState::EffectStarted;
        record.effect_release = Some(ReleaseRef {
            operation_id: record.operation_id.clone(),
            phase: "join.effect".into(),
        });
        writes.push(Mutation::Put(Self::item(&record)?));
        let event = AuditEvent::new("join.effect")
            .for_operation(&record.operation_id, "join.effect")
            .with("request_hash", record.request_hash.clone());
        let result = self
            .audit
            .commit(
                AuditIntent::new(event, guards, Some(record.expires)),
                Batch {
                    operation_id: format!("join:consume:{}", record.operation_id),
                    checks,
                    writes,
                },
            )
            .await;
        match result {
            Ok(_) => {}
            Err(error) => {
                let (item, current) = self.load(operation.operation_id()).await?;
                if current.state != JoinOperationState::EffectStarted {
                    return Err(error);
                }
                self.verify_record(&item, &current).await?;
                return Ok(JoinOperation { record: current });
            }
        }
        let (item, record) = self.load(operation.operation_id()).await?;
        self.verify_record(&item, &record).await?;
        Ok(JoinOperation { record })
    }

    /// Publish the public signer outcome already verified by Auth's Issuer status lookup.
    pub async fn commit(
        &self,
        operation: &JoinOperation,
        outcome: JoinPublicOutcome,
        mut batch: Batch,
    ) -> Result<JoinOperation> {
        let (item, mut record) = self.load(operation.operation_id()).await?;
        self.check_authority(&record).await?;
        let caller_hash = batch.fingerprint()?;
        if record.state == JoinOperationState::Committed {
            if record.outcome.as_ref() != Some(&outcome)
                || record.commit_batch_hash.as_deref() != Some(caller_hash.as_str())
            {
                return Err(Error::access_denied("join outcome replay mismatch"));
            }
            self.verify_record(&item, &record).await?;
            return Ok(JoinOperation { record });
        }
        if record.state != JoinOperationState::EffectStarted {
            return Err(Error::access_denied("join operation effect not started"));
        }
        self.verify_record(&item, &record).await?;
        if outcome.signing_release.operation_id != operation.operation_id()
            || outcome.signing_release.phase != "outcome"
            || outcome.cert_pem.is_empty()
            || outcome.ca_cert_pem.is_empty()
            || outcome.credential_id.is_empty()
            || outcome.expires > record.expires
            || SystemTime::now() >= outcome.expires
        {
            return Err(Error::access_denied("invalid join outcome"));
        }
        let signing = self.audit.check_release(&outcome.signing_release).await?;
        if signing.operation_id != record.operation_id
            || !outcome.release_checks.iter().any(|check| {
                matches!(check,
                Condition::Revision { revision, .. } if revision == &signing.committed_revision)
            })
        {
            return Err(Error::access_denied(
                "signing outcome revision is not fenced",
            ));
        }
        let mut guards = outcome.release_checks.clone();
        guards.extend_from_slice(&record.authority_checks);
        match &record.source {
            Source::Static {
                authority_key,
                authority_revision,
                single_use,
            } => {
                guards.push(Condition::Revision {
                    key: authority_key.clone(),
                    revision: authority_revision.clone(),
                });
                if *single_use {
                    // The marker and EffectStarted row were written in the same transaction.
                    guards.push(Condition::Revision {
                        key: format!("{USED_PREFIX}{}", record.token_hash),
                        revision: item.revision.clone(),
                    });
                }
            }
            Source::Dynamic {
                revision,
                single_use,
            } => {
                let key = format!("/node_join_tokens/{}", record.token_hash);
                guards.push(if *single_use {
                    Condition::Absent { key }
                } else {
                    Condition::Revision {
                        key,
                        revision: revision.clone(),
                    }
                });
            }
        }
        let expires = outcome.expires;
        let mut event = AuditEvent::new(events::DELEGATED_JOIN)
            .for_operation(operation.operation_id(), "join.outcome")
            .with("credential_id", outcome.credential_id.clone())
            .with(
                "method",
                if record.delegated_subject.is_some() {
                    "kubernetes"
                } else {
                    "token"
                },
            );
        if let Some(subject) = &record.delegated_subject {
            event = event.with("subject", subject);
        }
        record.state = JoinOperationState::Committed;
        record.outcome = Some(outcome);
        record.commit_batch_hash = Some(caller_hash);
        batch.operation_id = format!("join:commit:{}", operation.operation_id());
        batch.checks.extend(guards.clone());
        batch.checks.push(Condition::Revision {
            key: item.key,
            revision: item.revision,
        });
        batch.writes.push(Mutation::Put(Self::item(&record)?));
        self.audit
            .commit(AuditIntent::new(event, guards, Some(expires)), batch)
            .await?;
        let (item, record) = self.load(operation.operation_id()).await?;
        self.verify_record(&item, &record).await?;
        Ok(JoinOperation { record })
    }

    pub async fn mark_indeterminate(&self, operation: &JoinOperation) -> Result<JoinOperation> {
        self.mark_terminal(operation, JoinOperationState::Indeterminate)
            .await
    }

    pub async fn mark_failed(&self, operation: &JoinOperation) -> Result<JoinOperation> {
        self.mark_terminal(operation, JoinOperationState::Failed)
            .await
    }

    async fn mark_terminal(
        &self,
        operation: &JoinOperation,
        state: JoinOperationState,
    ) -> Result<JoinOperation> {
        let (item, mut record) = self.load(operation.operation_id()).await?;
        if matches!(
            record.state,
            JoinOperationState::Committed
                | JoinOperationState::Failed
                | JoinOperationState::Indeterminate
        ) {
            self.verify_record(&item, &record).await?;
            return Ok(JoinOperation { record });
        }
        let phase = match state {
            JoinOperationState::Failed => "join.failed",
            JoinOperationState::Indeterminate => "join.indeterminate",
            _ => return Err(Error::bad_parameter("invalid terminal state")),
        };
        record.state = state;
        record.accepted = true;
        record.outcome = None;
        record.commit_batch_hash = None;
        record.terminal_release = Some(ReleaseRef {
            operation_id: operation.operation_id().into(),
            phase: phase.into(),
        });
        let event = AuditEvent::new("join.terminated")
            .for_operation(operation.operation_id(), phase)
            .with("request_hash", record.request_hash.clone());
        // A terminal disposition grants no authority and remains verifiable after expiry.
        self.audit
            .commit(
                AuditIntent::new(event, Vec::new(), None),
                Batch {
                    operation_id: format!("join:{phase}:{}", operation.operation_id()),
                    checks: vec![Condition::Revision {
                        key: item.key,
                        revision: item.revision,
                    }],
                    writes: vec![Mutation::Put(Self::item(&record)?)],
                },
            )
            .await?;
        let (item, record) = self.load(operation.operation_id()).await?;
        self.verify_record(&item, &record).await?;
        Ok(JoinOperation { record })
    }
}

fn digest(value: &str) -> String {
    hex::encode(ring::digest::digest(&ring::digest::SHA256, value.as_bytes()).as_ref())
}

fn nonce() -> Result<String> {
    use ring::rand::SecureRandom;
    let mut bytes = [0; 16];
    ring::rand::SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| Error::internal("join instance randomness unavailable"))?;
    Ok(uuid::Builder::from_random_bytes(bytes)
        .into_uuid()
        .to_string())
}

pub(crate) fn request_hash(ctx: &JoinCtx) -> String {
    let mut input = format!(
        "join-request-v3\0{}\0{}\0{}\0{}",
        ctx.method.as_str().len(),
        ctx.method.as_str(),
        ctx.target.kind_name().len(),
        ctx.target.kind_name()
    );
    input.push_str(&format!(
        "{}\0{}",
        ctx.target.name().len(),
        ctx.target.name()
    ));
    input.push_str(&digest(&ctx.token));
    digest(&input)
}
