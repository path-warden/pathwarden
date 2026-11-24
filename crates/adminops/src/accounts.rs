//! Account denial is one conditional mutation with browser and live-stream revocation.

use pw_audit::{AuditEvent, AuditIntent, Log};
use pw_backend::{Backend, Batch, Condition, Item, Mutation};
use pw_errs::{Error, Result};
use pw_locks::revocation::{account_key, revoke_subject};
use pw_scim::{ScimStore, ScimUser};
use pw_webuser::WebUserStore;
use serde::Serialize;
use std::future::Future;
use std::sync::Arc;

/// Server-authorized account transitions, never deserialized as caller authority.
#[derive(Serialize)]
#[serde(tag = "kind", content = "target", rename_all = "snake_case")]
pub enum AccountDeactivation<'a> {
    DisableScim(&'a ScimUser),
    DeleteScim(&'a str),
    DeleteLocal(&'a str),
}

impl AccountDeactivation<'_> {
    fn subject(&self) -> &str {
        match self {
            Self::DisableScim(user) => &user.name,
            Self::DeleteScim(name) | Self::DeleteLocal(name) => name,
        }
    }

    fn event(&self, actor: &str, operation_id: &str) -> AuditEvent {
        let (kind, field) = match self {
            Self::DisableScim(_) => ("user.deactivated", "name"),
            Self::DeleteScim(_) => ("user.deleted", "name"),
            Self::DeleteLocal(_) => ("webuser.deleted", "user"),
        };
        AuditEvent::new(kind)
            .with(field, self.subject())
            .with("actor", actor)
            .for_operation(operation_id, "commit")
    }
}

/// Both Auth and the administrative console use this owner. The epoch invalidates browser
/// records without an unbounded deletion scan, and the immutable cutoff owns physical-stop ACKs.
pub struct AccountLifecycle {
    backend: Arc<dyn Backend>,
    audit: Arc<dyn Log>,
    scim: ScimStore,
    local_users: Option<Arc<WebUserStore>>,
}

impl AccountLifecycle {
    pub fn new(
        backend: Arc<dyn Backend>,
        audit: Arc<dyn Log>,
        local_users: Option<Arc<WebUserStore>>,
    ) -> Result<Self> {
        if let Some(users) = &local_users {
            if !users.is_bound_to(backend.as_ref()) {
                return Err(Error::unavailable(
                    "local accounts are not bound to lifecycle authority",
                ));
            }
        }
        let scim = ScimStore::new(backend.clone(), audit.clone())?;
        Ok(Self {
            backend,
            audit,
            scim,
            local_users,
        })
    }

    pub async fn put_scim(
        &self,
        user: ScimUser,
        actor: &str,
        operation_id: &str,
        checks: Vec<Condition>,
    ) -> Result<ScimUser> {
        if user.active {
            return self.scim.put_user(user, actor, operation_id, checks).await;
        }
        self.deactivate(
            AccountDeactivation::DisableScim(&user),
            actor,
            operation_id,
            checks,
        )
        .await?;
        Ok(user)
    }

    /// Stage account state, tombstone, subject epoch, and serving cutoff atomically. Recovery
    /// binds the exact action and subject before reading rows that a prior attempt removed.
    /// Evidence or cleanup failures return an incomplete outcome without undoing denial.
    pub async fn deactivate(
        &self,
        change: AccountDeactivation<'_>,
        actor: &str,
        operation_id: &str,
        caller_checks: Vec<Condition>,
    ) -> Result<()> {
        if actor.is_empty() || operation_id.is_empty() {
            return Err(Error::bad_parameter(
                "account operation identity is required",
            ));
        }
        let subject = change.subject();
        if subject.is_empty() || subject == "." || subject == ".." || subject.contains('/') {
            return Err(Error::bad_parameter("invalid account subject"));
        }
        let binding = serde_json::to_vec(&change)
            .map_err(|_| Error::internal("account operation binding encode"))?;
        let intent = AuditIntent::new(change.event(actor, operation_id), caller_checks, None);
        let release = intent.release_ref();
        let prepare = async {
            Ok(match &change {
                AccountDeactivation::DisableScim(user) => {
                    self.scim
                        .prepare_disable_user((*user).clone(), &release)
                        .await?
                }
                AccountDeactivation::DeleteScim(name) => {
                    self.scim.prepare_delete_user(name, &release).await?
                }
                AccountDeactivation::DeleteLocal(name) => {
                    self.local_users
                        .as_ref()
                        .ok_or_else(|| Error::unavailable("local account management unavailable"))?
                        .prepare_delete(name, &release)
                        .await?
                }
            })
        };
        self.deny_prepared(subject, &binding, intent, prepare).await
    }

    /// Append epoch, cutoff and account tombstone to the owner's actual subject
    /// transition. A failure cannot commit a new observation but omit denial.
    pub(crate) async fn deny_prepared(
        &self,
        subject: &str,
        binding: &[u8],
        intent: AuditIntent,
        prepare: impl std::future::Future<Output = Result<Batch>>,
    ) -> Result<()> {
        let release = intent.release_ref();
        let prepare = async {
            let mut batch = prepare.await?;
            let key = account_key(subject);
            let condition = match self.backend.get(&key).await {
                Ok(item) => Condition::Revision {
                    key: key.clone(),
                    revision: item.revision,
                },
                Err(Error::NotFound(_)) => Condition::Absent { key: key.clone() },
                Err(error) => return Err(error),
            };
            batch.checks.push(condition);
            batch.writes.push(Mutation::Put(Item::new(
                key,
                serde_json::to_vec(&release)
                    .map_err(|_| Error::internal("account tombstone encode"))?,
            )));
            Ok(batch)
        };
        revoke_subject(
            &self.backend,
            self.audit.clone(),
            subject,
            binding,
            intent,
            prepare,
        )
        .await
        .map(|_| ())
    }
    /// Remove only the tombstone created by the exact restrictive observation. The
    /// subject epoch and revocation cutoff intentionally remain, so previously
    /// issued credentials cannot be served after reactivation.
    pub(crate) async fn reactivate_external(
        &self,
        subject: &str,
        denial: &pw_audit::ReleaseRef,
        actor: &str,
        operation_id: &str,
        caller_checks: Vec<Condition>,
        prepare: impl Future<Output = Result<Batch>>,
    ) -> Result<()> {
        if actor.is_empty() || operation_id.is_empty() {
            return Err(Error::bad_parameter(
                "account operation identity is required",
            ));
        }
        if subject.is_empty() || subject == "." || subject == ".." || subject.contains('/') {
            return Err(Error::bad_parameter("invalid account subject"));
        }
        let key = account_key(subject);
        let item = self.backend.get(&key).await.map_err(|error| match error {
            Error::NotFound(_) => Error::access_denied("account is not denied"),
            other => other,
        })?;
        let recorded: pw_audit::ReleaseRef = serde_json::from_slice(&item.value)
            .map_err(|_| Error::access_denied("invalid account denial provenance"))?;
        if &recorded != denial || self.audit.check_release(denial).await?.committed_revision != item.revision {
            return Err(Error::access_denied(
                "account denial provenance does not match",
            ));
        }
        let event = AuditEvent::new("account.reactivated")
            .with("subject", subject)
            .with("actor", actor)
            .with("denial_operation", &denial.operation_id)
            .with("denial_phase", &denial.phase)
            .for_operation(operation_id, "commit");
        let mut checks = caller_checks;
        checks.extend(pw_locks::revocation::recovery_checks(
            &self.backend, subject, denial, &item.revision,
        ).await?);
        checks.push(Condition::Revision {
            key: key.clone(),
            revision: item.revision.clone(),
        });
        let mut batch = prepare.await?;
        batch.operation_id = operation_id.into();
        batch.checks.extend(checks);
        batch.writes.push(Mutation::Delete {
            key,
            expected_revision: Some(item.revision),
        });
        self.audit
            .commit(AuditIntent::new(event, batch.checks.clone(), None), batch)
            .await
            .map(|_| ())
    }
}
