//! Mandatory, source-bound SSH launch evidence; independent of transcript recording.

use pw_audit::{events, AuditEvent, AuditIntent, BackendLog, Log};
use pw_backend::authority::CONTINUITY_DEADLINE;
use pw_backend::{Backend, Batch, Condition};
use pw_errs::{Error, Result};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

/// Only resolved identity metadata crosses the audit channel; commands and environments do not.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SshLaunch {
    pub operation: String,
    pub account: String,
    pub uid: u32,
    pub gid: u32,
}

impl SshLaunch {
    // IDs describe the execution owner's account namespace. Guest root is valid
    // metadata; account eligibility is enforced by that owner's OS resolver.
    fn validate(&self) -> Result<()> {
        if self.operation.is_empty()
            || self.operation.len() > 128
            || !self
                .operation
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_".contains(&c))
            || self.account.is_empty()
            || self.account.len() > 256
            || self.account.chars().any(char::is_control)
        {
            return Err(Error::access_denied("invalid SSH launch identity"));
        }
        Ok(())
    }
}

pub(crate) struct PendingLaunch {
    pub launch: SshLaunch,
    pub accepted: oneshot::Sender<()>,
}

enum Authority {
    Local {
        log: BackendLog,
        session: String,
        actor: String,
        checks: Arc<[Condition]>,
        expires_at: Mutex<SystemTime>,
    },
    Forwarded {
        sender: mpsc::Sender<PendingLaunch>,
        expires_at: Mutex<SystemTime>,
    },
}

/// A cloneable audit capability whose lifetime cannot exceed its owning session guard.
#[derive(Clone)]
pub struct ExecutionAudit {
    authority: Arc<Authority>,
    cancel: CancellationToken,
}

impl ExecutionAudit {
    pub(crate) fn local(
        backend: Arc<dyn Backend>,
        session: String,
        actor: String,
        checks: Arc<[Condition]>,
        expires_at: SystemTime,
        cancel: CancellationToken,
    ) -> Self {
        Self {
            authority: Arc::new(Authority::Local {
                log: BackendLog::new(backend),
                session,
                actor,
                checks,
                expires_at: Mutex::new(expires_at),
            }),
            cancel,
        }
    }

    pub(crate) fn forwarded(
        sender: mpsc::Sender<PendingLaunch>,
        expires_at: SystemTime,
        cancel: CancellationToken,
    ) -> Self {
        Self {
            authority: Arc::new(Authority::Forwarded {
                sender,
                expires_at: Mutex::new(expires_at),
            }),
            cancel,
        }
    }

    fn deadline(&self) -> &Mutex<SystemTime> {
        match self.authority.as_ref() {
            Authority::Local { expires_at, .. } | Authority::Forwarded { expires_at, .. } => {
                expires_at
            }
        }
    }

    pub(crate) fn restrict_to(&self, expires_at: SystemTime) -> Result<()> {
        let mut deadline = self
            .deadline()
            .lock()
            .map_err(|_| Error::unavailable("SSH audit deadline unavailable"))?;
        *deadline = (*deadline).min(expires_at);
        Ok(())
    }

    fn expires_at(&self) -> Result<SystemTime> {
        self.deadline()
            .lock()
            .map(|deadline| *deadline)
            .map_err(|_| Error::unavailable("SSH audit deadline unavailable"))
    }

    /// Release one prepared SSH launch only after its resolved account is durably recorded.
    pub async fn ssh_launch(
        &self,
        operation: &str,
        account: &str,
        uid: u32,
        gid: u32,
    ) -> Result<()> {
        self.accept(SshLaunch {
            operation: operation.to_owned(),
            account: account.to_owned(),
            uid,
            gid,
        })
        .await
    }

    pub(crate) async fn accept(&self, launch: SshLaunch) -> Result<()> {
        launch.validate()?;
        self.check()?;
        tokio::select! {
            biased;
            _ = self.cancel.cancelled() => return Err(Error::access_denied("SSH launch owner stopped")),
            result = tokio::time::timeout(CONTINUITY_DEADLINE, self.record(launch)) => {
                result.map_err(|_| Error::unavailable("SSH launch audit deadline exceeded"))??;
            }
        }
        self.check()
    }

    fn check(&self) -> Result<()> {
        if self.cancel.is_cancelled() || SystemTime::now() >= self.expires_at()? {
            return Err(Error::access_denied("SSH launch source authority stopped"));
        }
        Ok(())
    }

    async fn record(&self, launch: SshLaunch) -> Result<()> {
        match self.authority.as_ref() {
            Authority::Local {
                log,
                session,
                actor,
                checks,
                ..
            } => {
                let operation = format!("{session}:{}", launch.operation);
                let event = AuditEvent::new(events::SSH_LAUNCH_AUTHORIZED)
                    .for_operation(&operation, "launch")
                    .with("session_id", &launch.operation)
                    .with("source_session_id", session)
                    .with("actor", actor)
                    .with("account", launch.account)
                    .with("uid", launch.uid.to_string())
                    .with("gid", launch.gid.to_string())
                    .with("outcome", "authorized");
                let release = event.release_ref();
                log.commit(
                    AuditIntent::new(event, checks.to_vec(), Some(self.expires_at()?)),
                    Batch {
                        operation_id: operation,
                        checks: Vec::new(),
                        writes: Vec::new(),
                    },
                )
                .await?;
                log.check_release(&release).await?;
                Ok(())
            }
            Authority::Forwarded { sender, .. } => {
                let (accepted, receipt) = oneshot::channel();
                sender
                    .send(PendingLaunch { launch, accepted })
                    .await
                    .map_err(|_| Error::unavailable("SSH launch audit transport stopped"))?;
                receipt
                    .await
                    .map_err(|_| Error::unavailable("SSH launch audit was not acknowledged"))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_backend::{Item, MemoryBackend};
    use pw_test_support::TestResult;
    use std::time::Duration;

    #[tokio::test]
    async fn revoked_source_cannot_release_another_launch() -> TestResult {
        let backend = MemoryBackend::new();
        let audit = ExecutionAudit::local(
            backend.clone(),
            "session".into(),
            "operator".into(),
            vec![Condition::Absent {
                key: "revoked".into(),
            }]
            .into(),
            SystemTime::now() + Duration::from_secs(60),
            CancellationToken::new(),
        );
        audit.ssh_launch("allowed", "root", 0, 0).await?;
        backend
            .put(Item::new("revoked", b"revoked".to_vec()))
            .await?;
        assert!(audit
            .ssh_launch("denied", "root", 0, 0)
            .await
            .is_err());
        let events = BackendLog::new(backend)
            .search(Some(events::SSH_LAUNCH_AUTHORIZED.into()), 10)
            .await?;
        assert_eq!(
            events
                .iter()
                .map(|event| event.operation_id.as_str())
                .collect::<Vec<_>>(),
            ["session:allowed"]
        );
        Ok(())
    }

    #[tokio::test]
    async fn narrowed_expiry_invalidates_existing_audit_clones() -> TestResult {
        let audit = ExecutionAudit::local(
            MemoryBackend::new(),
            "session".into(),
            "operator".into(),
            Vec::<Condition>::new().into(),
            SystemTime::now() + Duration::from_secs(60),
            CancellationToken::new(),
        );
        let outstanding = audit.clone();
        audit.restrict_to(SystemTime::now() - Duration::from_secs(1))?;
        assert!(outstanding
            .ssh_launch("late", "alice", 1001, 1001)
            .await
            .is_err());
        Ok(())
    }
}
