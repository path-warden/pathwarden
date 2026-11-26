//! Mandatory, source-bound SSH launch evidence; independent of transcript recording.

use pw_audit::{events, AuditEvent, AuditIntent, BackendLog, Log};
use pw_backend::authority::CONTINUITY_DEADLINE;
use pw_backend::{Backend, Batch, Condition, Mutation};
use pw_errs::{Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

/// The SSH channel binding supplied by the authenticated SSH service.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SshChannelAction {
    pub action_digest: String,
    pub exec: bool,
    pub proof: Option<SshChannelProof>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SshChannelProof {
    pub id: String,
    /// Hex-encoded requester signature; the source authorizer validates its meaning.
    pub signature: String,
}

fn is_lower_hex(byte: u8) -> bool {
    byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
}

impl SshChannelAction {
    pub fn new(command: Option<&str>, proof: Option<SshChannelProof>) -> Self {
        let (exec, action) = match command {
            Some(command) => (true, command),
            None => (false, ""),
        };
        let mut hash = Sha256::new();
        hash.update(b"pathwarden:ssh:action:v1\0");
        if exec {
            hash.update(b"exec\0");
        } else {
            hash.update(b"shell");
        }
        hash.update(action.as_bytes());
        Self {
            action_digest: format!("{:x}", hash.finalize()),
            exec,
            proof,
        }
    }

    fn validate(&self) -> Result<()> {
        if self.action_digest.len() != 64
            || !self.action_digest.bytes().all(is_lower_hex)
            || (!self.exec && self.action_digest != Self::new(None, None).action_digest)
        {
            return Err(Error::bad_parameter("invalid SSH action digest"));
        }
        if let Some(proof) = &self.proof {
            if !proof.id.strip_prefix("a1.").is_some_and(|id| id.len() == 64 && id.bytes().all(is_lower_hex))
                || proof.signature.len() != 128
                || !proof.signature.bytes().all(is_lower_hex)
            {
                return Err(Error::bad_parameter("invalid SSH channel proof"));
            }
        }
        Ok(())
    }
}

/// Digest the SSH target and login using the same canonical binding as the SSH service.
pub fn ssh_target_digest(target: &str, login: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(b"pathwarden:ssh:target:v1\0");
    hash.update(target.as_bytes());
    hash.update(b"\0");
    hash.update(login.as_bytes());
    format!("{:x}", hash.finalize())
}

/// Source-side policy for an SSH channel. Returned checks and writes are committed atomically
/// with the audit release, making a delegated proof single-use.
#[async_trait::async_trait]
pub trait SshChannelAuthorizer: Send + Sync {
    async fn authorize(
        &self,
        account: &str,
        action: Option<&SshChannelAction>,
    ) -> Result<(Vec<Condition>, Vec<Mutation>)>;
}

/// Only resolved identity metadata and the channel binding cross the audit channel; commands do not.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SshLaunch {
    pub operation: String,
    pub account: String,
    pub uid: u32,
    pub gid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<SshChannelAction>,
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
        if let Some(action) = &self.action {
            action.validate()?;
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
        authorizer: Mutex<Option<Arc<dyn SshChannelAuthorizer>>>,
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
                authorizer: Mutex::new(None),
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

    /// Attach source-owned policy for channel-bound approvals.
    pub(crate) fn with_authorizer(&self, authorizer: Arc<dyn SshChannelAuthorizer>) -> Result<()> {
        match self.authority.as_ref() {
            Authority::Local { authorizer: slot, .. } => {
                let mut slot = slot
                    .lock()
                    .map_err(|_| Error::unavailable("SSH authorizer unavailable"))?;
                if slot.is_some() {
                    return Err(Error::access_denied("SSH authorizer already installed"));
                }
                *slot = Some(authorizer);
                Ok(())
            }
            Authority::Forwarded { .. } => Err(Error::access_denied(
                "forwarded SSH authority cannot install a source authorizer",
            )),
        }
    }

    pub async fn ssh_channel_launch(
        &self,
        operation: &str,
        account: &str,
        uid: u32,
        gid: u32,
        action: Option<SshChannelAction>,
    ) -> Result<()> {
        self.accept(SshLaunch {
            operation: operation.to_owned(),
            account: account.to_owned(),
            uid,
            gid,
            action,
        })
        .await
    }

    /// Receipt without a channel binding. A source policy may reject this legacy format.
    pub async fn ssh_launch(
        &self,
        operation: &str,
        account: &str,
        uid: u32,
        gid: u32,
    ) -> Result<()> {
        self.ssh_channel_launch(operation, account, uid, gid, None)
            .await
    }
    pub(crate) async fn accept(&self, launch: SshLaunch) -> Result<()> {
        launch.validate()?;
        self.check()?;
        let authorization = match self.authority.as_ref() {
            Authority::Local { authorizer, .. } => {
                let authorizer = authorizer
                    .lock()
                    .map_err(|_| Error::unavailable("SSH authorizer unavailable"))?
                    .clone();
                match authorizer {
                    Some(authorizer) => tokio::time::timeout(
                        CONTINUITY_DEADLINE,
                        authorizer.authorize(&launch.account, launch.action.as_ref()),
                    )
                    .await
                    .map_err(|_| Error::unavailable("SSH channel authorization deadline exceeded"))??,
                    None if launch.action.as_ref().is_some_and(|action| action.proof.is_some()) => {
                        return Err(Error::access_denied("SSH channel proof requires an authorizer"));
                    }
                    None => (Vec::new(), Vec::new()),
                }
            }
            Authority::Forwarded { .. } => (Vec::new(), Vec::new()),
        };
        tokio::select! {
            biased;
            _ = self.cancel.cancelled() => return Err(Error::access_denied("SSH launch owner stopped")),
            result = tokio::time::timeout(CONTINUITY_DEADLINE, self.record(launch, authorization.0, authorization.1)) => {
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

    async fn record(
        &self,
        launch: SshLaunch,
        mut authorization_checks: Vec<Condition>,
        authorization_writes: Vec<Mutation>,
    ) -> Result<()> {
        match self.authority.as_ref() {
            Authority::Local {
                log,
                session,
                actor,
                checks,
                ..
            } => {
                let operation = format!("{session}:{}", launch.operation);
                let mut event = AuditEvent::new(events::SSH_LAUNCH_AUTHORIZED)
                    .for_operation(&operation, "launch")
                    .with("session_id", &launch.operation)
                    .with("source_session_id", session)
                    .with("actor", actor)
                    .with("account", launch.account)
                    .with("uid", launch.uid.to_string())
                    .with("gid", launch.gid.to_string())
                    .with("outcome", "authorized");
                if let Some(action) = launch.action {
                    event = event
                        .with("action_digest", action.action_digest)
                        .with("channel", if action.exec { "exec" } else { "shell" });
                }
                let release = event.release_ref();
                authorization_checks.extend(checks.iter().cloned());
                log.commit(
                    AuditIntent::new(event, authorization_checks, Some(self.expires_at()?)),
                    Batch {
                        operation_id: operation,
                        checks: Vec::new(),
                        writes: authorization_writes,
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
    struct OneUse;

    #[async_trait::async_trait]
    impl SshChannelAuthorizer for OneUse {
        async fn authorize(
            &self,
            _account: &str,
            _action: Option<&SshChannelAction>,
        ) -> Result<(Vec<Condition>, Vec<Mutation>)> {
            Ok((
                vec![Condition::Absent {
                    key: "ssh-proof".into(),
                }],
                vec![Mutation::Put(Item::new("ssh-proof", b"consumed".to_vec()))],
            ))
        }
    }

    #[tokio::test]
    async fn channel_authorization_is_consumed_atomically() -> TestResult {
        let backend = MemoryBackend::new();
        let audit = ExecutionAudit::local(
            backend.clone(),
            "session".into(),
            "operator".into(),
            Vec::<Condition>::new().into(),
            SystemTime::now() + Duration::from_secs(60),
            CancellationToken::new(),
        );
        audit.with_authorizer(Arc::new(OneUse))?;
        audit.ssh_launch("first", "root", 0, 0).await?;
        assert!(audit.ssh_launch("replay", "root", 0, 0).await.is_err());
        assert_eq!(backend.get("ssh-proof").await?.value, b"consumed");
        Ok(())
    }
}
