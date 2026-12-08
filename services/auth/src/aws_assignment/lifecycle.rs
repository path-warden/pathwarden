use super::*;
use client::Outcome;
use tokio_util::sync::CancellationToken;

/// Every mutation names the version the human actually reviewed. Consent also
/// repeats the tuple and absolute expiry; an alias alone cannot authorize AWS.
#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    Request {
        revision: u64,
        edge: String,
        expires_at: u64,
    },
    Review {
        revision: u64,
        edge: String,
        approve: bool,
    },
    Consent {
        revision: u64,
        edge: String,
        tuple: Edge,
        expires_at: u64,
    },
    Disable {
        revision: u64,
    },
}
impl Command {
    fn revision(&self) -> u64 {
        match self {
            Self::Request { revision, .. }
            | Self::Review { revision, .. }
            | Self::Consent { revision, .. }
            | Self::Disable { revision } => *revision,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Idle,
    Requested,
    Reviewed,
    Consented,
    GrantDispatchUnconfirmed,
    GrantPending,
    GrantReadback,
    Owned,
    RevokeDispatchUnconfirmed,
    RevokePending,
    RevokeReadback,
    Revoked,
    Expired,
    Denied,
    Preexisting,
    Quarantined,
}
impl Phase {
    pub(super) fn unsettled(self) -> bool {
        matches!(
            self,
            Self::GrantDispatchUnconfirmed
                | Self::GrantPending
                | Self::GrantReadback
                | Self::Owned
                | Self::RevokeDispatchUnconfirmed
                | Self::RevokePending
                | Self::RevokeReadback
                | Self::Quarantined
        )
    }
}
#[derive(Debug, Serialize, Deserialize)]
pub struct Grant {
    pub tuple: Edge,
    pub phase: Phase,
    pub expires_at: u64,
    pub requester: Option<String>,
    pub reviewer: Option<String>,
    pub consenter: Option<String>,
    pub grant_id: Option<String>,
    pub revoke_id: Option<String>,
}
impl Grant {
    fn idle(tuple: Edge) -> Self {
        Self {
            tuple,
            phase: Phase::Idle,
            expires_at: 0,
            requester: None,
            reviewer: None,
            consenter: None,
            grant_id: None,
            revoke_id: None,
        }
    }
}
#[derive(Debug, Serialize, Deserialize)]
pub struct Status {
    pub tenant: String,
    pub integration: String,
    pub revision: u64,
    pub enabled: bool,
    pub writer_enrolled: bool,
    pub edges: BTreeMap<String, Grant>,
    pub(super) config_digest: String,
    pub receipt: ReleaseRef,
}
impl Status {
    pub(super) fn new(reg: &Registration, receipt: ReleaseRef) -> Self {
        Self {
            tenant: reg.config.tenant.clone(),
            integration: reg.config.integration.clone(),
            revision: 1,
            enabled: true,
            writer_enrolled: reg.config.writer.is_some(),
            edges: reg
                .config
                .edges
                .iter()
                .map(|(name, a)| (name.clone(), Grant::idle(a.edge.clone())))
                .collect(),
            config_digest: reg.digest.clone(),
            receipt,
        }
    }
}
impl Registration {
    async fn save(
        &self,
        s: &AuthState,
        row: &mut Status,
        event: AuditEvent,
        checks: Vec<Condition>,
    ) -> Result<()> {
        row.revision = row
            .revision
            .checked_add(1)
            .ok_or_else(|| Error::unavailable("AWS registration revision exhausted"))?;
        row.receipt = event.release_ref();
        publish(
            s,
            event,
            checks,
            vec![Mutation::Put(Item::new(self.key(), encode(row)?))],
        )
        .await
    }
    /// Only the successful CAS publisher below owns a one-time send. An
    /// unconfirmed send never re-enters the dispatch branch, even after restart.
    pub(super) async fn step(&self, s: &AuthState, name: &str, at: u64) -> Result<()> {
        use Phase::*;
        let (mut row, check) = self.load(s).await?;
        let edge = row
            .edges
            .get_mut(name)
            .ok_or_else(|| Error::unavailable("missing enrolled AWS edge"))?;
        let tuple = &edge.tuple;
        let expired = !row.enabled || edge.expires_at <= at;
        let remote = |_| Error::unavailable("AWS assignment observation incomplete");
        let mut dispatch = None;
        let next = match edge.phase {
            Requested | Reviewed | Consented if expired => Expired,
            Consented => {
                if self.client.present(tuple).await.map_err(remote)? {
                    Preexisting
                } else if edge.expires_at <= now()? {
                    Expired
                } else {
                    dispatch = Some(true);
                    GrantDispatchUnconfirmed
                }
            }
            Owned if expired => {
                // AWS has no ownership stamp. Never issue delete if independent
                // readback can no longer find the recorded grant.
                if self.client.present(tuple).await.map_err(remote)? {
                    dispatch = Some(false);
                    RevokeDispatchUnconfirmed
                } else {
                    Quarantined
                }
            }
            GrantPending | RevokePending => {
                let grant = edge.phase == GrantPending;
                let id = if grant {
                    &edge.grant_id
                } else {
                    &edge.revoke_id
                };
                match self
                    .client
                    .status(
                        tuple,
                        grant,
                        id.as_deref()
                            .ok_or_else(|| Error::unavailable("missing AWS operation id"))?,
                    )
                    .await
                    .map_err(remote)?
                {
                    Outcome::Pending { .. } => return Ok(()),
                    Outcome::Failed { .. } => Quarantined,
                    Outcome::Succeeded { .. } => {
                        if grant {
                            GrantReadback
                        } else {
                            RevokeReadback
                        }
                    }
                }
            }
            GrantReadback if self.client.present(tuple).await.map_err(remote)? => Owned,
            RevokeReadback if !self.client.present(tuple).await.map_err(remote)? => Revoked,
            _ => return Ok(()),
        };
        edge.phase = next;
        let event = self
            .event("aws.assignment.reconciled", "aws-worker")
            .with("edge", name)
            .with("phase", format!("{next:?}"));
        self.save(s, &mut row, event, vec![check]).await?;
        if let Some(grant) = dispatch {
            let allowed = &self
                .config
                .edges
                .get(name)
                .ok_or_else(|| Error::unavailable("missing AWS edge"))?
                .edge;
            // An interrupted/ambiguous call leaves the durable dispatch state;
            // neither a later list result nor another worker may assume ownership.
            let op = self.client.submit(allowed, grant).await.map_err(|_| {
                Error::unavailable("AWS dispatch unconfirmed; operator investigation required")
            })?;
            // Another edge or a disable may have advanced the same enrollment
            // while AWS accepted the operation. Preserve its ID without resending.
            loop {
                let (mut current, check) = self.load(s).await?;
                let e = current
                    .edges
                    .get_mut(name)
                    .ok_or_else(|| Error::unavailable("missing AWS dispatch"))?;
                if e.phase != next {
                    return Err(Error::unavailable("AWS dispatch journal changed"));
                }
                if grant {
                    e.grant_id = Some(op.clone());
                    e.phase = GrantPending;
                } else {
                    e.revoke_id = Some(op.clone());
                    e.phase = RevokePending;
                }
                let event = self
                    .event("aws.assignment.submitted", "aws-worker")
                    .with("edge", name)
                    .with("request_id", &op);
                match self.save(s, &mut current, event, vec![check]).await {
                    Err(Error::AlreadyExists(_)) => continue,
                    result => return result,
                }
            }
        }
        Ok(())
    }
}
impl Registrations {
    pub async fn execute(
        &self,
        s: &AuthState,
        tenant: &str,
        integration: &str,
        actor: &str,
        command: Command,
        mut checks: Vec<Condition>,
    ) -> Result<Status> {
        let reg = self.find(tenant, integration)?;
        let (mut row, check) = reg.load(s).await?;
        if row.revision != command.revision() {
            return Err(Error::already_exists("AWS assignment revision changed"));
        }
        if !row.enabled {
            return Err(Error::access_denied(
                "AWS registration is draining or disabled",
            ));
        }
        let at = now()?;
        let event = match command {
            Command::Disable { .. } => {
                row.enabled = false;
                reg.event("aws.assignment.disabled", actor)
            }
            _ => {
                let name = match &command {
                    Command::Request { edge, .. }
                    | Command::Review { edge, .. }
                    | Command::Consent { edge, .. } => edge,
                    Command::Disable { .. } => return Err(Error::internal("invalid AWS command")),
                };
                let a = reg
                    .config
                    .edges
                    .get(name)
                    .ok_or_else(|| Error::not_found("unknown AWS edge"))?;
                let e = row
                    .edges
                    .get_mut(name)
                    .ok_or_else(|| Error::unavailable("missing AWS edge"))?;
                let kind = match &command {
                    Command::Request { expires_at, .. }
                        if actor == a.requester
                            && matches!(
                                e.phase,
                                Phase::Idle | Phase::Denied | Phase::Expired | Phase::Revoked
                            )
                            && *expires_at > at
                            && *expires_at - at <= reg.config.max_grant_secs =>
                    {
                        *e = Grant::idle(a.edge.clone());
                        e.expires_at = *expires_at;
                        e.phase = Phase::Requested;
                        e.requester = Some(actor.to_owned());
                        "aws.assignment.requested"
                    }
                    Command::Review { approve, .. }
                        if actor == a.reviewer
                            && e.phase == Phase::Requested
                            && e.expires_at > at =>
                    {
                        e.reviewer = Some(actor.to_owned());
                        e.phase = if *approve {
                            Phase::Reviewed
                        } else {
                            Phase::Denied
                        };
                        "aws.assignment.reviewed"
                    }
                    Command::Consent {
                        tuple, expires_at, ..
                    } if actor == a.consenter
                        && reg.config.writer.is_some()
                        && e.phase == Phase::Reviewed
                        && *tuple == e.tuple
                        && *expires_at == e.expires_at
                        && *expires_at > at =>
                    {
                        e.consenter = Some(actor.to_owned());
                        e.phase = Phase::Consented;
                        "aws.assignment.consented"
                    }
                    _ => {
                        return Err(Error::access_denied(
                            "AWS edge actor, phase, consent or expiry mismatch",
                        ))
                    }
                };
                reg.event(kind, actor)
                    .with("edge", name)
                    .with("expires_at", e.expires_at.to_string())
            }
        };
        checks.push(check);
        reg.save(s, &mut row, event, checks).await?;
        Ok(row)
    }
    /// A reader-only enrollment can inspect the exact registered tuple. A
    /// successful list is never interpreted as Pathwarden ownership.
    pub async fn observed(&self, tenant: &str, integration: &str, name: &str) -> Result<bool> {
        let reg = self.find(tenant, integration)?;
        let a = reg
            .config
            .edges
            .get(name)
            .ok_or_else(|| Error::not_found("unknown AWS edge"))?;
        reg.client
            .present(&a.edge)
            .await
            .map_err(|_| Error::unavailable("AWS observation incomplete"))
    }
}
pub async fn run_scheduled(s: Arc<AuthState>, cancel: CancellationToken) -> Result<()> {
    let mut interval = tokio::time::interval(std::time::Duration::from_secs(5));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {_ = cancel.cancelled()=>return Ok(()), _=interval.tick()=>()}
        for reg in s.aws_assignments.0.values() {
            for name in reg.config.edges.keys() {
                if cancel.is_cancelled() {
                    return Ok(());
                }
                if let Err(error) = reg.step(&s, name, now()?).await {
                    tracing::warn!(tenant=%reg.config.tenant,integration=%reg.config.integration,edge=%name,%error,"AWS assignment reconciliation incomplete");
                }
            }
        }
    }
}
