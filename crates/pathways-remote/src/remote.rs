//! Control-plane adapter for generation-bound, journal-owned host operations.
use crate::protocol::{
    read_frame, write_channel_kind, write_frame, ChannelKind, HostAction, HostCommand, HostOutcome,
    HostReply, HostRequest,
    HostValue, OperationIdentity, RemoteHandle, COMMAND_TIMEOUT, PROTOCOL_VERSION,
};
use crate::registry::{HostConnection, HostHandle, HostRegistry};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use async_trait::async_trait;
use pw_errs::{Error, Result};
use pw_identity::HostBinding;
use pw_pathways::{
    Capabilities, ComputeStatus, ConnectInfo, PathwaySpec, Placement, RuntimeIdentity, VmBackend,
    VmHandle,
};
use pw_pathways::recovery::{
    AbsenceProof, InventoryEntry, InventoryPage, InventoryState, RecoveryRequest, RuntimeRecovery,
};
use std::collections::BTreeMap;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};
#[derive(serde::Serialize, serde::Deserialize)]
struct RecoveryCursor {
    host_id: String,
    generation: u64,
    lease_id: String,
    inner: Option<String>,
}

impl RecoveryCursor {
    fn encode(binding: &HostBinding, inner: Option<String>) -> Result<String> {
        let value = Self {
            host_id: binding.host_id.clone(),
            generation: binding.generation,
            lease_id: binding.lease_id.clone(),
            inner,
        };
        let encoded = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&value)
            .map_err(|_| Error::internal("cannot encode recovery cursor"))?);
        if encoded.len() > 2048 {
            return Err(Error::access_denied("recovery continuation exceeds cursor bound"));
        }
        Ok(encoded)
    }
}

fn quarantined_inventory(
    scope: &str,
    binding: Option<HostBinding>,
    next: Option<String>,
    reason: &str,
) -> InventoryPage {
    InventoryPage {
        entries: vec![InventoryEntry {
            resource_id: format!("host-recovery:{:x}", Sha256::digest(scope.as_bytes())),
            identity: None,
            previous_host: binding,
            state: InventoryState::Quarantined { reason: reason.to_owned() },
        }],
        next,
        recovery_required: true,
    }
}

pub struct RemoteBackend {
    name: String,
    hosts: Arc<HostRegistry>,
    caps: Capabilities,
    select_labels: BTreeMap<String, String>,
}

impl RemoteBackend {
    pub fn new(
        name: impl Into<String>,
        hosts: Arc<HostRegistry>,
        caps: Capabilities,
        select_labels: BTreeMap<String, String>,
    ) -> Self {
        Self {
            name: name.into(),
            hosts,
            caps,
            select_labels,
        }
    }

    async fn checked_handle(
        &self,
        host_id: &str,
        checks: &[pw_backend::Condition],
    ) -> Result<Arc<HostConnection>> {
        let (_, connection) =
            tokio::time::timeout(COMMAND_TIMEOUT, self.hosts.handle_checked(host_id, checks))
                .await
                .map_err(|_| Error::unavailable("host authority lookup deadline elapsed"))??;
        Ok(connection)
    }

    async fn call(
        &self,
        connection: &HostConnection,
        operation: OperationIdentity,
        command: HostCommand,
    ) -> Result<HostValue> {
        completed_call(&self.hosts, connection, operation, command).await
    }

    async fn routed_call(
        &self,
        handle: &VmHandle,
        operation_id: String,
        command: HostCommand,
        timeout: Option<Duration>,
    ) -> Result<HostValue> {
        let routed = RemoteHandle::decode(handle)?;
        let connection = self.checked_handle(&routed.host_id, &[]).await?;
        if connection.binding.generation != routed.host_generation
            || connection.binding.lease_id != routed.lease_id
        {
            return Err(Error::access_denied(
                "remote runtime belongs to a fenced generation",
            ));
        }
        let duration = timeout
            .unwrap_or_else(|| command.action().timeout())
            .min(command.action().timeout());
        let operation_id = if matches!(
            command.action(),
            HostAction::Status | HostAction::ConnectInfo
        ) {
            format!("observe:{}", uuid::Uuid::new_v4())
        } else {
            operation_id
        };
        let operation = OperationIdentity {
            operation_id,
            runtime: Some(routed.runtime),
            deadline: SystemTime::now() + duration,
        };
        self.call(&connection, operation, command).await
    }
}

/// Each RPC owns a separate channel; a blocked operation cannot hold a fleet-wide channel lock.
async fn exchange(
    connection: &HostConnection,
    operation: &OperationIdentity,
    command: HostCommand,
) -> Result<HostOutcome> {
    let action = command.action();
    let sequence = connection.next_sequence()?;
    let request = HostRequest {
        version: PROTOCOL_VERSION,
        host_id: connection.binding.host_id.clone(),
        host_generation: connection.binding.generation,
        lease_id: connection.binding.lease_id.clone(),
        sequence,
        deadline: SystemTime::now() + COMMAND_TIMEOUT,
        operation: operation.clone(),
        command,
    };
    tokio::time::timeout(COMMAND_TIMEOUT, async {
        let _permit = connection
            .slots
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| Error::unavailable("host RPC admission stopped"))?;
        let channel = connection
            .handle
            .channel_open_session()
            .await
            .map_err(|error| Error::unavailable(format!("host channel open: {error}")))?;
        let mut stream = channel.into_stream();
        write_channel_kind(&mut stream, ChannelKind::Control).await?;
        write_frame(&mut stream, &request).await?;
        let reply: HostReply = read_frame(&mut stream).await?;
        if reply.version != PROTOCOL_VERSION
            || reply.sequence != sequence
            || reply.operation_id != operation.operation_id
            || reply.action != action
        {
            return Err(Error::access_denied("uncorrelated host RPC reply"));
        }
        Ok(reply.outcome)
    })
    .await
    .map_err(|_| Error::unavailable("host RPC deadline elapsed; operation outcome unknown"))?
}

fn unexpected(value: HostValue) -> Error {
    Error::internal(format!("unexpected host operation value: {value:?}"))
}

async fn check_scope(
    audit: &dyn pw_audit::Log,
    release: &pw_audit::ReleaseRef,
    scope: pw_pathways::RuntimeScope<'_>,
) -> Result<()> {
    let expected = scope.fingerprint(release)?;
    let receipt = audit.check_release(release).await?;
    if receipt.scope_hash.as_deref() != Some(expected.as_str()) {
        return Err(Error::access_denied("audit release scope mismatch"));
    }
    Ok(())
}

#[async_trait]
impl VmBackend for RemoteBackend {
    fn name(&self) -> &str {
        &self.name
    }
    fn capabilities(&self) -> Capabilities {
        self.caps.clone()
    }
    fn recovery(&self) -> Option<&dyn RuntimeRecovery> {
        Some(self)
    }
    async fn placements(&self, spec: &PathwaySpec) -> Result<Vec<Placement>> {
        let mut required = self.select_labels.clone();
        required.extend(spec.labels.clone());
        self.hosts.placements(&required).await
    }

    async fn provision_released(
        &self,
        spec: &PathwaySpec,
        placement: &Placement,
        egress: &pw_pathways::EgressPolicySnapshot,
        release: &pw_audit::ReleaseRef,
        audit: &dyn pw_audit::Log,
    ) -> Result<VmHandle> {
        check_scope(
            audit,
            release,
            pw_pathways::RuntimeScope::Provision(spec, placement, egress),
        )
        .await?;
        let runtime = RuntimeIdentity::from_spec(spec)?;
        let identity = spec
            .identity
            .as_ref()
            .ok_or_else(|| Error::access_denied("missing runtime identity"))?;
        if identity.operation_id != release.operation_id {
            return Err(Error::access_denied(
                "runtime operation does not own provision release",
            ));
        }
        let connection = self
            .checked_handle(&placement.host_id, &placement.checks)
            .await?;
        let operation = OperationIdentity {
            operation_id: release.operation_id.clone(),
            runtime: Some(runtime),
            deadline: SystemTime::now() + HostAction::Provision.timeout(),
        };
        match self
            .call(
                &connection,
                operation,
                HostCommand::Provision {
                    spec: Box::new(spec.clone()),
                    placement: placement.clone(),
                    egress: egress.clone(),
                    release: release.clone(),
                },
            )
            .await?
        {
            HostValue::Handle(handle) => Ok(handle),
            other => Err(unexpected(other)),
        }
    }

    async fn update_egress_released(
        &self,
        handle: &VmHandle,
        expected_revision: &str,
        snapshot: &pw_pathways::EgressPolicySnapshot,
        release: &pw_audit::ReleaseRef,
        audit: &dyn pw_audit::Log,
    ) -> Result<pw_pathways::EgressStatus> {
        check_scope(
            audit,
            release,
            pw_pathways::RuntimeScope::UpdateEgress(handle, expected_revision, snapshot),
        )
        .await?;
        match self
            .routed_call(
                handle,
                release.operation_id.clone(),
                HostCommand::UpdateEgress {
                    handle: handle.clone(),
                    expected_revision: expected_revision.to_owned(),
                    snapshot: snapshot.clone(),
                    release: release.clone(),
                },
                None,
            )
            .await?
        {
            HostValue::EgressStatus(status) => Ok(status),
            other => Err(unexpected(other)),
        }
    }

    async fn start_released(
        &self,
        handle: &VmHandle,
        release: &pw_audit::ReleaseRef,
        audit: &dyn pw_audit::Log,
    ) -> Result<()> {
        check_scope(audit, release, pw_pathways::RuntimeScope::Start(handle)).await?;
        match self
            .routed_call(
                handle,
                release.operation_id.clone(),
                HostCommand::Start {
                    handle: handle.clone(),
                    release: release.clone(),
                },
                None,
            )
            .await?
        {
            HostValue::Ok => Ok(()),
            other => Err(unexpected(other)),
        }
    }

    async fn wait_ready_released(
        &self,
        handle: &VmHandle,
        deadline: Instant,
        release: &pw_audit::ReleaseRef,
        audit: &dyn pw_audit::Log,
    ) -> Result<()> {
        check_scope(audit, release, pw_pathways::RuntimeScope::WaitReady(handle)).await?;
        let duration = deadline
            .saturating_duration_since(Instant::now())
            .min(HostAction::WaitReady.timeout());
        match self
            .routed_call(
                handle,
                release.operation_id.clone(),
                HostCommand::WaitReady {
                    handle: handle.clone(),
                    timeout_ms: duration.as_millis() as u64,
                    release: release.clone(),
                },
                Some(duration),
            )
            .await?
        {
            HostValue::Ok => Ok(()),
            other => Err(unexpected(other)),
        }
    }

    async fn connect_info_released(
        &self,
        handle: &VmHandle,
        release: &pw_audit::ReleaseRef,
        audit: &dyn pw_audit::Log,
    ) -> Result<ConnectInfo> {
        check_scope(
            audit,
            release,
            pw_pathways::RuntimeScope::ConnectInfo(handle),
        )
        .await?;
        match self
            .routed_call(
                handle,
                release.operation_id.clone(),
                HostCommand::ConnectInfo {
                    handle: handle.clone(),
                    release: release.clone(),
                },
                None,
            )
            .await?
        {
            HostValue::Info(info) => Ok(info),
            other => Err(unexpected(other)),
        }
    }

    async fn status_released(
        &self,
        handle: &VmHandle,
        release: &pw_audit::ReleaseRef,
        audit: &dyn pw_audit::Log,
    ) -> Result<ComputeStatus> {
        check_scope(audit, release, pw_pathways::RuntimeScope::Status(handle)).await?;
        match self
            .routed_call(
                handle,
                release.operation_id.clone(),
                HostCommand::Status {
                    handle: handle.clone(),
                    release: release.clone(),
                },
                None,
            )
            .await?
        {
            HostValue::Status(status) => Ok(status),
            other => Err(unexpected(other)),
        }
    }

    async fn provision(&self, _spec: &PathwaySpec) -> Result<VmHandle> {
        Err(Error::unavailable(
            "unauthorized remote provision; release required",
        ))
    }
    async fn start(&self, _handle: &VmHandle) -> Result<()> {
        Err(Error::unavailable(
            "unauthorized remote start; release required",
        ))
    }
    async fn wait_ready(&self, _handle: &VmHandle, _deadline: Instant) -> Result<()> {
        Err(Error::unavailable(
            "unauthorized remote readiness; release required",
        ))
    }
    async fn connect_info(&self, _handle: &VmHandle) -> Result<ConnectInfo> {
        Err(Error::unavailable(
            "unauthorized remote connect; release required",
        ))
    }
    async fn status(&self, _handle: &VmHandle) -> Result<ComputeStatus> {
        Err(Error::unavailable(
            "unauthorized remote status; release required",
        ))
    }

    async fn destroy(&self, handle: &VmHandle) -> Result<()> {
        let routed = RemoteHandle::decode(handle)?;
        let operation_id = format!("destroy:{}", routed.provision_operation_id);
        match self
            .routed_call(
                handle,
                operation_id,
                HostCommand::Destroy(handle.clone()),
                None,
            )
            .await?
        {
            HostValue::Ok => Ok(()),
            other => Err(unexpected(other)),
        }
    }
}

#[async_trait]
impl RuntimeRecovery for RemoteBackend {
    async fn inventory(&self, cursor: Option<&str>) -> Result<InventoryPage> {
        let mut hosts = self.hosts.recovery_connections(&self.select_labels).await;
        hosts.sort_unstable_by(|left, right| left.binding.host_id.cmp(&right.binding.host_id));
        if hosts.is_empty() {
            return Err(Error::unavailable("no authenticated recovery host is connected"));
        }
        let (index, inner) = match cursor {
            Some(encoded) => {
                if encoded.len() > 2048 {
                    return Err(Error::bad_parameter("oversized recovery inventory cursor"));
                }
                let bytes = URL_SAFE_NO_PAD.decode(encoded)
                    .map_err(|_| Error::bad_parameter("invalid recovery inventory cursor"))?;
                let state: RecoveryCursor = serde_json::from_slice(&bytes)
                    .map_err(|_| Error::bad_parameter("invalid recovery inventory cursor"))?;
                let found = hosts.iter().position(|host| host.binding.host_id == state.host_id);
                match found {
                    Some(index) if hosts[index].binding.generation == state.generation
                        && hosts[index].binding.lease_id == state.lease_id => (index, state.inner),
                    _ => {
                        // Never retarget an old inner cursor to a replacement generation.
                        // Advance past churn so a repeatedly replaced host cannot starve successors.
                        let next = hosts.iter().find(|host| host.binding.host_id > state.host_id)
                            .map(|host| RecoveryCursor::encode(&host.binding, None)).transpose()?;
                        return Ok(quarantined_inventory(
                            encoded, None, next, "inventory host disconnected or changed generation",
                        ));
                    }
                }
            }
            None => (0, None),
        };
        let connection = &hosts[index];
        let successor = hosts.get(index + 1)
            .map(|host| RecoveryCursor::encode(&host.binding, None)).transpose()?;
        let result = async {
            self.hosts.check_authority(connection).await?;
            let operation = OperationIdentity {
                operation_id: format!("recovery-inventory:{}", uuid::Uuid::new_v4()),
                runtime: None,
                deadline: SystemTime::now() + HostAction::Inventory.timeout(),
            };
            let mut page = match self.call(
                connection, operation, HostCommand::Inventory { cursor: inner.clone() },
            ).await? {
                HostValue::Inventory(page) => *page,
                HostValue::RecoveryUnsupported { recovery_required } => {
                    self.hosts.check_authority(connection).await?;
                    self.hosts.observe_recovery(&connection.binding, recovery_required).await?;
                    return Ok(quarantined_inventory(
                        &connection.binding.host_id, Some(connection.binding.clone()),
                        successor.clone(), "runtime adapter explicitly lacks restart recovery",
                    ));
                }
                _ => return Err(Error::access_denied("unexpected recovery inventory response")),
            };
            page.validate()?;
            if page.next.is_some() && page.next == inner {
                return Err(Error::access_denied("nonadvancing host inventory cursor"));
            }
            page.next = match page.next {
                Some(next) => Some(RecoveryCursor::encode(&connection.binding, Some(next))?),
                None => successor.clone(),
            };
            self.hosts.check_authority(connection).await?;
            self.hosts.observe_recovery(&connection.binding, page.recovery_required).await?;
            Ok::<_, Error>(page)
        }.await;
        match result {
            Ok(page) => Ok(page),
            Err(error) => {
                tracing::warn!(host = %connection.binding.host_id, %error, "host inventory quarantined");
                let _ = self.hosts.observe_recovery(&connection.binding, true).await;
                Ok(quarantined_inventory(
                    &connection.binding.host_id, Some(connection.binding.clone()), successor,
                    "authenticated host inventory is unavailable or invalid",
                ))
            }
        }
    }

    async fn recover(&self, request: &RecoveryRequest) -> Result<AbsenceProof> {
        request.validate()?;
        let previous = request
            .previous_host
            .as_ref()
            .ok_or_else(|| Error::access_denied("recovery requires original host binding"))?;
        let host_id = previous.host_id.as_str();
        let connection = self.hosts.recovery_connection(Some(host_id)).await?;
        self.hosts.check_authority(&connection).await?;
        if let Some(previous) = &request.previous_host {
            if previous.host_id != connection.binding.host_id {
                return Err(Error::access_denied("recovery host binding mismatch"));
            }
        }
        let operation = OperationIdentity {
            operation_id: format!("recovery:{}", uuid::Uuid::new_v4()),
            runtime: None,
            deadline: SystemTime::now() + HostAction::Recover.timeout(),
        };
        let value = self
            .call(
                &connection,
                operation,
                HostCommand::Recover {
                    request: request.clone(),
                },
            )
            .await?;
        match value {
            HostValue::AbsenceProof(proof) => {
                proof.validate_for(request)?;
                Ok(*proof)
            }
            other => Err(unexpected(other)),
        }
    }
}

/// Register only the signed binding authenticated by the control-plane TLS acceptor.
pub async fn register_host(
    registry: &HostRegistry,
    binding: HostBinding,
    source_expires: SystemTime,
    host: Arc<HostHandle>,
    capacity: u32,
) -> Result<String> {
    let connection = Arc::new(HostConnection::new(host, binding, source_expires));
    registry.check_authority(&connection).await?;
    let operation = OperationIdentity {
        operation_id: uuid::Uuid::new_v4().to_string(),
        runtime: None,
        deadline: SystemTime::now() + COMMAND_TIMEOUT,
    };
    let caps = match exchange(&connection, &operation, HostCommand::Capabilities).await? {
        HostOutcome::Completed(HostValue::Caps(caps)) => caps,
        HostOutcome::Rejected(failure) => return Err(failure.into_error()),
        _ => {
            return Err(Error::access_denied(
                "host capability response is not current",
            ))
        }
    };
    let recovery_operation = OperationIdentity {
        operation_id: uuid::Uuid::new_v4().to_string(),
        runtime: None,
        deadline: SystemTime::now() + HostAction::Inventory.timeout(),
    };
    let recovery_only = match completed_call(
        registry,
        &connection,
        recovery_operation,
        HostCommand::Inventory { cursor: None },
    )
    .await?
    {
        HostValue::Inventory(page) => {
            page.validate()?;
            page.recovery_required
        }
        HostValue::RecoveryUnsupported { recovery_required } => recovery_required,
        _ => return Err(Error::access_denied("host inventory response is not current")),
    };
    let host_id = connection.binding.host_id.clone();
    let mut entry = crate::registry::HostEntry::new(connection, caps, capacity);
    entry.set_recovery_only(recovery_only);
    registry.register(host_id, entry).await
}
async fn completed_call(
        registry: &HostRegistry,
        connection: &HostConnection,
        operation: OperationIdentity,
        command: HostCommand,
    ) -> Result<HostValue> {
        let action = command.action();
        let duration = operation
            .deadline
            .duration_since(SystemTime::now())
            .map_err(|_| Error::unavailable("host operation deadline elapsed"))?;
        let deadline = Instant::now() + duration.min(action.timeout());
        let mut outcome =
            tokio::time::timeout_at(deadline.into(), exchange(connection, &operation, command))
                .await
                .map_err(|_| {
                    Error::unavailable(
                        "host operation acceptance deadline elapsed; outcome unknown",
                    )
                })??;
        loop {
            match outcome {
                HostOutcome::Completed(value) | HostOutcome::AlreadyCompleted(value) => {
                    return Ok(value)
                }
                HostOutcome::Rejected(failure) => return Err(failure.into_error()),
                HostOutcome::RejectedStaleGeneration => {
                    return Err(Error::access_denied("host generation was fenced"))
                }
                HostOutcome::UnknownAfterDisconnect => {
                    return Err(Error::unavailable(
                        "host operation outcome unknown; cleanup ownership retained",
                    ))
                }
                HostOutcome::Accepted => {}
            }
            if Instant::now() >= deadline {
                // A timed-out caller does not manufacture completion or free the reservation.
                return Err(Error::unavailable(
                    "host operation deadline elapsed; outcome unknown",
                ));
            }
            tokio::time::sleep_until(
                (Instant::now() + Duration::from_millis(25))
                    .min(deadline)
                    .into(),
            )
            .await;
            tokio::time::timeout_at(deadline.into(), registry.check_authority(connection))
                .await
                .map_err(|_| Error::unavailable("host operation authority deadline elapsed"))??;
            outcome = tokio::time::timeout_at(
                deadline.into(),
                exchange(connection, &operation, HostCommand::Outcome(action)),
            )
            .await
            .map_err(|_| Error::unavailable("host operation outcome deadline elapsed"))??;
        }
    }
