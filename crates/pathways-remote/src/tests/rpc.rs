use super::*;
use crate::protocol::*;
use crate::registry::HostConnection;
use pw_pathways::{ConnectInfo, EffectFence, VmHandle};
use tokio::io::AsyncReadExt;
use tokio::sync::Notify;

fn request(
    connection: &HostConnection,
    operation: &OperationIdentity,
    command: HostCommand,
) -> TestResult<HostRequest> {
    Ok(HostRequest {
        version: PROTOCOL_VERSION,
        host_id: connection.binding.host_id.clone(),
        host_generation: connection.binding.generation,
        lease_id: connection.binding.lease_id.clone(),
        sequence: connection.next_sequence()?,
        deadline: SystemTime::now() + COMMAND_TIMEOUT,
        operation: operation.clone(),
        command,
    })
}

async fn wire(connection: &HostConnection, request: HostRequest) -> TestResult<HostReply> {
    let channel = connection.handle.channel_open_session().await?;
    let mut stream = channel.into_stream();
    write_channel_kind(&mut stream, ChannelKind::Control).await?;
    write_frame(&mut stream, &request).await?;
    Ok(tokio::time::timeout(Duration::from_secs(2), read_frame(&mut stream)).await??)
}

async fn terminal(
    connection: &HostConnection,
    operation: &OperationIdentity,
    action: HostAction,
) -> TestResult<HostValue> {
    loop {
        match wire(
            connection,
            request(connection, operation, HostCommand::Outcome(action))?,
        )
        .await?
        .outcome
        {
            HostOutcome::Accepted => tokio::task::yield_now().await,
            HostOutcome::Completed(value) | HostOutcome::AlreadyCompleted(value) => {
                return Ok(value)
            }
            other => {
                return Err(pw_errs::Error::internal(format!(
                    "unexpected operation outcome: {other:?}"
                ))
                .into())
            }
        }
    }
}

#[tokio::test]
async fn dropped_reply_retains_operation_and_stale_generation_cannot_dispatch() -> TestResult {
    let (registry, audit) = wired_registry(MockControls::default()).await?;
    let backend = remote(registry.clone());
    let spec = delegated_spec("lost-provision-reply").await?;
    let placement = placement(&backend, &spec).await?;
    let egress = pw_pathways::EgressPolicySnapshot {
        revision: "revision-1".into(),
        policy: pw_pathways::EgressPolicy::unrestricted(),
        internal_apps: std::collections::BTreeMap::new(),
    };
    let release = authorize(
        &audit,
        RuntimeScope::Provision(&spec, &placement, &egress),
        "lost-provision-reply",
        "provision",
    )
    .await?;
    let (_, connection) = registry.handle_checked("host-1", &[]).await?;
    let operation = OperationIdentity {
        operation_id: "lost-provision-reply".into(),
        runtime: Some(RuntimeIdentity::from_spec(&spec)?),
        deadline: SystemTime::now() + Duration::from_secs(10),
    };
    let command = HostCommand::Provision {
        spec: Box::new(spec),
        placement,
        egress,
        release,
    };
    let mut stale = request(&connection, &operation, command.clone())?;
    stale.host_generation += 1;
    assert!(matches!(
        wire(&connection, stale).await?.outcome,
        HostOutcome::RejectedStaleGeneration
    ));
    let channel = connection.handle.channel_open_session().await?;
    let mut stream = channel.into_stream();
    write_channel_kind(&mut stream, ChannelKind::Control).await?;
    write_frame(
        &mut stream,
        &request(&connection, &operation, command.clone())?,
    )
    .await?;
    let mut partial_reply = [0u8; 1];
    tokio::time::timeout(
        Duration::from_secs(2),
        stream.read_exact(&mut partial_reply),
    )
    .await??;
    // Discard only the reply channel, not the host-owned accepted operation.
    drop(stream);
    let outcome = tokio::time::timeout(
        Duration::from_secs(2),
        terminal(&connection, &operation, HostAction::Provision),
    )
    .await??;
    let handle = match outcome {
        HostValue::Handle(handle) => handle,
        other => {
            return Err(
                pw_errs::Error::internal(format!("expected owned runtime, got {other:?}")).into(),
            )
        }
    };
    match wire(&connection, request(&connection, &operation, command)?)
        .await?
        .outcome
    {
        HostOutcome::AlreadyCompleted(HostValue::Handle(repeated)) => assert_eq!(repeated, handle),
        other => {
            return Err(pw_errs::Error::internal(format!(
                "duplicate provision was not recovered: {other:?}"
            ))
            .into())
        }
    }
    backend.destroy(&handle).await?;
    Ok(())
}

struct StalledReadiness {
    inner: Arc<dyn VmBackend>,
    entered: Arc<Notify>,
}

#[async_trait::async_trait]
impl VmBackend for StalledReadiness {
    fn name(&self) -> &str {
        self.inner.name()
    }
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }
    fn with_fence(&self, fence: Arc<dyn EffectFence>) -> pw_errs::Result<Arc<dyn VmBackend>> {
        Ok(Arc::new(Self {
            inner: self.inner.with_fence(fence)?,
            entered: self.entered.clone(),
        }))
    }
    async fn provision(&self, spec: &PathwaySpec) -> pw_errs::Result<VmHandle> {
        self.inner.provision(spec).await
    }
    async fn start(&self, handle: &VmHandle) -> pw_errs::Result<()> {
        self.inner.start(handle).await
    }
    async fn wait_ready(&self, _handle: &VmHandle, _deadline: Instant) -> pw_errs::Result<()> {
        self.entered.notify_one();
        std::future::pending().await
    }
    async fn connect_info(&self, handle: &VmHandle) -> pw_errs::Result<ConnectInfo> {
        self.inner.connect_info(handle).await
    }
    async fn status(&self, handle: &VmHandle) -> pw_errs::Result<ComputeStatus> {
        self.inner.status(handle).await
    }
    async fn destroy(&self, handle: &VmHandle) -> pw_errs::Result<()> {
        self.inner.destroy(handle).await
    }
}

#[tokio::test]
async fn cancelling_stalled_rpc_does_not_serialize_unrelated_cleanup() -> TestResult {
    let entered = Arc::new(Notify::new());
    let (registry, audit) = wired_backend(Arc::new(StalledReadiness {
        inner: Arc::new(MockBackend::new("mock")),
        entered: entered.clone(),
    })).await?;
    let backend = remote(registry.clone());
    let mut handles = Vec::new();
    for operation in ["stalled-runtime", "cleanup-runtime"] {
        let spec = delegated_spec(operation).await?;
        let placement = placement(&backend, &spec).await?;
        let egress = pw_pathways::EgressPolicySnapshot {
            revision: "revision-1".into(),
            policy: pw_pathways::EgressPolicy::unrestricted(),
            internal_apps: std::collections::BTreeMap::new(),
        };
        let release = authorize(
            &audit,
            RuntimeScope::Provision(&spec, &placement, &egress),
            operation,
            "provision",
        ).await?;
        handles.push(
            backend.provision_released(&spec, &placement, &egress, &release, audit.as_ref()).await?,
        );
    }
    let (_, connection) = registry.handle_checked("host-1", &[]).await?;
    let release = authorize(
        &audit,
        RuntimeScope::WaitReady(&handles[0]),
        "stalled-runtime",
        "wait",
    )
    .await?;
    let operation = OperationIdentity {
        operation_id: "stalled-runtime".into(),
        runtime: Some(RemoteHandle::decode(&handles[0])?.runtime),
        deadline: SystemTime::now() + Duration::from_secs(60),
    };
    let reply = wire(
        &connection,
        request(
            &connection,
            &operation,
            HostCommand::WaitReady {
                handle: handles[0].clone(),
                timeout_ms: 60_000,
                release,
            },
        )?,
    )
    .await?;
    assert!(matches!(reply.outcome, HostOutcome::Accepted));
    tokio::time::timeout(Duration::from_secs(2), entered.notified()).await?;
    // The backend is actually blocked; another runtime must still be destroyable.
    tokio::time::timeout(Duration::from_secs(2), backend.destroy(&handles[1])).await??;
    let reply = wire(
        &connection,
        request(
            &connection,
            &operation,
            HostCommand::Cancel(HostAction::WaitReady),
        )?,
    )
    .await?;
    assert!(matches!(reply.outcome, HostOutcome::UnknownAfterDisconnect));
    let status = authorize(
        &audit,
        RuntimeScope::Status(&handles[1]),
        "cleanup-runtime",
        "status",
    )
    .await?;
    assert_eq!(
        backend
            .status_released(&handles[1], &status, audit.as_ref())
            .await?,
        ComputeStatus::Terminated
    );
    backend.destroy(&handles[0]).await?;
    Ok(())
}
