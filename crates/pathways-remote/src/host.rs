//! Authenticated host RPC with independently cancellable, journal-owned operations.
use crate::journal::{HostSession, OperationFence};
use crate::protocol::{
    read_channel_kind, read_frame, write_frame, ChannelKind, HostAction, HostCommand, HostFailure,
    HostOutcome, HostReply, HostRequest, HostValue, RemoteHandle, COMMAND_TIMEOUT,
    PROTOCOL_VERSION,
};
use async_trait::async_trait;
use pw_audit::Log;
use pw_errs::{Error, Result};
use pw_pathways::{EffectFence, VmBackend};
#[cfg(test)]
use pw_tunnel::connection::RelaySession;
#[cfg(test)]
use pw_tunnel::establish_relay;
use pw_tunnel::{ChannelHandler, RwStream};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, Semaphore};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

const MAX_COMMANDS: usize = 64;
type WorkKey = (String, HostAction);

struct Work {
    request: HostRequest,
    fence: Arc<OperationFence>,
    queued_at: Instant,
}

/// Constructed only after the host binary authenticates its enrolled control-plane peer.
pub struct HostRpcHandler {
    backend: Arc<dyn VmBackend>,
    audit: Arc<dyn Log>,
    session: Arc<HostSession>,
    queue: mpsc::Sender<Work>,
    active: Mutex<HashMap<WorkKey, Arc<OperationFence>>>,
    admission: Mutex<()>,
    frames: Arc<Semaphore>,
}

impl HostRpcHandler {
    fn new(
        backend: Arc<dyn VmBackend>,
        audit: Arc<dyn Log>,
        session: Arc<HostSession>,
        queue: mpsc::Sender<Work>,
    ) -> Self {
        Self {
            backend,
            audit,
            session,
            queue,
            active: Mutex::new(HashMap::new()),
            admission: Mutex::new(()),
            frames: Arc::new(Semaphore::new(MAX_COMMANDS)),
        }
    }

    async fn released(
        &self,
        request: &HostRequest,
        release: &pw_audit::ReleaseRef,
        scope: pw_pathways::RuntimeScope<'_>,
    ) -> Result<()> {
        if !matches!(
            request.command.action(),
            HostAction::Status | HostAction::ConnectInfo
        ) && release.operation_id != request.operation.operation_id
        {
            return Err(Error::access_denied(
                "host operation does not own audit release",
            ));
        }
        let expected = scope.fingerprint(release)?;
        let receipt = self.audit.check_release(release).await?;
        if receipt.scope_hash.as_deref() != Some(expected.as_str()) {
            return Err(Error::access_denied("audit release scope mismatch"));
        }
        self.session.check()
    }

    fn local_handle(
        &self,
        request: &HostRequest,
        handle: &pw_pathways::VmHandle,
    ) -> Result<pw_pathways::VmHandle> {
        let routed = RemoteHandle::decode(handle)?;
        if routed.host_id != self.session.binding.host_id
            || routed.host_generation != self.session.binding.generation
            || routed.lease_id != self.session.binding.lease_id
            || request.operation.runtime.as_ref() != Some(&routed.runtime)
        {
            return Err(Error::access_denied(
                "host runtime ownership or generation mismatch",
            ));
        }
        self.session.journal().owned(&routed.runtime, handle)?;
        Ok(routed.inner)
    }

    fn recovery_allowed(command: &HostCommand) -> bool {
        matches!(command, HostCommand::Capabilities | HostCommand::Inventory { .. }
            | HostCommand::Recover { .. } | HostCommand::Destroy(_)
            | HostCommand::Outcome(_) | HostCommand::Cancel(_))
    }

    async fn execute(
        &self,
        request: &HostRequest,
        fence: Arc<OperationFence>,
    ) -> Result<HostValue> {
        fence.check()?;
        if self.session.recovery_only() && !Self::recovery_allowed(&request.command) {
            return Err(Error::unavailable("host entered recovery-only before execution"));
        }
        let backend = self.backend.with_fence(fence.clone())?;
        match &request.command {
            HostCommand::Inventory { cursor } => {
                let Some(recovery) = backend.recovery() else {
                    return Ok(HostValue::RecoveryUnsupported {
                        recovery_required: self.session.recovery_only(),
                    });
                };
                let mut page = recovery.inventory(cursor.as_deref()).await?;
                self.session.journal().join_inventory(&mut page)?;
                page.validate()?;
                self.session.observe_inventory(cursor.as_deref(), &mut page)?;
                return Ok(HostValue::Inventory(Box::new(page)));
            }
            HostCommand::Recover { request: recovery_request } => {
                self.session.journal().authorize_recovery(recovery_request)?;
                let recovery = backend.recovery().ok_or_else(|| {
                    Error::unavailable("runtime backend does not support authenticated recovery")
                })?;
                let proof = recovery.recover(recovery_request).await?;
                proof.validate_for(recovery_request)?;
                self.session.journal().reconcile(recovery_request, &proof)?;
                return Ok(HostValue::AbsenceProof(Box::new(proof)));
            }
            _ => {}
        }
        match &request.command {
            HostCommand::Provision {
                spec,
                placement,
                egress,
                release,
            } => {
                if placement.host_id != self.session.binding.host_id
                    || placement.host_binding.as_ref() != Some(&self.session.binding)
                {
                    return Err(Error::access_denied("placement host identity or binding mismatch"));
                }
                let identity = spec.identity.as_ref().ok_or_else(|| {
                    Error::access_denied("provision lacks delegated runtime identity")
                })?;
                let runtime = request
                    .operation
                    .runtime
                    .as_ref()
                    .ok_or_else(|| Error::access_denied("provision lacks runtime ownership"))?;
                if pw_pathways::RuntimeIdentity::from_spec(spec)? != *runtime
                    || identity.operation_id != request.operation.operation_id
                {
                    return Err(Error::access_denied("provision operation binding mismatch"));
                }
                self.released(
                    request,
                    release,
                    pw_pathways::RuntimeScope::Provision(spec, placement, egress),
                )
                .await?;
                fence.check()?;
                let inner = backend
                    .provision_released(spec, placement, egress, release, self.audit.as_ref())
                    .await?;
                fence.check()?;
                Ok(HostValue::Handle(
                    RemoteHandle {
                        host_id: self.session.binding.host_id.clone(),
                        host_generation: self.session.binding.generation,
                        lease_id: self.session.binding.lease_id.clone(),
                        runtime: runtime.clone(),
                        provision_operation_id: request.operation.operation_id.clone(),
                        inner,
                    }
                    .encode()?,
                ))
            }
            HostCommand::UpdateEgress {
                handle,
                expected_revision,
                snapshot,
                release,
            } => {
                self.released(
                    request,
                    release,
                    pw_pathways::RuntimeScope::UpdateEgress(
                        handle,
                        expected_revision,
                        snapshot,
                    ),
                )
                .await?;
                let local = self.local_handle(request, handle)?;
                fence.check()?;
                let status = backend
                    .update_egress_released(
                        &local,
                        expected_revision,
                        snapshot,
                        release,
                        self.audit.as_ref(),
                    )
                    .await?;
                fence.check()?;
                Ok(HostValue::EgressStatus(status))
            }
            HostCommand::Start { handle, release } => {
                self.released(request, release, pw_pathways::RuntimeScope::Start(handle))
                    .await?;
                let local = self.local_handle(request, handle)?;
                backend.start(&local).await?;
                Ok(HostValue::Ok)
            }
            HostCommand::WaitReady {
                handle,
                timeout_ms,
                release,
            } => {
                self.released(
                    request,
                    release,
                    pw_pathways::RuntimeScope::WaitReady(handle),
                )
                .await?;
                let local = self.local_handle(request, handle)?;
                let deadline = (Instant::now() + Duration::from_millis((*timeout_ms).min(60_000)))
                    .min(fence.deadline);
                backend.wait_ready(&local, deadline).await?;
                Ok(HostValue::Ok)
            }
            HostCommand::ConnectInfo { handle, release } => {
                self.released(
                    request,
                    release,
                    pw_pathways::RuntimeScope::ConnectInfo(handle),
                )
                .await?;
                let local = self.local_handle(request, handle)?;
                Ok(HostValue::Info(backend.connect_info(&local).await?))
            }
            HostCommand::Status { handle, release } => {
                self.released(request, release, pw_pathways::RuntimeScope::Status(handle))
                    .await?;
                let local = self.local_handle(request, handle)?;
                Ok(HostValue::Status(backend.status(&local).await?))
            }
            HostCommand::Destroy(handle) => {
                let local = self.local_handle(request, handle)?;
                backend.destroy(&local).await?;
                Ok(HostValue::Ok)
            }
            _ => Err(Error::bad_parameter(
                "non-lifecycle command entered runtime worker",
            )),
        }
    }

    fn dispatch(&self, request: HostRequest) -> Result<HostOutcome> {
        request.validate(SystemTime::now())?;
        self.session.check()?;
        if request.host_id != self.session.binding.host_id
            || request.host_generation != self.session.binding.generation
            || request.lease_id != self.session.binding.lease_id
        {
            return Ok(HostOutcome::RejectedStaleGeneration);
        }
        if self.session.recovery_only() && !Self::recovery_allowed(&request.command)
        {
            return Ok(HostOutcome::Rejected(HostFailure::from(Error::unavailable(
                "host is authenticated for recovery only",
            ))));
        }
        let _admission = self
            .admission
            .lock()
            .map_err(|_| Error::internal("host admission lock poisoned"))?;
        let action = request.command.action();
        match &request.command {
            HostCommand::Capabilities => {
                return Ok(HostOutcome::Completed(HostValue::Caps(
                    self.backend.capabilities(),
                )))
            }
            HostCommand::Outcome(_) => return self.session.journal().outcome(&request),
            HostCommand::Cancel(_) => {
                let outcome = self.session.journal().outcome(&request)?;
                if let Some(fence) = self
                    .active
                    .lock()
                    .map_err(|_| Error::internal("host worker map poisoned"))?
                    .get(&(request.operation.operation_id.clone(), action))
                {
                    fence.cancelled.cancel();
                }
                return Ok(match outcome {
                    HostOutcome::Accepted => HostOutcome::UnknownAfterDisconnect,
                    other => other,
                });
            }
            _ => {}
        }
        let permit = self
            .queue
            .try_reserve()
            .map_err(|_| Error::unavailable("host worker queue is full or stopped"))?;
        if let Some(outcome) = self.session.journal().accept(&request)? {
            return Ok(outcome);
        }
        let fence = match self.session.operation(&request) {
            Ok(fence) => fence,
            Err(error) => {
                self.session.journal().finish(
                    &request.operation,
                    action,
                    HostOutcome::UnknownAfterDisconnect,
                )?;
                return Err(error);
            }
        };
        self.active
            .lock()
            .map_err(|_| Error::internal("host worker map poisoned"))?
            .insert(
                (request.operation.operation_id.clone(), action),
                fence.clone(),
            );
        permit.send(Work { request, fence, queued_at: Instant::now() });
        Ok(HostOutcome::Accepted)
    }

    async fn workers(self: Arc<Self>, mut queue: mpsc::Receiver<Work>) -> Result<()> {
        let mut tasks = JoinSet::new();
        let mut health = tokio::time::interval(Duration::from_millis(25));
        let mut failure = None;
        loop {
            tokio::select! {
                biased;
                _ = self.session.shutdown.cancelled() => break,
                _ = health.tick() => if let Err(error) = self.session.check() { failure = Some(error); break; },
                result = tasks.join_next(), if !tasks.is_empty() => {
                    match result {
                        Some(Ok(Ok(()))) => {},
                        Some(Ok(Err(error))) => { failure = Some(error); break; },
                        Some(Err(error)) => { failure = Some(Error::internal(format!("host operation owner failed: {error}"))); break; },
                        None => {}
                    }
                },
                work = queue.recv(), if tasks.len() < MAX_COMMANDS => {
                    let Some(work) = work else { failure = Some(Error::internal("host operation queue closed unexpectedly")); break; };
                    let owner = self.clone();
                    tasks.spawn(async move {
                        let action = work.request.command.action();
                        let outcome = tokio::select! {
                            biased;
                            _ = tokio::time::sleep_until((work.queued_at + Duration::from_secs(30)).into()) => {
                                work.fence.cancelled.cancel();
                                HostOutcome::UnknownAfterDisconnect
                            },
                            _ = work.fence.cancelled.cancelled() => HostOutcome::UnknownAfterDisconnect,
                            _ = tokio::time::sleep_until(work.fence.deadline.into()) => {
                                work.fence.cancelled.cancel();
                                HostOutcome::UnknownAfterDisconnect
                            },
                            result = owner.execute(&work.request, work.fence.clone()) => match result {
                                Ok(value) => match work.fence.check() {
                                    Ok(()) => HostOutcome::Completed(value),
                                    Err(_) => HostOutcome::UnknownAfterDisconnect,
                                },
                                Err(error) => {
                                    tracing::warn!(%error, operation = %work.request.operation.operation_id, "host operation retains uncertain cleanup ownership");
                                    HostOutcome::UnknownAfterDisconnect
                                },
                            }
                        };
                        if action == HostAction::Inventory && !matches!(&outcome, HostOutcome::Completed(_)) {
                            owner.session.quarantine_inventory()?;
                        }
                        owner.session.journal().finish(&work.request.operation, action, outcome)?;
                        owner.active.lock().map_err(|_| Error::internal("host worker map poisoned"))?.remove(&(work.request.operation.operation_id, action));
                        Ok::<_, Error>(())
                    });
                }
            }
        }
        self.session.shutdown.cancel();
        queue.close();
        while let Some(work) = queue.recv().await {
            work.fence.cancelled.cancel();
            self.session.journal().finish(
                &work.request.operation,
                work.request.command.action(),
                HostOutcome::UnknownAfterDisconnect,
            )?;
        }
        let drained = tokio::time::timeout(Duration::from_secs(30), async {
            while let Some(result) = tasks.join_next().await {
                result
                    .map_err(|error| Error::internal(format!("host worker shutdown: {error}")))??;
            }
            Ok::<_, Error>(())
        })
        .await;
        match drained {
            Ok(result) => result?,
            Err(_) => {
                tasks.abort_all();
                while tasks.join_next().await.is_some() {}
                return Err(Error::unavailable("host worker shutdown deadline elapsed"));
            }
        }
        match failure {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

#[async_trait]
impl ChannelHandler for HostRpcHandler {
    async fn handle(&self, mut stream: Box<dyn RwStream>) -> Result<()> {
        let _permit = self
            .frames
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::unavailable("too many host RPC frames"))?;
        let kind = tokio::time::timeout(COMMAND_TIMEOUT, read_channel_kind(&mut stream))
            .await
            .map_err(|_| Error::unavailable("host channel kind deadline elapsed"))??;
        if kind != ChannelKind::Control {
            return Err(Error::access_denied("non-control channel sent to RPC handler"));
        }
        let request: HostRequest = tokio::time::timeout(COMMAND_TIMEOUT, read_frame(&mut stream))
            .await
            .map_err(|_| Error::unavailable("host request frame deadline elapsed"))??;
        let mut reply = HostReply {
            version: PROTOCOL_VERSION,
            sequence: request.sequence,
            operation_id: request.operation.operation_id.clone(),
            action: request.command.action(),
            outcome: HostOutcome::UnknownAfterDisconnect,
        };
        reply.outcome = match self.dispatch(request) {
            Ok(outcome) => outcome,
            Err(error) => HostOutcome::Rejected(error.into()),
        };
        tokio::time::timeout(COMMAND_TIMEOUT, write_frame(&mut stream, &reply))
            .await
            .map_err(|_| Error::unavailable("host reply frame deadline elapsed"))?
    }
}
/// Per-connection CP authority handler factory. Implementations must capture the
/// authenticated binding supplied here; request fields are never the source of host identity.
pub trait HostAuthorityFactory: Send + Sync + 'static {
    fn for_host(
        &self,
        binding: pw_identity::HostBinding,
        source_expires: SystemTime,
    ) -> Arc<dyn ChannelHandler>;
}

struct HostChannels {
    rpc: Arc<HostRpcHandler>,
    runtime: Arc<pw_session::guard::SessionRuntime>,
}
impl pw_identity::forwarded::ForwardedHandler for HostChannels {
    async fn handle(&self, _channel: pw_identity::forwarded::ForwardedChannel) -> Result<()> {
        Err(Error::access_denied("host does not accept ordinary forwarded application channels"))
    }
    async fn control(&self, stream: russh::ChannelStream<russh::client::Msg>) -> Result<()> {
        self.rpc.handle(Box::new(stream)).await
    }
    async fn shutdown(&self) -> Result<()> {
        self.rpc.session.shutdown.cancel();
        self.runtime.shutdown().await
    }
}

pub struct HostAgentServer;

impl HostAgentServer {
    #[cfg(test)]
    pub(crate) async fn serve_fixture<R>(
        stream: R,
        host_key: russh::keys::PrivateKey,
        backend: Arc<dyn VmBackend>,
        audit: Arc<dyn Log>,
        authority: Arc<HostSession>,
        shutdown: CancellationToken,
    ) -> Result<()>
    where
        R: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        authority.check()?;
        let (sender, receiver) = mpsc::channel(MAX_COMMANDS);
        let handler = Arc::new(HostRpcHandler::new(
            backend,
            audit,
            authority.clone(),
            sender,
        ));
        let mut session = Box::new(establish_relay(stream, host_key, handler.clone()).await?);
        let workers = handler.workers(receiver);
        tokio::pin!(workers);
        let mut workers_finished = false;
        let result = tokio::select! {
            biased;
            _ = shutdown.cancelled() => Ok(()),
            result = &mut workers => { workers_finished = true; result },
            result = session.wait_closed() => result,
        };
        authority.shutdown.cancel();
        let closed = session.close().await;
        let workers = if workers_finished {
            Ok(())
        } else {
            workers.await
        };
        result.and(closed).and(workers)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn serve<R>(
        tls: tokio_rustls::client::TlsStream<R>,
        host_key: russh::keys::PrivateKey,
        trust: &[String],
        backend: Arc<dyn VmBackend>,
        audit: Arc<dyn Log>,
        authority: Arc<HostSession>,
        client: &crate::host_authority::HostAuthorityClient,
        shutdown: CancellationToken,
    ) -> Result<()>
    where R: AsyncRead + AsyncWrite + Unpin + Send + 'static {
        authority.check()?;
        let (sender, receiver) = mpsc::channel(MAX_COMMANDS);
        let handler = Arc::new(HostRpcHandler::new(backend, audit, authority.clone(), sender));
        // Followed guards obtain all authority from the authenticated CP protocol.
        // This registry owns their joined cleanup; it never locally authorizes a flow.
        let runtime = Arc::new(pw_session::guard::SessionRuntime::new(pw_backend::MemoryBackend::new()));
        let channels = Arc::new(HostChannels { rpc: handler.clone(), runtime: runtime.clone() });
        let mut session = pw_identity::forwarded::establish_host(tls, host_key, trust, channels).await?;
        let mut requests = match client.attach() {
            Ok(requests) => requests,
            Err(error) => {
                session.close().await?;
                return Err(error);
            }
        };
        let workers = handler.workers(receiver);
        tokio::pin!(workers);
        let mut workers_finished = false;
        let mut pending = JoinSet::new();
        let result = loop {
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => break Ok(()),
                _ = authority.shutdown.cancelled() => break Ok(()),
                result = &mut workers => { workers_finished = true; break result; },
                result = session.wait_closed() => break result,
                completed = pending.join_next(), if !pending.is_empty() => {
                    match completed {
                        Some(Ok(Err(error))) => break Err(error),
                        Some(Err(error)) => break Err(Error::unavailable(format!("authority admission owner exited: {error}"))),
                        _ => {}
                    }
                },
                request = requests.recv(), if pending.len() < crate::host_authority::MAX_ADMISSIONS => {
                    let Some(request) = request else { break Err(Error::unavailable("authority request owner closed")); };
                    if request.reply.is_closed() { continue; }
                    if let Err(error) = authority.check() {
                        let _ = request.reply.send(Err(error));
                        break Err(Error::access_denied("host authority ended during admission"));
                    }
                    let opened = tokio::select! {
                        biased;
                        _ = shutdown.cancelled() => break Ok(()),
                        _ = authority.shutdown.cancelled() => break Ok(()),
                        result = tokio::time::timeout(Duration::from_secs(3), session.authority_channel(&request.request)) =>
                            result.map_err(|_| Error::unavailable("authority channel open timed out")).and_then(|result| result),
                    };
                    match opened {
                        Err(error) => { let _ = request.reply.send(Err(error)); },
                        Ok(admission) => {
                            let runtime = runtime.clone();
                            pending.spawn(async move {
                                let result = match admission.await {
                                    Ok(channel) => crate::host_authority::receive(&runtime, channel, &request.owner).await,
                                    Err(error) => Err(error),
                                };
                                if let Err(Ok((guard, stream))) = request.reply.send(result) {
                                    drop(stream);
                                    guard.stop().await?;
                                }
                                Ok::<(), Error>(())
                            });
                        }
                    }
                }
            }
        };
        authority.shutdown.cancel();
        requests.close();
        drop(requests);
        // Close the authenticated relay before joining admission owners.  A pending
        // authority channel observes this close and can release its SessionGuard;
        // aborting the JoinSet first used to drop that owner and leave a runtime
        // attached until a host process restart.
        let closed = session.close().await;
        let joined = tokio::time::timeout(Duration::from_secs(5), async {
            let mut joined = Ok(());
            while let Some(result) = pending.join_next().await {
                match result {
                    Ok(result) => joined = joined.and(result),
                    Err(error) if error.is_cancelled() => {},
                    Err(error) => joined = joined.and(Err(Error::unavailable(
                        format!("authority admission cleanup: {error}"),
                    ))),
                }
            }
            joined
        }).await;
        let joined = match joined {
            Ok(result) => result,
            Err(_) => {
                // A peer that never closes is bounded, but its owner remains
                // journal-uncertain rather than being reported as stopped.
                pending.abort_all();
                while pending.join_next().await.is_some() {}
                Err(Error::unavailable("authority admission cleanup deadline elapsed"))
            }
        };
        let workers = if workers_finished { Ok(()) } else { workers.await };
        result.and(joined).and(closed).and(workers)
    }
}
