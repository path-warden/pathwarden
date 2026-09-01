//! Control-plane side: a [`VmBackend`] that forwards the lifecycle over the host-agent RPC
//! (design.md §3.5; Requirement 5.1, 5.5, 5.8).
//!
//! [`RemoteBackend`] is registered in the orchestrator's backend registry like any other backend.
//! `provision` selects an eligible host via the [`HostRegistry`] and encodes the chosen host into the
//! returned [`VmHandle`] as `host_id::inner`, so every subsequent call routes to the same host. A
//! dropped channel surfaces as `Unavailable`, which the orchestrator turns into `Failed` + reconcile.

use crate::protocol::{read_frame, write_frame, HostCommand, HostReply};
use crate::registry::{HostHandle, HostRegistry};
use async_trait::async_trait;
use pw_errs::{Error, Result};
use pw_pathways::{Capabilities, ComputeStatus, ConnectInfo, PathwaySpec, VmBackend, VmHandle};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::Mutex;

/// The proxy-side stream of one host's persistent RPC channel (server-opened; Requirement 5).
type RpcChannel = russh::ChannelStream<russh::server::Msg>;

/// A backend that runs Pathways on remote host agents.
pub struct RemoteBackend {
    name: String,
    hosts: Arc<HostRegistry>,
    /// The fleet's advertised capabilities, used for capability validation in the orchestrator.
    caps: Capabilities,
    /// Labels a host must carry to be eligible (merged with the spec's labels at selection).
    select_labels: BTreeMap<String, String>,
    /// One persistent request/reply channel per host id; calls to a host are serialized over it.
    channels: Mutex<HashMap<String, Arc<Mutex<RpcChannel>>>>,
}

impl RemoteBackend {
    pub fn new(
        name: impl Into<String>,
        hosts: Arc<HostRegistry>,
        caps: Capabilities,
        select_labels: BTreeMap<String, String>,
    ) -> Self {
        RemoteBackend {
            name: name.into(),
            hosts,
            caps,
            select_labels,
            channels: Mutex::new(HashMap::new()),
        }
    }

    /// Get the cached RPC channel for `host_id`, opening a fresh one if absent.
    async fn channel_for(&self, host_id: &str) -> Result<Arc<Mutex<RpcChannel>>> {
        {
            let map = self.channels.lock().await;
            if let Some(c) = map.get(host_id) {
                return Ok(c.clone());
            }
        }
        let host = self.hosts.handle(host_id).await?;
        let channel = host
            .channel_open_session()
            .await
            .map_err(|e| Error::unavailable(format!("host channel open: {e}")))?;
        let arc = Arc::new(Mutex::new(channel.into_stream()));
        self.channels
            .lock()
            .await
            .insert(host_id.to_string(), arc.clone());
        Ok(arc)
    }

    /// Drop a host's cached channel (after an IO error, so the next call reopens).
    async fn drop_channel(&self, host_id: &str) {
        self.channels.lock().await.remove(host_id);
    }

    /// Send one command to `host_id` over its persistent channel and read the reply.
    async fn call(&self, host_id: &str, cmd: &HostCommand) -> Result<HostReply> {
        let channel = self.channel_for(host_id).await?;
        let mut stream = channel.lock().await;
        match try_call(&mut stream, cmd).await {
            Ok(reply) => Ok(reply),
            Err(e) => {
                drop(stream);
                self.drop_channel(host_id).await;
                Err(e)
            }
        }
    }
}

async fn try_call(stream: &mut RpcChannel, cmd: &HostCommand) -> Result<HostReply> {
    write_frame(stream, cmd).await?;
    read_frame(stream).await
}

/// Encode a host-routed handle.
fn compose_handle(host_id: &str, inner: &VmHandle) -> VmHandle {
    VmHandle::new(format!("{host_id}::{}", inner.0))
}

/// Split a host-routed handle into `(host_id, inner)`.
fn split_handle(h: &VmHandle) -> Result<(String, VmHandle)> {
    match h.0.split_once("::") {
        Some((host, inner)) => Ok((host.to_string(), VmHandle::new(inner))),
        None => Err(Error::bad_parameter(format!(
            "malformed remote handle '{}'",
            h.0
        ))),
    }
}

/// Map an `Err` reply to a typed error.
fn into_err(reply: HostReply) -> Error {
    match reply {
        HostReply::Err(msg) => Error::unavailable(format!("host agent: {msg}")),
        other => Error::internal(format!("unexpected host reply: {other:?}")),
    }
}

#[async_trait]
impl VmBackend for RemoteBackend {
    fn name(&self) -> &str {
        &self.name
    }

    fn capabilities(&self) -> Capabilities {
        self.caps.clone()
    }

    async fn provision(&self, spec: &PathwaySpec) -> Result<VmHandle> {
        // Merge fleet-required labels with the spec's labels for host selection.
        let mut required = self.select_labels.clone();
        required.extend(spec.labels.clone());
        // select() reserves a capacity slot on the chosen host; release it if provisioning fails.
        let (host_id, _) = self.hosts.select(&required).await?;
        let result = self
            .call(&host_id, &HostCommand::Provision(Box::new(spec.clone())))
            .await;
        match result {
            Ok(HostReply::Handle(inner)) => Ok(compose_handle(&host_id, &inner)),
            Ok(other) => {
                self.hosts.release(&host_id).await;
                Err(into_err(other))
            }
            Err(e) => {
                self.hosts.release(&host_id).await;
                Err(e)
            }
        }
    }

    async fn start(&self, handle: &VmHandle) -> Result<()> {
        let (host_id, inner) = split_handle(handle)?;
        match self.call(&host_id, &HostCommand::Start(inner)).await? {
            HostReply::Ok => Ok(()),
            other => Err(into_err(other)),
        }
    }

    async fn wait_ready(&self, handle: &VmHandle, deadline: Instant) -> Result<()> {
        let (host_id, inner) = split_handle(handle)?;
        let timeout_ms = deadline
            .saturating_duration_since(Instant::now())
            .as_millis()
            .min(u64::MAX as u128) as u64;
        match self
            .call(
                &host_id,
                &HostCommand::WaitReady {
                    handle: inner,
                    timeout_ms,
                },
            )
            .await?
        {
            HostReply::Ok => Ok(()),
            other => Err(into_err(other)),
        }
    }

    async fn connect_info(&self, handle: &VmHandle) -> Result<ConnectInfo> {
        let (host_id, inner) = split_handle(handle)?;
        match self
            .call(&host_id, &HostCommand::ConnectInfo(inner))
            .await?
        {
            HostReply::Info(info) => Ok(info),
            other => Err(into_err(other)),
        }
    }

    async fn status(&self, handle: &VmHandle) -> Result<ComputeStatus> {
        let (host_id, inner) = split_handle(handle)?;
        // A host that has disconnected makes its Pathways unreachable -> report Failed so the
        // orchestrator reconciles them (Requirement 5.8).
        if self.hosts.handle(&host_id).await.is_err() {
            return Ok(ComputeStatus::Failed);
        }
        match self.call(&host_id, &HostCommand::Status(inner)).await {
            Ok(HostReply::Status(s)) => Ok(s),
            Ok(other) => Err(into_err(other)),
            Err(_) => Ok(ComputeStatus::Failed),
        }
    }

    async fn destroy(&self, handle: &VmHandle) -> Result<()> {
        let (host_id, inner) = split_handle(handle)?;
        // A disconnected host has already lost the runtime; treat teardown as done (idempotent).
        if self.hosts.handle(&host_id).await.is_err() {
            return Ok(());
        }
        let reply = self.call(&host_id, &HostCommand::Destroy(inner)).await?;
        // Free the capacity slot reserved at selection once the runtime is gone.
        self.hosts.release(&host_id).await;
        match reply {
            HostReply::Ok => Ok(()),
            other => Err(into_err(other)),
        }
    }
}

/// Register a host agent's live tunnel after fetching its advertised capabilities over the RPC.
/// Used by the proxy tunnel dispatch when a `pathways-host` agent connects.
pub async fn register_host(
    registry: &HostRegistry,
    host_id: impl Into<String>,
    host: Arc<HostHandle>,
    labels: BTreeMap<String, String>,
    capacity: u32,
) -> Result<()> {
    // One-shot Capabilities query over a transient channel.
    let channel = host
        .channel_open_session()
        .await
        .map_err(|e| Error::unavailable(format!("host channel open: {e}")))?;
    let mut stream = channel.into_stream();
    let caps = match try_call(&mut stream, &HostCommand::Capabilities).await? {
        HostReply::Caps(c) => c,
        other => return Err(into_err(other)),
    };
    registry
        .register(
            host_id,
            crate::registry::HostEntry::new(host, caps, labels, capacity),
        )
        .await;
    Ok(())
}
