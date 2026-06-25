//! Host-agent side: serve the RPC protocol by driving a *local* [`VmBackend`] (design.md §3.5).
//!
//! [`HostAgentServer`] runs the inner SSH server (`pw_tunnel::serve_relay_with`) with a
//! [`HostRpcHandler`]; every channel is one RPC: read a [`HostCommand`], execute it against the local
//! backend, write a [`HostReply`].

use crate::protocol::{read_frame, write_frame, HostCommand, HostReply};
use async_trait::async_trait;
use pw_errs::Result;
use pw_pathways::VmBackend;
use pw_tunnel::{serve_relay_with, ChannelHandler, RwStream};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};

/// Dispatches one framed [`HostCommand`] per channel to the local backend.
pub struct HostRpcHandler {
    backend: Arc<dyn VmBackend>,
}

impl HostRpcHandler {
    pub fn new(backend: Arc<dyn VmBackend>) -> Self {
        HostRpcHandler { backend }
    }

    async fn dispatch(&self, cmd: HostCommand) -> HostReply {
        match cmd {
            HostCommand::Capabilities => HostReply::Caps(self.backend.capabilities()),
            HostCommand::Provision(spec) => match self.backend.provision(&spec).await {
                Ok(h) => HostReply::Handle(h),
                Err(e) => HostReply::Err(e.to_string()),
            },
            HostCommand::Start(h) => reply_unit(self.backend.start(&h).await),
            HostCommand::WaitReady { handle, timeout_ms } => {
                let deadline = Instant::now() + Duration::from_millis(timeout_ms);
                reply_unit(self.backend.wait_ready(&handle, deadline).await)
            }
            HostCommand::ConnectInfo(h) => match self.backend.connect_info(&h).await {
                Ok(info) => HostReply::Info(info),
                Err(e) => HostReply::Err(e.to_string()),
            },
            HostCommand::Status(h) => match self.backend.status(&h).await {
                Ok(s) => HostReply::Status(s),
                Err(e) => HostReply::Err(e.to_string()),
            },
            HostCommand::Destroy(h) => reply_unit(self.backend.destroy(&h).await),
        }
    }
}

fn reply_unit(r: Result<()>) -> HostReply {
    match r {
        Ok(()) => HostReply::Ok,
        Err(e) => HostReply::Err(e.to_string()),
    }
}

#[async_trait]
impl ChannelHandler for HostRpcHandler {
    async fn handle(&self, mut stream: Box<dyn RwStream>) -> Result<()> {
        // One channel carries a sequence of request/reply frames; loop until the client closes it
        // (a read error == EOF/closed channel, which is a clean end of the RPC stream).
        loop {
            let cmd: HostCommand = match read_frame(&mut stream).await {
                Ok(c) => c,
                Err(_) => return Ok(()),
            };
            let reply = self.dispatch(cmd).await;
            write_frame(&mut stream, &reply).await?;
        }
    }
}

/// The deployable host agent's serving side.
pub struct HostAgentServer;

impl HostAgentServer {
    /// Serve the RPC protocol over `stream` (the host agent's accepted inner-SSH transport),
    /// dispatching each channel to `backend`.
    pub async fn serve<R>(
        stream: R,
        host_key: russh::keys::PrivateKey,
        backend: Arc<dyn VmBackend>,
    ) -> Result<()>
    where
        R: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        serve_relay_with(stream, host_key, Arc::new(HostRpcHandler::new(backend))).await
    }
}
