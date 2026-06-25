//! The host-agent RPC wire protocol (design.md §3.5).
//!
//! Each lifecycle call is one SSH channel carrying a single length-prefixed request frame and a
//! single reply frame: `[u32 big-endian len][serde_json payload]`, reusing pw-tunnel's framing
//! convention. The same [`pw_pathways::PathwaySpec`]/[`Capabilities`]/status types cross the wire as
//! the local trait, so the orchestration core treats local and remote backends identically.

use pw_errs::{Error, Result};
use pw_pathways::{Capabilities, ComputeStatus, ConnectInfo, PathwaySpec, VmHandle};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Maximum frame size (1 MiB) — generous for a spec carrying injected PEM credentials.
pub const MAX_FRAME: usize = 1 << 20;

/// A lifecycle command sent control-plane → host agent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum HostCommand {
    Capabilities,
    Provision(Box<PathwaySpec>),
    Start(VmHandle),
    WaitReady { handle: VmHandle, timeout_ms: u64 },
    ConnectInfo(VmHandle),
    Status(VmHandle),
    Destroy(VmHandle),
}

/// A reply sent host agent → control plane.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum HostReply {
    Ok,
    Caps(Capabilities),
    Handle(VmHandle),
    Info(ConnectInfo),
    Status(ComputeStatus),
    /// A typed failure string; [`super::remote`] maps it back to a `pw_errs::Error`.
    Err(String),
}

/// Write a length-prefixed JSON frame.
pub async fn write_frame<S, T>(stream: &mut S, value: &T) -> Result<()>
where
    S: AsyncWrite + Unpin,
    T: Serialize,
{
    let payload =
        serde_json::to_vec(value).map_err(|e| Error::internal(format!("frame encode: {e}")))?;
    if payload.len() > MAX_FRAME {
        return Err(Error::bad_parameter("frame exceeds maximum size"));
    }
    let len = payload.len() as u32;
    stream
        .write_all(&len.to_be_bytes())
        .await
        .map_err(|e| Error::unavailable(format!("frame len write: {e}")))?;
    stream
        .write_all(&payload)
        .await
        .map_err(|e| Error::unavailable(format!("frame body write: {e}")))?;
    stream
        .flush()
        .await
        .map_err(|e| Error::unavailable(format!("frame flush: {e}")))?;
    Ok(())
}

/// Read a length-prefixed JSON frame.
pub async fn read_frame<S, T>(stream: &mut S) -> Result<T>
where
    S: AsyncRead + Unpin,
    T: for<'de> Deserialize<'de>,
{
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| Error::unavailable(format!("frame len read: {e}")))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_FRAME {
        return Err(Error::bad_parameter("frame exceeds maximum size"));
    }
    let mut buf = vec![0u8; len];
    stream
        .read_exact(&mut buf)
        .await
        .map_err(|e| Error::unavailable(format!("frame body read: {e}")))?;
    serde_json::from_slice(&buf).map_err(|e| Error::internal(format!("frame decode: {e}")))
}
