//! Versioned, bounded host RPC. Each SSH channel carries one correlated request/reply.
//! An accepted asynchronous operation remains journal-owned until its outcome is durable.

use pw_audit::ReleaseRef;
use pw_errs::{Error, Result};
use pw_pathways::{Capabilities, ComputeStatus, ConnectInfo, EgressPolicySnapshot, EgressStatus, PathwaySpec, Placement, RuntimeIdentity, VmHandle};
use pw_pathways::recovery::{AbsenceProof, InventoryPage, RecoveryRequest};
use serde::{Deserialize, Serialize};
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Maximum frame size (1 MiB) — generous for a spec carrying injected PEM credentials.
pub const MAX_FRAME: usize = 1 << 20;
pub const PROTOCOL_VERSION: u32 = 6;
pub const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);
pub const PROVISION_TIMEOUT: Duration = Duration::from_secs(30);
/// Explicitly identifies the purpose of each authenticated SSH channel. A control
/// channel is never interpreted as a forwarded identity channel (and vice versa).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelKind {
    Control,
    Forwarded,
    EgressAuthority,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressRequest {
    pub runtime: RuntimeIdentity,
    pub operation_id: String,
    pub policy_revision: String,
    pub purpose: EgressPurpose,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum EgressPurpose {
    Runtime,
    GuestRegistered,
    Policy { snapshot: EgressPolicySnapshot },
    Flow { key: EgressFlowKey, destination: EgressDestination },
}


#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressFlowKey {
    pub transport: EgressTransport,
    pub guest: std::net::SocketAddr,
    pub destination: std::net::SocketAddr,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressTransport { Tcp, Udp }

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum EgressDestination {
    Dns,
    ControlPlane,
    App { name: String, original: std::net::SocketAddr },
    External { address: std::net::SocketAddr, name: Option<String> },
}
impl EgressRequest {
    pub fn validate(&self) -> Result<()> {
        self.runtime.validate()?;
        for value in [&self.operation_id, &self.policy_revision] {
            if value.is_empty() || value.len() > 512 || value.chars().any(char::is_control) {
                return Err(Error::bad_parameter("invalid egress request identity"));
            }
        }
        match &self.purpose {
            EgressPurpose::Policy { snapshot } => {
                if snapshot.revision != self.policy_revision
                    || snapshot.revision.is_empty()
                    || snapshot.revision.len() > 128
                {
                    return Err(Error::access_denied("egress policy revision mismatch"));
                }
                snapshot.validate()?;
            }
            EgressPurpose::Flow { key, destination } => {
                if key.guest.port() == 0 || key.destination.port() == 0
                    || key.guest.ip().is_unspecified() || key.guest.ip().is_multicast()
                    || key.destination.ip().is_unspecified() || key.destination.ip().is_multicast()
                {
                    return Err(Error::bad_parameter("invalid original egress tuple"));
                }
                match destination {
                    EgressDestination::ControlPlane => {
                        if !matches!(key.transport, EgressTransport::Tcp)
                            || !pw_pathways::runtime::is_guest_control(key.destination)
                        {
                            return Err(Error::access_denied("invalid guest control-plane destination"));
                        }
                    }
                    EgressDestination::App { name, original } => {
                        if *original != key.destination || !matches!(key.transport, EgressTransport::Tcp)
                            || name.trim().is_empty() || name.len() > 1024 || name.chars().any(char::is_control)
                        {
                            return Err(Error::access_denied("invalid internal application destination"));
                        }
                    }
                    EgressDestination::External { address, name } => {
                        if *address != key.destination
                            || name.as_ref().is_some_and(|name| name.is_empty() || name.len() > 253 || name.chars().any(char::is_control))
                        {
                            return Err(Error::access_denied("invalid external destination"));
                        }
                    }
                    EgressDestination::Dns if key.destination.port() != 53 => {
                        return Err(Error::access_denied("invalid DNS destination"));
                    }
                    EgressDestination::Dns => {}
                }
            }
            EgressPurpose::Runtime | EgressPurpose::GuestRegistered => {}
        }
        Ok(())
    }
}


#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationIdentity {
    pub operation_id: String,
    pub runtime: Option<RuntimeIdentity>,
    pub deadline: SystemTime,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostAction {
    Capabilities,
    Inventory,
    Recover,
    Provision,
    UpdateEgress,
    Start,
    WaitReady,
    ConnectInfo,
    Status,
    Destroy,
}

impl HostAction {
    pub fn timeout(self) -> Duration {
        match self {
            Self::Provision => PROVISION_TIMEOUT,
            Self::Inventory => COMMAND_TIMEOUT,
            Self::Recover | Self::Destroy => Duration::from_secs(15),
            Self::UpdateEgress => COMMAND_TIMEOUT,
            Self::WaitReady => Duration::from_secs(60),
            _ => COMMAND_TIMEOUT,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostRequest {
    pub version: u32,
    pub host_id: String,
    pub host_generation: u64,
    pub lease_id: String,
    pub sequence: u64,
    pub deadline: SystemTime,
    pub operation: OperationIdentity,
    pub command: HostCommand,
}

impl HostRequest {
    pub fn validate(&self, now: SystemTime) -> Result<()> {
        if self.version != PROTOCOL_VERSION || self.sequence == 0 || self.host_generation == 0 {
            return Err(Error::bad_parameter(
                "unsupported host RPC version or sequence",
            ));
        }
        if self.operation.operation_id.is_empty()
            || self.operation.operation_id.len() > 512
            || self.operation.operation_id.chars().any(char::is_control)
        {
            return Err(Error::bad_parameter("invalid host operation id"));
        }
        let remaining = self
            .deadline
            .duration_since(now)
            .map_err(|_| Error::unavailable("host command deadline elapsed"))?;
        if remaining.is_zero() || remaining > COMMAND_TIMEOUT {
            return Err(Error::bad_parameter(
                "host command deadline exceeds finite bound",
            ));
        }
        if matches!(
            self.command.action(),
            HostAction::Capabilities | HostAction::Inventory | HostAction::Recover
        ) {
            if self.operation.runtime.is_some() {
                return Err(Error::bad_parameter(
                    "recovery request carries runtime ownership",
                ));
            }
            if let HostCommand::Recover { request } = &self.command {
                request.validate()?;
            }
        } else {
            self.operation
                .runtime
                .as_ref()
                .ok_or_else(|| Error::access_denied("host operation lacks runtime ownership"))?
                .validate()?;
        }
        if !matches!(
            self.command,
            HostCommand::Outcome(_) | HostCommand::Cancel(_)
        ) {
            let remaining = self
                .operation
                .deadline
                .duration_since(now)
                .map_err(|_| Error::unavailable("host operation deadline elapsed"))?;
            if remaining.is_zero() || remaining > self.command.action().timeout() {
                return Err(Error::bad_parameter(
                    "host operation deadline exceeds phase bound",
                ));
            }
        }
        if let HostCommand::Provision { egress, .. }
            | HostCommand::UpdateEgress { snapshot: egress, .. } = &self.command
        {
            egress.validate()?;
        }
        Ok(())
    }
}

/// Opaque to the orchestrator; every remote lifecycle call retains immutable runtime ownership.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteHandle {
    pub host_id: String,
    pub host_generation: u64,
    pub lease_id: String,
    pub runtime: RuntimeIdentity,
    pub provision_operation_id: String,
    pub inner: VmHandle,
}

impl RemoteHandle {
    pub fn encode(&self) -> Result<VmHandle> {
        serde_json::to_string(self)
            .map(VmHandle::new)
            .map_err(|error| Error::internal(format!("remote handle encoding: {error}")))
    }

    pub fn decode(handle: &VmHandle) -> Result<Self> {
        let value: Self = serde_json::from_str(handle.as_str())
            .map_err(|_| Error::access_denied("unowned or legacy remote runtime handle"))?;
        value.runtime.validate()?;
        if value.host_id.is_empty()
            || value.host_generation == 0
            || value.lease_id.is_empty()
            || value.provision_operation_id.is_empty()
            || value.inner.as_str().is_empty()
        {
            return Err(Error::access_denied("incomplete remote runtime ownership"));
        }
        Ok(value)
    }
}

/// A lifecycle command sent control-plane → host agent.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum HostCommand {
    Capabilities,
    Inventory {
        cursor: Option<String>,
    },
    Recover {
        request: RecoveryRequest,
    },
    Provision {
        spec: Box<PathwaySpec>,
        placement: Placement,
        egress: EgressPolicySnapshot,
        release: ReleaseRef,
    },
    UpdateEgress {
        handle: VmHandle,
        expected_revision: String,
        snapshot: EgressPolicySnapshot,
        release: ReleaseRef,
    },
    Start {
        handle: VmHandle,
        release: ReleaseRef,
    },
    WaitReady {
        handle: VmHandle,
        timeout_ms: u64,
        release: ReleaseRef,
    },
    ConnectInfo {
        handle: VmHandle,
        release: ReleaseRef,
    },
    Status {
        handle: VmHandle,
        release: ReleaseRef,
    },
    Destroy(VmHandle),
    Outcome(HostAction),
    Cancel(HostAction),
}

impl HostCommand {
    pub fn action(&self) -> HostAction {
        match self {
            Self::Capabilities => HostAction::Capabilities,
            Self::Inventory { .. } => HostAction::Inventory,
            Self::Recover { .. } => HostAction::Recover,
            Self::Provision { .. } => HostAction::Provision,
            Self::UpdateEgress { .. } => HostAction::UpdateEgress,
            Self::Start { .. } => HostAction::Start,
            Self::WaitReady { .. } => HostAction::WaitReady,
            Self::ConnectInfo { .. } => HostAction::ConnectInfo,
            Self::Status { .. } => HostAction::Status,
            Self::Destroy(_) => HostAction::Destroy,
            Self::Outcome(action) | Self::Cancel(action) => *action,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum HostValue {
    Ok,
    Caps(Capabilities),
    Inventory(Box<InventoryPage>),
    /// No absence/inventory claim: adapters without restart recovery remain explicit.
    RecoveryUnsupported { recovery_required: bool },
    AbsenceProof(Box<AbsenceProof>),
    Handle(VmHandle),
    Info(ConnectInfo),
    Status(ComputeStatus),
    EgressStatus(EgressStatus),
}


#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostFailureKind {
    AccessDenied,
    Unauthenticated,
    InvalidRequest,
    Unavailable,
    Internal,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostFailure {
    pub kind: HostFailureKind,
    pub message: String,
}

impl From<Error> for HostFailure {
    fn from(error: Error) -> Self {
        let kind = match &error {
            Error::AccessDenied(_) => HostFailureKind::AccessDenied,
            Error::Unauthenticated(_) => HostFailureKind::Unauthenticated,
            Error::BadParameter(_) => HostFailureKind::InvalidRequest,
            Error::Unavailable(_) | Error::HistoryUnavailable(_) => HostFailureKind::Unavailable,
            _ => HostFailureKind::Internal,
        };
        Self {
            kind,
            message: error.to_string(),
        }
    }
}

impl HostFailure {
    pub fn into_error(self) -> Error {
        match self.kind {
            HostFailureKind::AccessDenied => Error::access_denied(self.message),
            HostFailureKind::Unauthenticated => Error::unauthenticated(self.message),
            HostFailureKind::InvalidRequest => Error::bad_parameter(self.message),
            HostFailureKind::Unavailable => Error::unavailable(self.message),
            HostFailureKind::Internal => Error::internal(self.message),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum HostOutcome {
    Accepted,
    Completed(HostValue),
    AlreadyCompleted(HostValue),
    UnknownAfterDisconnect,
    RejectedStaleGeneration,
    Rejected(HostFailure),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostReply {
    pub version: u32,
    pub sequence: u64,
    pub operation_id: String,
    pub action: HostAction,
    pub outcome: HostOutcome,
}

#[derive(Default)]
struct FrameBuffer(Vec<u8>);

impl std::io::Write for FrameBuffer {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() > MAX_FRAME - self.0.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "frame exceeds maximum size",
            ));
        }
        let needed = self.0.len() + bytes.len();
        if needed > self.0.capacity() {
            self.0
                .reserve_exact(needed.next_power_of_two() - self.0.len());
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Write a length-prefixed JSON frame.
pub async fn write_frame<S, T>(stream: &mut S, value: &T) -> Result<()>
where
    S: AsyncWrite + Unpin,
    T: Serialize,
{
    let mut encoded = FrameBuffer::default();
    serde_json::to_writer(&mut encoded, value)
        .map_err(|error| Error::bad_parameter(format!("frame encode: {error}")))?;
    let payload = encoded.0;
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
/// Write/read the bounded channel-kind preface. This is deliberately not JSON:
/// channel dispatch must not guess based on the first application payload.
pub async fn write_channel_kind<S: AsyncWrite + Unpin>(
    stream: &mut S,
    kind: ChannelKind,
) -> Result<()> {
    let value = match kind {
        ChannelKind::Control => 1u8,
        ChannelKind::Forwarded => 2,
        ChannelKind::EgressAuthority => 3,
    };
    stream
        .write_all(&[value])
        .await
        .map_err(|error| Error::unavailable(format!("channel kind write: {error}")))?;
    Ok(())
}

pub async fn read_channel_kind<S: AsyncRead + Unpin>(stream: &mut S) -> Result<ChannelKind> {
    let mut value = [0u8; 1];
    stream
        .read_exact(&mut value)
        .await
        .map_err(|error| Error::bad_parameter(format!("channel kind read: {error}")))?;
    match value[0] {
        1 => Ok(ChannelKind::Control),
        2 => Ok(ChannelKind::Forwarded),
        3 => Ok(ChannelKind::EgressAuthority),
        _ => Err(Error::bad_parameter("unknown authenticated channel kind")),
    }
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
    if len == 0 || len > MAX_FRAME {
        return Err(Error::bad_parameter("invalid frame size"));
    }
    let mut buf = vec![0u8; len];
    stream
        .read_exact(&mut buf)
        .await
        .map_err(|e| Error::unavailable(format!("frame body read: {e}")))?;
    serde_json::from_slice(&buf).map_err(|e| Error::bad_parameter(format!("frame decode: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_test_support::TestResult;

    #[tokio::test]
    async fn frame_limit_accepts_boundary_and_rejects_overflow_before_emitting_header() -> TestResult
    {
        let value = "x".repeat(MAX_FRAME - 2);
        let mut wire = Vec::new();
        write_frame(&mut wire, &value).await?;
        assert_eq!(read_frame::<_, String>(&mut wire.as_slice()).await?, value);
        wire.clear();
        assert!(matches!(
            write_frame(&mut wire, &"x".repeat(MAX_FRAME)).await,
            Err(Error::BadParameter(_))
        ));
        assert!(
            wire.is_empty(),
            "rejected frame must not emit a partial header"
        );
        Ok(())
    }

    #[tokio::test]
    async fn invalid_lengths_are_rejected_without_waiting_for_a_body() -> TestResult {
        for length in [0, MAX_FRAME as u32 + 1] {
            let (mut sender, mut receiver) = tokio::io::duplex(4);
            sender.write_all(&length.to_be_bytes()).await?;
            let result = tokio::time::timeout(
                Duration::from_secs(1),
                read_frame::<_, String>(&mut receiver),
            )
            .await?;
            assert!(matches!(result, Err(Error::BadParameter(_))));
        }
        Ok(())
    }
}
