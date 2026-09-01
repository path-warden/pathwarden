//! Pathway recording transport (specs/session-recording §3.4; REQ-014, task 15/16).
//!
//! A Pathway's in-VM `pathway-agent` terminates the user's SSH session, so plaintext capture must
//! happen there — not at the proxy, which only sees the encrypted tunnel. The agent records through a
//! [`ForwardingRecorder`], which frames each [`Recorder`] call and writes it to a byte sink (a
//! dedicated channel over the agent's existing outbound tunnel). The proxy terminates that channel
//! with [`replay_frames`], which decodes the frames back into calls on the shared durable recorder.
//!
//! This module is the codec + both endpoints; wiring the physical tunnel channel (the agent opening
//! it and the proxy dispatching it) is the remaining integration step, verified with the multi-process
//! e2e harness rather than here.

use async_trait::async_trait;
use base64::Engine;
use pw_errs::{Error, Result};
use pw_session::{CloseReason, Recorder, SessionMeta};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Mutex;

/// One framed recorder operation sent agent → proxy.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum RecordingFrame {
    Start(SessionMeta),
    /// Output bytes, base64-encoded (same rationale as the stored form: byte-exact regardless of
    /// UTF-8 validity).
    Write {
        session_id: String,
        b64: String,
    },
    Resize {
        session_id: String,
        cols: u16,
        rows: u16,
    },
    Close {
        session_id: String,
        reason: CloseReason,
    },
}

/// Write one length-prefixed JSON frame.
async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, frame: &RecordingFrame) -> Result<()> {
    let bytes = serde_json::to_vec(frame)
        .map_err(|e| Error::internal(format!("recording frame encode: {e}")))?;
    let len =
        u32::try_from(bytes.len()).map_err(|_| Error::internal("recording frame too large"))?;
    w.write_u32(len)
        .await
        .map_err(|e| Error::unavailable(format!("recording frame write: {e}")))?;
    w.write_all(&bytes)
        .await
        .map_err(|e| Error::unavailable(format!("recording frame write: {e}")))?;
    w.flush()
        .await
        .map_err(|e| Error::unavailable(format!("recording frame flush: {e}")))?;
    Ok(())
}

/// Read one length-prefixed JSON frame, or `None` at a clean EOF (before any byte of a frame).
async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> Result<Option<RecordingFrame>> {
    let len = match r.read_u32().await {
        Ok(n) => n as usize,
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(Error::unavailable(format!("recording frame read: {e}"))),
    };
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)
        .await
        .map_err(|e| Error::unavailable(format!("recording frame body: {e}")))?;
    let frame = serde_json::from_slice(&buf)
        .map_err(|e| Error::internal(format!("recording frame decode: {e}")))?;
    Ok(Some(frame))
}

/// A [`Recorder`] that frames each call and writes it to a byte sink (the tunnel channel). Used by
/// the in-VM `pathway-agent`.
pub struct ForwardingRecorder<W: AsyncWrite + Unpin + Send> {
    sink: Mutex<W>,
}

impl<W: AsyncWrite + Unpin + Send> ForwardingRecorder<W> {
    pub fn new(sink: W) -> Self {
        ForwardingRecorder {
            sink: Mutex::new(sink),
        }
    }

    async fn send(&self, frame: RecordingFrame) -> Result<()> {
        let mut sink = self.sink.lock().await;
        write_frame(&mut *sink, &frame).await
    }
}

#[async_trait]
impl<W: AsyncWrite + Unpin + Send> Recorder for ForwardingRecorder<W> {
    async fn start(&self, meta: &SessionMeta) -> Result<()> {
        self.send(RecordingFrame::Start(meta.clone())).await
    }
    async fn write(&self, session_id: &str, chunk: &[u8]) -> Result<()> {
        self.send(RecordingFrame::Write {
            session_id: session_id.to_string(),
            b64: base64::engine::general_purpose::STANDARD.encode(chunk),
        })
        .await
    }
    async fn resize(&self, session_id: &str, cols: u16, rows: u16) -> Result<()> {
        self.send(RecordingFrame::Resize {
            session_id: session_id.to_string(),
            cols,
            rows,
        })
        .await
    }
    async fn close_with(&self, session_id: &str, reason: CloseReason) -> Result<()> {
        self.send(RecordingFrame::Close {
            session_id: session_id.to_string(),
            reason,
        })
        .await
    }
    async fn close(&self, session_id: &str) -> Result<()> {
        self.close_with(session_id, CloseReason::Normal).await
    }
}

/// Proxy-side terminator: decode recording frames from `reader` and replay them into `recorder`
/// (the shared durable/policy recorder) until EOF. A decode/transport error ends the stream; the
/// caller's failure policy governs the partial recording.
pub async fn replay_frames<R: AsyncRead + Unpin>(
    mut reader: R,
    recorder: Arc<dyn Recorder>,
) -> Result<()> {
    while let Some(frame) = read_frame(&mut reader).await? {
        match frame {
            RecordingFrame::Start(meta) => recorder.start(&meta).await?,
            RecordingFrame::Write { session_id, b64 } => {
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(b64.as_bytes())
                    .map_err(|e| Error::internal(format!("recording frame b64: {e}")))?;
                recorder.write(&session_id, &bytes).await?;
            }
            RecordingFrame::Resize {
                session_id,
                cols,
                rows,
            } => recorder.resize(&session_id, cols, rows).await?,
            RecordingFrame::Close { session_id, reason } => {
                recorder.close_with(&session_id, reason).await?
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{format, BackendRecorder, RecordingStore};
    use pw_audit::BufferLog;
    use pw_backend::{Backend, MemoryBackend};
    use pw_session::{SessionKind, SessionMeta};
    use pw_test_support::TestResult;

    #[tokio::test]
    async fn frame_roundtrips_through_the_codec() -> TestResult {
        let frames = vec![
            RecordingFrame::Start(
                SessionMeta::new("s", SessionKind::Pathway, "alice", "pw-1").with_geometry(100, 30),
            ),
            RecordingFrame::Write {
                session_id: "s".into(),
                b64: base64::engine::general_purpose::STANDARD.encode([0u8, 255, 10]),
            },
            RecordingFrame::Resize {
                session_id: "s".into(),
                cols: 120,
                rows: 40,
            },
            RecordingFrame::Close {
                session_id: "s".into(),
                reason: CloseReason::Normal,
            },
        ];
        let (mut client, mut server) = tokio::io::duplex(1 << 16);
        for f in &frames {
            write_frame(&mut client, f).await?;
        }
        drop(client); // EOF
        let mut got = Vec::new();
        while let Some(f) = read_frame(&mut server).await? {
            got.push(f);
        }
        assert_eq!(got, frames);
        Ok(())
    }

    #[tokio::test]
    async fn agent_forwarding_replays_into_a_durable_recording() -> TestResult {
        // End-to-end pathway pipeline in-process: the agent's ForwardingRecorder frames a session over
        // a pipe; the proxy-side replay_frames decodes it into a BackendRecorder; the store reads the
        // transcript back byte-exact. This exercises REQ-014 without the live tunnel channel.
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let recorder: Arc<dyn Recorder> = Arc::new(BackendRecorder::new(
            backend.clone(),
            Arc::new(BufferLog::new(64)),
            1 << 20,
        ));

        let (client, server) = tokio::io::duplex(1 << 16);
        // Proxy terminator runs concurrently, draining frames into the durable recorder.
        let replay = tokio::spawn(replay_frames(server, recorder.clone()));

        // Agent side: capture a pathway session through the forwarding recorder.
        let payload: Vec<u8> = (0u8..=255).cycle().take(500).collect();
        {
            let fwd = ForwardingRecorder::new(client);
            let meta = SessionMeta::new("pw-sess", SessionKind::Pathway, "alice", "pw-7")
                .with_geometry(80, 24);
            fwd.start(&meta).await?;
            fwd.resize("pw-sess", 132, 43).await?;
            for piece in payload.chunks(37) {
                fwd.write("pw-sess", piece).await?;
            }
            fwd.close("pw-sess").await?;
            // Dropping fwd closes the write half → EOF for the replay loop.
        }
        replay.await??;

        let store = RecordingStore::new(backend.clone());
        let idx = store.get("pw-sess").await?;
        assert_eq!(idx.kind, SessionKind::Pathway);
        assert_eq!(idx.user, "alice");
        assert_eq!(idx.size_bytes, payload.len() as u64);
        let events = store.stream_events("pw-sess", 0).await?;
        assert_eq!(format::reassemble_output(&events)?, payload);
        Ok(())
    }
}
