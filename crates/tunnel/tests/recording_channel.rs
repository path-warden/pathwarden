//! Integration test for the Pathway reverse recording channel (specs/session-recording §3.4;
//! tasks 15/16). Establishes a real inner-SSH tunnel over an in-memory duplex — the proxy as SSH
//! server (`serve_proxy_server` with a recording terminator), the relay/agent as SSH client
//! (`serve_relay_with_aux`) — has the agent open the aux recording channel, drives a
//! `ForwardingRecorder` over it, and asserts the proxy replayed the frames into a durable recording.
use async_trait::async_trait;
use pw_errs::{Error, Result};
use pw_recording::{replay_frames, BackendRecorder, ForwardingRecorder, RecordingStore};
use pw_session::{Recorder, SessionKind, SessionMeta};
use pw_test_support::{required, TestResult};
use pw_tunnel::{
    generate_host_key, serve_proxy_server, serve_relay_with_aux, ChannelHandler, RwStream,
};
use std::sync::Arc;
use std::time::Duration;

/// Proxy-side terminator: replay recording frames into the shared durable recorder.
struct Terminator {
    recorder: Arc<dyn Recorder>,
}
#[async_trait]
impl ChannelHandler for Terminator {
    async fn handle(&self, stream: Box<dyn RwStream>) -> Result<()> {
        replay_frames(
            stream,
            self.recorder.clone(),
            pw_recording::FailurePolicy::Strict,
        )
        .await
    }
}

/// A relay-side handler for the (unused) forward direction; the test only exercises the reverse
/// recording channel, so this never fires.
struct Idle;
#[async_trait]
impl ChannelHandler for Idle {
    async fn handle(&self, _stream: Box<dyn RwStream>) -> Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn agent_records_over_reverse_tunnel_channel() -> TestResult {
    // Shared durable recorder the proxy terminates recording frames into.
    let backend: Arc<dyn pw_backend::Backend> = pw_backend::MemoryBackend::new();
    let recorder: Arc<dyn Recorder> = Arc::new(BackendRecorder::new(
        backend.clone(),
        Arc::new(pw_audit::BackendLog::new(backend.clone())),
        1 << 20,
    ));
    let terminator: Arc<dyn ChannelHandler> = Arc::new(Terminator {
        recorder: recorder.clone(),
    });

    let (proxy_io, relay_io) = tokio::io::duplex(1 << 18);

    // Proxy inner SSH server, accepting the agent's reverse recording channel.
    let proxy = tokio::spawn(async move { serve_proxy_server(proxy_io, Some(terminator)).await });

    // Relay/agent: connect, and on the aux channel hand the sink out so the test can drive a session.
    let (sink_tx, sink_rx) = tokio::sync::oneshot::channel::<Box<dyn RwStream>>();
    let relay_key = generate_host_key()?;
    let relay = tokio::spawn(async move {
        let mut tx = Some(sink_tx);
        let on_aux: pw_tunnel::AuxChannelCb = Box::new(move |sink| {
            if let Some(tx) = tx.take() {
                if tx.send(sink).is_err() {
                    tracing::debug!("recording sink receiver dropped");
                }
            }
        });
        serve_relay_with_aux(relay_io, relay_key, Arc::new(Idle), Some(on_aux)).await
    });

    // The proxy handshake must complete (returns once the relay authenticates).
    let proxy_server = proxy.await??;

    // Receive the recording channel sink and drive a recorded pathway session over it.
    let sink = tokio::time::timeout(Duration::from_secs(5), sink_rx).await??;
    let payload: Vec<u8> = (0u8..=255).cycle().take(300).collect();
    {
        let fwd = ForwardingRecorder::new(sink).await?;
        let meta = SessionMeta::new(
            "pw-tunnel-sess",
            SessionKind::Pathway,
            "alice",
            "pathway/42",
        )
        .with_geometry(90, 30);
        fwd.start(&meta).await?;
        for piece in payload.chunks(29) {
            fwd.write("pw-tunnel-sess", piece).await?;
        }
        fwd.close("pw-tunnel-sess").await?;
        // Dropping fwd closes the channel → EOF for the proxy-side replay loop.
    }

    // Poll until the proxy has terminated the frames into a finalized durable recording.
    let store = RecordingStore::new(backend.clone());
    let mut idx = None;
    for _ in 0..50 {
        match store.get("pw-tunnel-sess").await {
            Ok(found) => {
                if found.ended_ms.is_some() {
                    idx = Some(found);
                    break;
                }
            }
            Err(Error::NotFound(_)) => {}
            Err(error) => return Err(error.into()),
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let idx = required(idx, "recording finalized on proxy")?;
    assert_eq!(idx.kind, SessionKind::Pathway);
    assert_eq!(idx.user, "alice");
    assert_eq!(idx.target, "pathway/42");
    assert_eq!(idx.size_bytes, payload.len() as u64);

    let events = store.stream_events("pw-tunnel-sess", 0).await?;
    assert_eq!(
        pw_recording::format::reassemble_output(&events)?,
        payload,
        "the transcript replayed byte-exact through the real tunnel channel"
    );

    relay.abort();
    match relay.await {
        Err(error) if error.is_cancelled() => {}
        Err(error) => return Err(error.into()),
        Ok(result) => result?,
    }
    tokio::time::timeout(Duration::from_secs(5), proxy_server.closed).await??;
    Ok(())
}
