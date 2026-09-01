//! `pathward-mock` — a transport-agnostic mock service for integration-testing the full pathwarden
//! traffic path (service → connector → cluster → relay → service).
//!
//! It speaks **plain TCP** in both roles and knows nothing about TLS, certificates, or the proxy —
//! all cluster tunnelling/identity is the connector's and relay's job:
//!
//! - [`serve_echo`] (the **responder**, relay side) binds the host:ports the relay forwards to and
//!   echoes every byte it receives. It stands in for the real service behind the relay.
//! - [`run_initiate`] (the **initiator**, connector side) opens plain-TCP connections to the local
//!   host:ports the connector is registered on, sends a payload, verifies the echoed reply, and
//!   sustains that traffic until shutdown. It stands in for the service in front of the connector.
//!
//! Both roles maintain [`Metrics`] and can expose them over a tiny HTTP [`serve_health`] endpoint so
//! an integration harness can assert that traffic is actually flowing.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

mod http;

pub use http::{
    bind_http_control, bind_http_responder, execute_http_initiator, serve_http_responder,
    serve_initiator_control, serve_responder_control, HttpInitiatorConfig, HttpInitiatorResult,
    HttpObservation, HttpResultDocument, HttpTargetResponse, InitiatorResultStore, ObservationStore,
};

use pw_errs::{Error, Result};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

/// Atomic traffic counters, shared across all connection tasks and the health endpoint.
#[derive(Default)]
pub struct Metrics {
    /// Responder: inbound connections accepted across all bound ports.
    pub conns_accepted: AtomicU64,
    /// Responder: total bytes echoed back to callers.
    pub bytes_echoed: AtomicU64,
    /// Initiator: round trips whose echoed reply matched the payload exactly.
    pub round_trips_ok: AtomicU64,
    /// Initiator: round trips that failed (connect error, timeout, or mismatched reply).
    pub round_trips_failed: AtomicU64,
    /// Initiator: total payload bytes written.
    pub bytes_sent: AtomicU64,
}

/// A point-in-time, serialisable view of [`Metrics`] (the health endpoint body).
#[derive(serde::Serialize, serde::Deserialize, Debug, PartialEq, Eq)]
pub struct MetricsSnapshot {
    pub role: String,
    pub conns_accepted: u64,
    pub bytes_echoed: u64,
    pub round_trips_ok: u64,
    pub round_trips_failed: u64,
    pub bytes_sent: u64,
}

impl Metrics {
    pub fn snapshot(&self, role: &str) -> MetricsSnapshot {
        MetricsSnapshot {
            role: role.to_string(),
            conns_accepted: self.conns_accepted.load(Ordering::Relaxed),
            bytes_echoed: self.bytes_echoed.load(Ordering::Relaxed),
            round_trips_ok: self.round_trips_ok.load(Ordering::Relaxed),
            round_trips_failed: self.round_trips_failed.load(Ordering::Relaxed),
            bytes_sent: self.bytes_sent.load(Ordering::Relaxed),
        }
    }
}

/// A named initiator target: a local plain-TCP address (the connector's registered host:port).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub name: String,
    pub addr: String,
}

/// Parse a `name=addr` (or bare `addr`, where the name defaults to the address) target spec.
pub fn parse_target(spec: &str) -> Result<Target> {
    match spec.split_once('=') {
        Some((name, addr)) => {
            let (name, addr) = (name.trim(), addr.trim());
            if name.is_empty() || addr.is_empty() {
                return Err(Error::bad_parameter(format!(
                    "target '{spec}' must be 'name=host:port'"
                )));
            }
            Ok(Target {
                name: name.to_string(),
                addr: addr.to_string(),
            })
        }
        None => {
            let addr = spec.trim();
            if addr.is_empty() {
                return Err(Error::bad_parameter("target must not be empty"));
            }
            Ok(Target {
                name: addr.to_string(),
                addr: addr.to_string(),
            })
        }
    }
}

// --- responder (relay side) -------------------------------------------------------------------

/// Bind every address in `binds`, returning the live listeners (so callers — e.g. tests using port
/// 0 — can read the resolved local addresses before serving).
pub async fn bind_all(binds: &[String]) -> Result<Vec<TcpListener>> {
    if binds.is_empty() {
        return Err(Error::bad_parameter(
            "responder requires at least one bind address",
        ));
    }
    let mut listeners = Vec::with_capacity(binds.len());
    for addr in binds {
        let l = TcpListener::bind(addr)
            .await
            .map_err(|e| Error::unavailable(format!("bind {addr}: {e}")))?;
        listeners.push(l);
    }
    Ok(listeners)
}

/// Echo-serve every listener until `shutdown` fires. Each accepted connection is echoed back
/// byte-for-byte on its own task; counters are recorded in `metrics`.
pub async fn serve_echo(
    listeners: Vec<TcpListener>,
    metrics: Arc<Metrics>,
    shutdown: CancellationToken,
) -> Result<()> {
    for listener in listeners {
        let metrics = metrics.clone();
        let shutdown = shutdown.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => return,
                    accepted = listener.accept() => match accepted {
                        Ok((stream, peer)) => {
                            metrics.conns_accepted.fetch_add(1, Ordering::Relaxed);
                            let metrics = metrics.clone();
                            let shutdown = shutdown.clone();
                            tokio::spawn(async move {
                                if let Err(e) = echo_conn(stream, &metrics, &shutdown).await {
                                    tracing::debug!(%peer, "echo connection ended: {e}");
                                }
                            });
                        }
                        Err(e) => tracing::warn!("accept error: {e}"),
                    }
                }
            }
        });
    }
    shutdown.cancelled().await;
    Ok(())
}

/// Echo one connection until EOF, error, or shutdown.
async fn echo_conn(
    mut stream: TcpStream,
    metrics: &Metrics,
    shutdown: &CancellationToken,
) -> Result<()> {
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = tokio::select! {
            _ = shutdown.cancelled() => return Ok(()),
            r = stream.read(&mut buf) => r.map_err(|e| Error::unavailable(format!("read: {e}")))?,
        };
        if n == 0 {
            return Ok(());
        }
        stream
            .write_all(&buf[..n])
            .await
            .map_err(|e| Error::unavailable(format!("write: {e}")))?;
        metrics.bytes_echoed.fetch_add(n as u64, Ordering::Relaxed);
    }
}

// --- initiator (connector side) ---------------------------------------------------------------

/// Initiator behaviour: which targets to drive, the payload to send each cycle, and timing.
pub struct InitiateConfig {
    pub targets: Vec<Target>,
    pub payload: Vec<u8>,
    pub interval: Duration,
    pub read_timeout: Duration,
}

/// Drive every configured target concurrently until `shutdown` fires. Each target reconnects on
/// failure with a bounded backoff, so transient cluster/connector unavailability self-heals.
pub async fn run_initiate(
    cfg: InitiateConfig,
    metrics: Arc<Metrics>,
    shutdown: CancellationToken,
) -> Result<()> {
    if cfg.targets.is_empty() {
        return Err(Error::bad_parameter(
            "initiator requires at least one target",
        ));
    }
    if cfg.payload.is_empty() {
        return Err(Error::bad_parameter("initiator payload must not be empty"));
    }
    let cfg = Arc::new(cfg);
    for target in cfg.targets.clone() {
        let (cfg, metrics, shutdown) = (cfg.clone(), metrics.clone(), shutdown.clone());
        tokio::spawn(async move {
            drive_target(target, cfg, metrics, shutdown).await;
        });
    }
    shutdown.cancelled().await;
    Ok(())
}

/// Connection backoff applied after a failed round trip before reconnecting.
const RECONNECT_BACKOFF: Duration = Duration::from_millis(500);

async fn drive_target(
    target: Target,
    cfg: Arc<InitiateConfig>,
    metrics: Arc<Metrics>,
    shutdown: CancellationToken,
) {
    loop {
        // Checked here and again before each reconnect below, so a shutdown that fires during a
        // clean connection close cannot trigger one more `connect`.
        if shutdown.is_cancelled() {
            return;
        }
        match drive_connection(&target, &cfg, &metrics, &shutdown).await {
            Ok(()) => {}
            Err(e) => {
                metrics.round_trips_failed.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(target = %target.name, addr = %target.addr, "round trip failed: {e}");
                tokio::select! {
                    _ = shutdown.cancelled() => return,
                    _ = tokio::time::sleep(RECONNECT_BACKOFF) => {}
                }
            }
        }
    }
}

/// Open one connection and run send/verify cycles on it until shutdown or the first error (the
/// caller reconnects). Keeping the connection open across cycles exercises a sustained tunnel.
async fn drive_connection(
    target: &Target,
    cfg: &InitiateConfig,
    metrics: &Metrics,
    shutdown: &CancellationToken,
) -> Result<()> {
    let mut stream = TcpStream::connect(&target.addr)
        .await
        .map_err(|e| Error::unavailable(format!("connect {}: {e}", target.addr)))?;
    tracing::info!(target = %target.name, addr = %target.addr, "connected; driving traffic");
    let mut reply = vec![0u8; cfg.payload.len()];
    loop {
        if shutdown.is_cancelled() {
            return Ok(());
        }
        stream
            .write_all(&cfg.payload)
            .await
            .map_err(|e| Error::unavailable(format!("write payload: {e}")))?;
        metrics
            .bytes_sent
            .fetch_add(cfg.payload.len() as u64, Ordering::Relaxed);

        let read = tokio::time::timeout(cfg.read_timeout, stream.read_exact(&mut reply)).await;
        match read {
            Ok(Ok(_)) if reply == cfg.payload => {
                metrics.round_trips_ok.fetch_add(1, Ordering::Relaxed);
            }
            Ok(Ok(_)) => {
                return Err(Error::unavailable(format!(
                    "echoed reply did not match payload: got {:?}, want {:?}",
                    String::from_utf8_lossy(&reply[..reply.len().min(64)]),
                    String::from_utf8_lossy(&cfg.payload[..cfg.payload.len().min(64)]),
                )))
            }
            Ok(Err(e)) => return Err(Error::unavailable(format!("read reply: {e}"))),
            Err(_) => return Err(Error::unavailable("read reply timed out")),
        }

        tokio::select! {
            _ = shutdown.cancelled() => return Ok(()),
            _ = tokio::time::sleep(cfg.interval) => {}
        }
    }
}

// --- health endpoint --------------------------------------------------------------------------

/// Serve a minimal HTTP/1.1 health+metrics endpoint on `addr` until shutdown. Any request returns
/// `200 OK` with the JSON [`MetricsSnapshot`] body, so a probe or test harness can read live
/// counters. The request itself is not parsed (this is a test aid, not a real API).
pub async fn serve_health(
    addr: String,
    role: String,
    metrics: Arc<Metrics>,
    shutdown: CancellationToken,
) -> Result<()> {
    let listener = TcpListener::bind(&addr)
        .await
        .map_err(|e| Error::unavailable(format!("health bind {addr}: {e}")))?;
    tracing::info!(%addr, "health endpoint listening");
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => return Ok(()),
            accepted = listener.accept() => {
                let (stream, _) = match accepted {
                    Ok(v) => v,
                    Err(e) => { tracing::warn!("health accept error: {e}"); continue; }
                };
                let body = match serde_json::to_string(&metrics.snapshot(&role)) {
                    Ok(body) => body,
                    Err(error) => {
                        tracing::error!("health metrics encoding failed: {error}");
                        continue;
                    }
                };
                tokio::spawn(async move {
                    if let Err(error) = write_health_response(stream, &body).await {
                        tracing::debug!("health response failed: {error}");
                    }
                });
            }
        }
    }
}

async fn write_health_response(mut stream: TcpStream, body: &str) -> Result<()> {
    // Best-effort drain of the request so the client does not see a reset before our reply.
    let mut scratch = [0u8; 1024];
    match tokio::time::timeout(Duration::from_millis(200), stream.read(&mut scratch)).await {
        Ok(Ok(_)) | Err(_) => {}
        Ok(Err(error)) => tracing::debug!("health request drain failed: {error}"),
    }
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    stream
        .write_all(resp.as_bytes())
        .await
        .map_err(|e| Error::unavailable(format!("health write: {e}")))?;
    stream
        .flush()
        .await
        .map_err(|error| Error::unavailable(format!("health flush: {error}")))?;
    Ok(())
}

// --- config file ------------------------------------------------------------------------------

/// A YAML config file supplying either role's settings; CLI flags override any field set here.
#[derive(serde::Deserialize, Default, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    pub health_addr: Option<String>,
    #[serde(default)]
    pub binds: Vec<String>,
    #[serde(default)]
    pub targets: Vec<TargetSpec>,
    pub interval_ms: Option<u64>,
    pub read_timeout_ms: Option<u64>,
    pub payload: Option<String>,
}

#[derive(serde::Deserialize, Default, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TargetSpec {
    pub name: String,
    pub addr: String,
}

/// Load and parse a YAML [`FileConfig`].
pub fn load_file_config(path: &str) -> Result<FileConfig> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| Error::bad_parameter(format!("read config {path}: {e}")))?;
    serde_yaml::from_str(&raw)
        .map_err(|e| Error::bad_parameter(format!("parse config {path}: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_test_support::{required, TestResult};

    // `serve_echo`/`run_initiate` block on shutdown (correct for `main`), so tests run them on a task.
    fn spawn_serve_echo(
        listeners: Vec<TcpListener>,
        metrics: Arc<Metrics>,
        shutdown: CancellationToken,
    ) -> tokio::task::JoinHandle<Result<()>> {
        tokio::spawn(async move { serve_echo(listeners, metrics, shutdown).await })
    }
    fn spawn_run_initiate(
        cfg: InitiateConfig,
        metrics: Arc<Metrics>,
        shutdown: CancellationToken,
    ) -> tokio::task::JoinHandle<Result<()>> {
        tokio::spawn(async move { run_initiate(cfg, metrics, shutdown).await })
    }

    #[test]
    fn parse_target_named_and_bare() -> TestResult {
        assert_eq!(
            parse_target("echo=127.0.0.1:9000")?,
            Target {
                name: "echo".into(),
                addr: "127.0.0.1:9000".into()
            }
        );
        // Bare address: name defaults to the address.
        assert_eq!(
            parse_target("127.0.0.1:9000")?,
            Target {
                name: "127.0.0.1:9000".into(),
                addr: "127.0.0.1:9000".into()
            }
        );
        // Whitespace is trimmed.
        assert_eq!(parse_target("  db = host:5432 ")?.name, "db");
        Ok(())
    }

    #[test]
    fn parse_target_rejects_empty_parts() {
        assert!(parse_target("").is_err());
        assert!(parse_target("=host:9000").is_err());
        assert!(parse_target("name=").is_err());
    }

    #[tokio::test]
    async fn bind_all_rejects_empty() -> TestResult {
        assert!(bind_all(&[]).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn echo_responder_round_trips_and_counts() -> TestResult {
        let listeners = bind_all(&["127.0.0.1:0".to_string()]).await?;
        let addr = required(listeners.first(), "echo listener")?.local_addr()?;
        let metrics = Arc::new(Metrics::default());
        let shutdown = CancellationToken::new();
        let task = spawn_serve_echo(listeners, metrics.clone(), shutdown.clone());

        let mut c = TcpStream::connect(addr).await?;
        c.write_all(b"ping-through-mock").await?;
        let mut buf = [0u8; 17];
        c.read_exact(&mut buf).await?;
        assert_eq!(&buf, b"ping-through-mock");

        // Give the counter increment a moment to land.
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(metrics.conns_accepted.load(Ordering::Relaxed), 1);
        assert_eq!(metrics.bytes_echoed.load(Ordering::Relaxed), 17);
        shutdown.cancel();
        task.await??;
        Ok(())
    }

    #[tokio::test]
    async fn initiator_drives_traffic_against_responder() -> TestResult {
        // Stand up an echo responder, then point an initiator at it.
        let listeners = bind_all(&["127.0.0.1:0".to_string()]).await?;
        let addr = required(listeners.first(), "responder listener")?.local_addr()?;
        let resp_metrics = Arc::new(Metrics::default());
        let shutdown = CancellationToken::new();
        let responder_task =
            spawn_serve_echo(listeners, resp_metrics.clone(), shutdown.clone());

        let init_metrics = Arc::new(Metrics::default());
        let cfg = InitiateConfig {
            targets: vec![Target {
                name: "echo".into(),
                addr: addr.to_string(),
            }],
            payload: b"sustained-mock-traffic".to_vec(),
            interval: Duration::from_millis(10),
            read_timeout: Duration::from_secs(2),
        };
        let initiator_task = spawn_run_initiate(cfg, init_metrics.clone(), shutdown.clone());

        // Wait for several round trips to complete.
        for _ in 0..50 {
            if init_metrics.round_trips_ok.load(Ordering::Relaxed) >= 3 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        shutdown.cancel();
        assert!(
            init_metrics.round_trips_ok.load(Ordering::Relaxed) >= 3,
            "expected sustained round trips"
        );
        assert_eq!(init_metrics.round_trips_failed.load(Ordering::Relaxed), 0);
        assert!(init_metrics.bytes_sent.load(Ordering::Relaxed) >= 3 * 22);
        responder_task.await??;
        initiator_task.await??;
        Ok(())
    }

    #[tokio::test]
    async fn initiator_records_failure_against_dead_target() -> TestResult {
        // Bind then drop a listener to get a definitely-closed port.
        let l = TcpListener::bind("127.0.0.1:0").await?;
        let dead = l.local_addr()?;
        drop(l);
        let metrics = Arc::new(Metrics::default());
        let shutdown = CancellationToken::new();
        let cfg = InitiateConfig {
            targets: vec![Target {
                name: "dead".into(),
                addr: dead.to_string(),
            }],
            payload: b"x".to_vec(),
            interval: Duration::from_millis(10),
            read_timeout: Duration::from_millis(200),
        };
        let task = spawn_run_initiate(cfg, metrics.clone(), shutdown.clone());
        for _ in 0..50 {
            if metrics.round_trips_failed.load(Ordering::Relaxed) >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        shutdown.cancel();
        assert!(metrics.round_trips_failed.load(Ordering::Relaxed) >= 1);
        assert_eq!(metrics.round_trips_ok.load(Ordering::Relaxed), 0);
        task.await??;
        Ok(())
    }

    #[tokio::test]
    async fn health_endpoint_serves_metrics_json() -> TestResult {
        let metrics = Arc::new(Metrics::default());
        metrics.round_trips_ok.fetch_add(7, Ordering::Relaxed);
        let l = TcpListener::bind("127.0.0.1:0").await?;
        let addr = l.local_addr()?;
        drop(l);
        let shutdown = CancellationToken::new();
        let task = {
            let (m, sd) = (metrics.clone(), shutdown.clone());
            tokio::spawn(async move { serve_health(addr.to_string(), "initiate".into(), m, sd).await })
        };
        // Retry until serve_health has bound (avoids a fixed-sleep race on slow CI).
        let mut c = None;
        let mut last_connect_error = None;
        for _ in 0..50 {
            match TcpStream::connect(addr).await {
                Ok(stream) => {
                    c = Some(stream);
                    break;
                }
                Err(error) => last_connect_error = Some(error),
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let mut c = c.ok_or_else(|| {
            std::io::Error::other(format!(
                "health endpoint connection failed: {}",
                last_connect_error
                    .as_ref()
                    .map_or_else(|| "no attempt recorded".to_string(), ToString::to_string)
            ))
        })?;
        c.write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n")
            .await?;
        let mut raw = Vec::new();
        c.read_to_end(&mut raw).await?;
        let text = String::from_utf8_lossy(&raw);
        let body = text.split("\r\n\r\n").nth(1).unwrap_or("");
        let snap: MetricsSnapshot = serde_json::from_str(body)?;
        assert_eq!(snap.role, "initiate");
        assert_eq!(snap.round_trips_ok, 7);
        shutdown.cancel();
        task.await??;
        Ok(())
    }

    #[test]
    fn file_config_parses_both_roles() -> TestResult {
        let yaml = r#"
health_addr: "0.0.0.0:8080"
binds:
  - "0.0.0.0:9000"
  - "0.0.0.0:9001"
targets:
  - name: echo
    addr: "127.0.0.1:9100"
interval_ms: 250
payload: "hello"
"#;
        let path = std::env::temp_dir().join(format!(
            "pw-mock-test-config-{}.yaml",
            std::process::id()
        ));
        std::fs::write(&path, yaml)?;
        let cfg = load_file_config(required(path.to_str(), "UTF-8 test config path")?)?;
        assert_eq!(cfg.binds.len(), 2);
        assert_eq!(cfg.targets[0].name, "echo");
        assert_eq!(cfg.interval_ms, Some(250));
        assert_eq!(cfg.payload.as_deref(), Some("hello"));
        std::fs::remove_file(path)?;
        Ok(())
    }
}
