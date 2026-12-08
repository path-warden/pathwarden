//! Connector local-forward (Requirement 7): bridge a plain-TCP local listener into the cluster as a
//! `pathward-proxy-app` client.
//!
//! The connector is the intermediary that owns the authenticated TLS tunnel to the cluster. A
//! service in front of the connector is agnostic to it: it opens a plain-TCP connection to a local
//! `host:port` the connector listens on, and the connector forwards that byte stream through the
//! proxy (presenting the app certificate it was issued) to the appropriate relay, which forwards it
//! to the relay-side upstream. This module builds the proxy-app client config and performs the
//! per-connection bridge; the connector binary owns the listener loop and reloads the (renewing)
//! credentials per connection.
use crate::applications::{ApplicationCredentials, ApplicationSlot};
use crate::supervisor::{CredentialPublisher, HealthPublisher};
use crate::Credentials;
use pw_errs::{Error, Result};
use pw_lifecycle::{ConnectionState, CredentialState, LifecycleStatus, ReadinessReason};
use rustls::pki_types::ServerName;
use rustls::ClientConfig;
use std::sync::Arc;
use std::time::SystemTime;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

/// Build a rustls client config for the `pathward-proxy-app` path: verify the proxy's server cert
/// against the cluster CA, present the app cert/key as the client identity, and negotiate the
/// proxy-app ALPN (which is how the proxy routes the connection to the relay).
pub fn proxy_app_client_config(
    ca_pem: &str,
    cert_pem: &str,
    key_pem: &str,
) -> Result<ClientConfig> {
    // The shared client-config builder (fail-closed on empty roots / missing key).
    pw_tls::client_config(
        std::slice::from_ref(&ca_pem.to_string()),
        Some((cert_pem, key_pem)),
        &[pw_mux::ALPN_PROXY_APP],
    )
}

/// Bridge one accepted local plain-TCP connection through the cluster: open a proxy-app TLS
/// connection to `proxy_addr` (SNI `sni`) until either side closes or the source identity expires.
pub async fn bridge(
    local: TcpStream,
    proxy_addr: &str,
    sni: &str,
    config: Arc<ClientConfig>,
    expires_at: SystemTime,
) -> Result<()> {
    let remaining = expires_at
        .duration_since(SystemTime::now())
        .ok()
        .filter(|remaining| !remaining.is_zero())
        .ok_or_else(|| Error::access_denied("forward credential expired"))?;
    let forwarding = async move {
        let mut local = local;
        let server_name = ServerName::try_from(sni.to_string())
            .map_err(|e| Error::bad_parameter(format!("invalid sni {sni}: {e}")))?;
        let connector = TlsConnector::from(config);
        let tcp = TcpStream::connect(proxy_addr)
            .await
            .map_err(|e| Error::unavailable(format!("dial proxy {proxy_addr}: {e}")))?;
        let mut tls = connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| Error::unavailable(format!("proxy-app tls handshake: {e}")))?;
        tokio::io::copy_bidirectional(&mut local, &mut tls)
            .await
            .map_err(|e| Error::unavailable(format!("forward bridge: {e}")))?;
        Ok(())
    };
    tokio::select! {
        biased;
        _ = tokio::time::sleep(remaining) => Err(Error::access_denied("forward credential expired")),
        result = forwarding => result,
    }
}

/// One required local-forward listener and its atomic application credential slot.
#[derive(Clone)]
pub struct ForwardTarget {
    pub listen_addr: String,
    pub proxy_addr: String,
    pub proxy_sni: String,
    pub application: ApplicationSlot,
}

/// Bind and supervise every required forward listener.
///
/// Initial application credentials must be published before opening a TCP listener: otherwise a
/// successful TCP readiness probe races issuance and the first request is immediately discarded.
/// All listeners are bound before readiness is published. Any listener completion before shutdown
/// publishes unready, cancels sibling listeners and their accepted streams, and returns an error.
pub async fn run_forward_listeners(
    targets: Vec<ForwardTarget>,
    bot_credentials: CredentialPublisher,
    health: HealthPublisher,
    shutdown: CancellationToken,
) -> Result<()> {
    let child_shutdown = shutdown.child_token();
    let mut listeners = Vec::with_capacity(targets.len());
    for target in targets {
        let mut application_status = target.application.subscribe();
        while target.application.load().is_none() {
            tokio::select! {
                _ = shutdown.cancelled() => return Ok(()),
                changed = application_status.changed() => {
                    changed.map_err(|_| Error::unavailable("application status channel closed"))?;
                }
            }
        }
        match TcpListener::bind(&target.listen_addr).await {
            Ok(listener) => listeners.push((target, listener)),
            Err(error) => {
                publish_listener_unready(&health);
                return Err(Error::unavailable(format!(
                    "forward bind {}: {error}",
                    target.listen_addr
                )));
            }
        }
    }

    health.publish(LifecycleStatus::new(
        ConnectionState::Connected,
        CredentialState::Valid,
        ReadinessReason::Ready,
    ));
    let mut tasks = JoinSet::new();
    for (target, listener) in listeners {
        let credentials = bot_credentials.clone();
        let listener_shutdown = child_shutdown.clone();
        tasks.spawn(async move {
            let result =
                run_required_listener(target, listener, credentials, listener_shutdown.clone())
                    .await;
            if result.is_ok() && !listener_shutdown.is_cancelled() {
                Err(Error::internal(
                    "required forward listener returned before cancellation",
                ))
            } else {
                result
            }
        });
    }
    supervise_listener_tasks(tasks, health, shutdown, child_shutdown).await
}

async fn supervise_listener_tasks(
    mut tasks: JoinSet<Result<()>>,
    health: HealthPublisher,
    shutdown: CancellationToken,
    child_shutdown: CancellationToken,
) -> Result<()> {
    if tasks.is_empty() {
        shutdown.cancelled().await;
        health.publish(LifecycleStatus::new(
            ConnectionState::Stopped,
            CredentialState::Valid,
            ReadinessReason::ShuttingDown,
        ));
        return Ok(());
    }
    loop {
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => {
                health.publish(LifecycleStatus::new(
                    ConnectionState::Stopped,
                    CredentialState::Valid,
                    ReadinessReason::ShuttingDown,
                ));
                child_shutdown.cancel();
                let result = drain_listeners(&mut tasks).await;
                if result.is_err() {
                    publish_listener_unready(&health);
                }
                return result;
            }
            completed = tasks.join_next() => {
                let failure = match completed {
                    Some(Ok(Ok(()))) => {
                        if shutdown.is_cancelled() {
                            continue;
                        }
                        Error::internal("required forward listener stopped unexpectedly")
                    }
                    Some(Ok(Err(error))) => error,
                    Some(Err(error)) => Error::internal(if error.is_panic() {
                        "required forward listener task panicked"
                    } else {
                        "required forward listener task was aborted unexpectedly"
                    }),
                    None => {
                        if shutdown.is_cancelled() {
                            continue;
                        }
                        Error::internal("all required forward listeners stopped unexpectedly")
                    }
                };
                publish_listener_unready(&health);
                child_shutdown.cancel();
                if let Err(error) = drain_listeners(&mut tasks).await {
                    tracing::error!(%error, "additional forward listener cleanup failure");
                }
                return Err(failure);
            }
        }
    }
}

async fn drain_listeners(tasks: &mut JoinSet<Result<()>>) -> Result<()> {
    let drain = async {
        let mut failure = None;
        while let Some(result) = tasks.join_next().await {
            let result = result
                .map_err(|error| {
                    Error::internal(if error.is_panic() {
                        "forward listener panicked during cleanup"
                    } else {
                        "forward listener was aborted unexpectedly during cleanup"
                    })
                })
                .and_then(|result| result);
            if let Err(error) = result {
                tracing::error!(%error, "forward listener cleanup failed");
                failure.get_or_insert(error);
            }
        }
        failure.map_or(Ok(()), Err)
    };
    match tokio::time::timeout(std::time::Duration::from_secs(30), drain).await {
        Ok(result) => result,
        Err(_) => {
            tasks.abort_all();
            while let Some(result) = tasks.join_next().await {
                if let Err(error) = result {
                    if !error.is_cancelled() {
                        tracing::error!("forward listener panicked during forced shutdown");
                    }
                }
            }
            Err(Error::internal(
                "required forward listeners exceeded shutdown deadline",
            ))
        }
    }
}

async fn stop_forward_connections(connections: &mut JoinSet<()>) -> Result<()> {
    connections.abort_all();
    let mut failure = None;
    while let Some(result) = connections.join_next().await {
        if let Err(error) = result {
            if !error.is_cancelled() {
                failure.get_or_insert_with(|| Error::internal("forward connection task panicked"));
            }
        }
    }
    failure.map_or(Ok(()), Err)
}

async fn run_required_listener(
    target: ForwardTarget,
    listener: TcpListener,
    bot_credentials: CredentialPublisher,
    shutdown: CancellationToken,
) -> Result<()> {
    tracing::info!(
        app = %target.application.target().name,
        listen = %target.listen_addr,
        "forward listener up"
    );
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => {
                return stop_forward_connections(&mut connections).await;
            }
            completed = connections.join_next(), if !connections.is_empty() => {
                if let Some(Err(error)) = completed {
                    let cleanup = stop_forward_connections(&mut connections).await;
                    if let Err(error) = cleanup {
                        tracing::error!(%error, "forward connection cleanup failed");
                    }
                    return Err(Error::internal(if error.is_panic() {
                        "forward connection task panicked"
                    } else {
                        "forward connection task was aborted unexpectedly"
                    }));
                }
            }
            accepted = listener.accept() => {
                let (local, peer) = match accepted {
                    Ok(value) => value,
                    Err(error) => {
                        if let Err(error) = stop_forward_connections(&mut connections).await {
                            tracing::error!(%error, "forward connection cleanup failed");
                        }
                        return Err(Error::unavailable(format!(
                            "forward accept {}: {error}",
                            target.listen_addr
                        )));
                    }
                };
                let (config, expires_at) = match current_client_config(&target, &bot_credentials) {
                    Ok(config) => config,
                    Err(error) => {
                        tracing::error!(
                            app = %target.application.target().name,
                            "forward credentials unavailable: {error}"
                        );
                        continue;
                    }
                };
                let proxy_addr = target.proxy_addr.clone();
                let proxy_sni = target.proxy_sni.clone();
                let app = target.application.target().name.clone();
                connections.spawn(async move {
                    if let Err(error) = bridge(local, &proxy_addr, &proxy_sni, config, expires_at).await {
                        tracing::debug!(app = %app, %peer, "forward bridge ended: {error}");
                    }
                });
            }
        }
    }
}

fn current_credential_snapshot(
    target: &ForwardTarget,
    bot_credentials: &CredentialPublisher,
) -> Result<(Arc<Credentials>, Arc<ApplicationCredentials>)> {
    let bot = bot_credentials.load();
    let application = target.application.load().ok_or_else(|| {
        Error::unavailable(format!(
            "application credentials missing for {}",
            target.application.target().name
        ))
    })?;
    Ok((bot, application))
}

fn current_client_config(
    target: &ForwardTarget,
    bot_credentials: &CredentialPublisher,
) -> Result<(Arc<ClientConfig>, SystemTime)> {
    let (bot, application) = current_credential_snapshot(target, bot_credentials)?;
    let now = SystemTime::now();
    let cluster = pw_identity::parse_cert_der(&pw_ca::pem_to_der(&bot.cert_pem)?)?.cluster;
    let view = bot.trust_view(&cluster, now)?;
    view.check(now)?;
    let expires_at = bot
        .not_after()?
        .min(application.not_after()?)
        .min(view.valid_until());
    if now >= expires_at {
        return Err(Error::access_denied("forward credential or trust expired"));
    }
    let config = proxy_app_client_config(
        &view.public_keys().concat(),
        &application.cert_pem,
        &application.key_pem,
    )?;
    Ok((Arc::new(config), expires_at))
}

fn publish_listener_unready(health: &HealthPublisher) {
    health.publish(LifecycleStatus::new(
        ConnectionState::Stopped,
        CredentialState::Valid,
        ReadinessReason::RequiredListenerUnavailable,
    ));
}
#[cfg(test)]
mod tests {
    use super::*;
    use pw_ca::Issuer;
    use pw_test_support::{required, TestResult};

    const NOT_PEM: &str = "not a pem at all";

    fn config_error(ca: &str, cert: &str, key: &str) -> TestResult<Error> {
        match proxy_app_client_config(ca, cert, key) {
            Err(error) => Ok(error),
            Ok(_) => {
                Err(std::io::Error::other("client configuration unexpectedly succeeded").into())
            }
        }
    }

    #[test]
    fn config_rejects_bad_ca() -> TestResult {
        // No parseable CA → empty trust store → fail-closed (shared `pw_tls::client_config`).
        let err = config_error(NOT_PEM, NOT_PEM, NOT_PEM)?;
        assert!(matches!(err, Error::BadParameter(_)));
        Ok(())
    }

    #[tokio::test]
    async fn config_rejects_missing_client_cert() -> TestResult {
        // A syntactically valid (if useless) CA block, but no client cert.
        let ca = sample_ca_pem().await?;
        let err = config_error(&ca, NOT_PEM, NOT_PEM)?;
        assert!(matches!(err, Error::BadParameter(_)));
        Ok(())
    }

    /// A self-signed CA cert (PEM) generated by the CA crate, sufficient to exercise CA parsing.
    async fn sample_ca_pem() -> TestResult<String> {
        let enc = pw_ca::Encryptor::from_master(b"forward-test-key")?;
        let backend = pw_backend::MemoryBackend::new();
        let ca = pw_ca::CertAuthority::load_or_init(
            "test",
            enc,
            backend.clone(),
            Arc::new(pw_audit::BackendLog::new(backend)),
        )
        .await?;
        required(
            ca.ca_certs(pw_ca::CaType::Tls).await?.into_iter().next(),
            "TLS CA certificate",
        )
    }

    async fn credential_fixture(
        app_name: &str,
        bot_ttl: std::time::Duration,
        app_ttl: std::time::Duration,
    ) -> TestResult<(CredentialPublisher, ApplicationCredentials)> {
        let enc = pw_ca::Encryptor::from_master(b"forward-supervisor-test-key")?;
        let backend = pw_backend::MemoryBackend::new();
        let ca = pw_ca::CertAuthority::load_or_init(
            "test",
            enc,
            backend.clone(),
            Arc::new(pw_audit::BackendLog::new(backend)),
        )
        .await?;
        let issue = |operation_id: &str, username: &str, ttl| pw_ca::TlsCertReq {
            checks: Vec::new(),
            operation_id: operation_id.into(),
            actor: "system".into(),
            expires: None,
            username: username.into(),
            roles: vec!["app".into()],
            traits: Default::default(),
            cluster: "test".into(),
            ttl,
            renewable: false,
            bot_name: None,
            pinned_ip: None,
            route_to_app: None,
            route_to_database: None,
            route_to_cluster: None,
            bot_instance: None,
            generation: None,
            mfa_verified: false,
            host_binding: None,
        };
        let bot_leaf = ca
            .issue_tls(issue("forward-bot-credential", "bot", bot_ttl))
            .await?;
        let app_leaf = ca
            .issue_tls(issue("forward-app-credential", app_name, app_ttl))
            .await?;
        let recovery = ca
            .issue_recovery_tls(pw_ca::RecoveryTlsReq {
                operation_id: "forward-recovery".into(),
                actor: "system".into(),
                name: "connector".into(),
                dns_names: Vec::new(),
                ttl: std::time::Duration::from_secs(3600),
                checks: Vec::new(),
            })
            .await?;
        let trust = pw_authclient::TrustEnrollment::new(
            ca.trust_view(pw_ca::CaType::Tls).await?,
            ca.recovery_anchor().await?,
            recovery.cert_pem,
            recovery.key_pem,
        )?;
        Ok((
            CredentialPublisher::new(Credentials {
                cert_pem: bot_leaf.cert_pem,
                key_pem: bot_leaf.key_pem,
                trust,
                token_hash: "token-hash".into(),
            }),
            ApplicationCredentials {
                cert_pem: app_leaf.cert_pem,
                key_pem: app_leaf.key_pem,
            },
        ))
    }

    fn forward_target(
        listen_addr: String,
        proxy_addr: String,
        application: ApplicationSlot,
    ) -> ForwardTarget {
        ForwardTarget {
            listen_addr,
            proxy_addr,
            proxy_sni: "localhost".into(),
            application,
        }
    }

    #[tokio::test]
    async fn missing_application_credentials_do_not_expose_a_forward_listener() -> TestResult {
        use std::future::Future;
        let reserved = TcpListener::bind("127.0.0.1:0").await?;
        let address = reserved.local_addr()?.to_string();
        let (bot, _) = credential_fixture(
            "web",
            std::time::Duration::from_secs(300),
            std::time::Duration::from_secs(300),
        ).await?;
        let slot = ApplicationSlot::new(crate::applications::ApplicationTarget {
            name: "web".into(),
            roles: Vec::new(),
            output_dir: std::env::temp_dir(),
        });
        let (health, _) = HealthPublisher::channel(LifecycleStatus::new(
            ConnectionState::Starting,
            CredentialState::Missing,
            ReadinessReason::Starting,
        ));
        let shutdown = CancellationToken::new();
        drop(reserved);
        let mut running = Box::pin(run_forward_listeners(
            vec![forward_target(address.clone(), "127.0.0.1:1".into(), slot)],
            bot,
            health,
            shutdown.clone(),
        ));
        std::future::poll_fn(|context| {
            assert!(running.as_mut().poll(context).is_pending());
            std::task::Poll::Ready(())
        }).await;
        assert!(TcpStream::connect(&address).await.is_err());
        shutdown.cancel();
        tokio::time::timeout(std::time::Duration::from_secs(1), running).await??;
        Ok(())
    }

    #[tokio::test]
    async fn bind_failure_publishes_unready_before_returning_error() -> TestResult {
        let occupied = TcpListener::bind("127.0.0.1:0").await?;
        let occupied_addr = occupied.local_addr()?.to_string();
        let (bot, app) = credential_fixture(
            "web",
            std::time::Duration::from_secs(300),
            std::time::Duration::from_secs(300),
        )
        .await?;
        let slot = ApplicationSlot::new(crate::applications::ApplicationTarget {
            name: "web".into(),
            roles: Vec::new(),
            output_dir: std::env::temp_dir(),
        });
        slot.install(app);
        let (health, receiver) = HealthPublisher::channel(LifecycleStatus::new(
            ConnectionState::Connected,
            CredentialState::Valid,
            ReadinessReason::Ready,
        ));
        let error = run_forward_listeners(
            vec![forward_target(occupied_addr, "127.0.0.1:1".into(), slot)],
            bot,
            health,
            CancellationToken::new(),
        )
        .await
        .err()
        .ok_or_else(|| std::io::Error::other("occupied listener unexpectedly bound"))?;
        assert!(matches!(error, Error::Unavailable(_)));
        assert_eq!(
            receiver.borrow().readiness_reason(),
            ReadinessReason::RequiredListenerUnavailable
        );
        Ok(())
    }

    #[tokio::test]
    async fn listener_failure_cancels_siblings_after_unready_publication() -> TestResult {
        let (health, mut receiver) = HealthPublisher::channel(LifecycleStatus::new(
            ConnectionState::Connected,
            CredentialState::Valid,
            ReadinessReason::Ready,
        ));
        let shutdown = CancellationToken::new();
        let child_shutdown = shutdown.child_token();
        let sibling_shutdown = child_shutdown.clone();
        let (failure_sender, failure_receiver) = tokio::sync::oneshot::channel();
        let (cleanup_sender, mut cleanup_receiver) = tokio::sync::mpsc::unbounded_channel();
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            let _trigger = failure_receiver.await;
            Err(Error::unavailable("injected listener failure"))
        });
        tasks.spawn(async move {
            sibling_shutdown.cancelled().await;
            let _sent = cleanup_sender.send(());
            Ok(())
        });
        let supervisor = tokio::spawn(supervise_listener_tasks(
            tasks,
            health,
            shutdown,
            child_shutdown,
        ));

        let _sent = failure_sender.send(());
        while receiver.borrow().readiness_reason() != ReadinessReason::RequiredListenerUnavailable {
            receiver.changed().await?;
        }
        required(cleanup_receiver.recv().await, "sibling listener cleanup")?;
        let error = supervisor
            .await?
            .err()
            .ok_or_else(|| std::io::Error::other("listener failure returned success"))?;
        assert!(matches!(error, Error::Unavailable(_)));
        Ok(())
    }

    #[tokio::test]
    async fn shutdown_aborts_an_in_flight_forward_connection() -> TestResult {
        let proxy = TcpListener::bind("127.0.0.1:0").await?;
        let proxy_addr = proxy.local_addr()?.to_string();
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let listen_addr = listener.local_addr()?.to_string();
        let (bot, app) = credential_fixture(
            "web",
            std::time::Duration::from_secs(300),
            std::time::Duration::from_secs(300),
        )
        .await?;
        let slot = ApplicationSlot::new(crate::applications::ApplicationTarget {
            name: "web".into(),
            roles: Vec::new(),
            output_dir: std::env::temp_dir(),
        });
        slot.install(app);
        let shutdown = CancellationToken::new();
        let cancel = shutdown.clone();
        let listener_task = tokio::spawn(run_required_listener(
            forward_target(listen_addr.clone(), proxy_addr, slot),
            listener,
            bot,
            shutdown,
        ));

        let mut local = TcpStream::connect(listen_addr).await?;
        let (mut proxy_side, _) = proxy.accept().await?;
        let mut record = [0; 1];
        tokio::io::AsyncReadExt::read_exact(&mut proxy_side, &mut record).await?;
        assert_eq!(record[0], 0x16);
        cancel.cancel();
        listener_task.await??;
        let mut received = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            tokio::io::AsyncReadExt::read_to_end(&mut proxy_side, &mut received),
        )
        .await??;
        assert_eq!(
            tokio::io::AsyncReadExt::read(&mut local, &mut record).await?,
            0
        );
        Ok(())
    }

    #[tokio::test]
    async fn either_source_expiry_closes_live_tls_and_denies_new_forward_admission() -> TestResult {
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        for (bot_ttl, app_ttl) in [(5, 300), (300, 5)] {
            let (bot, app) = credential_fixture(
                "localhost",
                Duration::from_secs(bot_ttl),
                Duration::from_secs(app_ttl),
            )
            .await?;
            let trust = bot.load().trust_view("test", SystemTime::now())?;
            let ca_pem = trust.public_keys().concat();
            let server_config = pw_tls::server_config(
                &app.cert_pem,
                &app.key_pem,
                std::slice::from_ref(&ca_pem),
                &[pw_mux::ALPN_PROXY_APP],
            )?;
            let proxy = TcpListener::bind("127.0.0.1:0").await?;
            let proxy_addr = proxy.local_addr()?.to_string();
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let listen_addr = listener.local_addr()?.to_string();
            let slot = ApplicationSlot::new(crate::applications::ApplicationTarget {
                name: "localhost".into(),
                roles: Vec::new(),
                output_dir: std::env::temp_dir(),
            });
            slot.install(app);
            let shutdown = CancellationToken::new();
            let cancel = shutdown.clone();
            let listener_task = tokio::spawn(run_required_listener(
                forward_target(listen_addr.clone(), proxy_addr, slot),
                listener,
                bot,
                shutdown,
            ));
            let upstream = tokio::spawn(async move {
                let (tcp, _) = proxy.accept().await?;
                let mut tls = tokio_rustls::TlsAcceptor::from(Arc::new(server_config))
                    .accept(tcp)
                    .await?;
                assert_eq!(
                    tls.get_ref().1.alpn_protocol(),
                    Some(pw_mux::ALPN_PROXY_APP)
                );
                let mut request = [0; 4];
                tls.read_exact(&mut request).await?;
                tls.write_all(&request).await?;
                let mut byte = [0; 1];
                match tls.read(&mut byte).await {
                    Ok(0) => {}
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
                        ) => {}
                    result => {
                        return Err(std::io::Error::other(format!(
                            "expired tunnel remained usable: {result:?}"
                        )))
                    }
                }
                Ok::<_, std::io::Error>(proxy)
            });
            let mut local = TcpStream::connect(&listen_addr).await?;
            local.write_all(b"ping").await?;
            let mut reply = [0; 4];
            tokio::time::timeout(Duration::from_secs(3), local.read_exact(&mut reply)).await??;
            assert_eq!(&reply, b"ping");
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(7), local.read(&mut reply)).await??,
                0
            );
            let proxy = tokio::time::timeout(Duration::from_secs(1), upstream).await???;
            let mut rejected = TcpStream::connect(&listen_addr).await?;
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(1), rejected.read(&mut reply)).await??,
                0
            );
            assert!(
                tokio::time::timeout(Duration::from_millis(50), proxy.accept())
                    .await
                    .is_err()
            );
            cancel.cancel();
            listener_task.await??;
        }
        Ok(())
    }
}
