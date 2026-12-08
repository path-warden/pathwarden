//! Kube relay: run the impersonating kube forwarder behind the reverse tunnel (Requirement 12; the
//! `pathward-proxy-kube` single-port path).
//!
//! A kube relay is an inner SSH client on consumed proxy-authenticated mTLS. The sealed forwarded
//! channel binds user identity to that transport. A source authority lease and independently
//! monitored local role/lock admission own HTTP and upgraded I/O until joined stopped proof.

use crate::KubeAuthorizer;
use async_trait::async_trait;
use pw_errs::{Error, Result};
use pw_identity::forwarded::{ForwardedChannel, ForwardedHandler};
use pw_session::guard::SessionRuntime;
use pw_tunnel::connection::{RelayDialDeadlines, RelayEndpointDialer, RelaySession};
use pw_tunnel::identity::RelayIdentity;
use rustls::pki_types::ServerName;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::SystemTime;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const ALPN_TUNNEL_TLS: &[u8] = b"pathward-tunnel-tls";

/// The certificate verifier, monitored authorization stores, upstream address, and audit sink
/// used for Kubernetes channel admission.
pub struct KubeRelayConfig {
    pub authorizer: Arc<KubeAuthorizer>,
    pub upstream_addr: String,
    pub audit: Option<Arc<dyn pw_audit::Log>>,
}

/// Runs Kubernetes forwarding only after source continuity and fresh local authority admission.
pub struct KubeChannelHandler {
    cfg: Arc<KubeRelayConfig>,
    runtime: SessionRuntime,
}

impl KubeChannelHandler {
    pub fn new(cfg: Arc<KubeRelayConfig>) -> Self {
        let runtime = SessionRuntime::new(cfg.authorizer.backend.clone());
        KubeChannelHandler { cfg, runtime }
    }
}

impl ForwardedHandler for KubeChannelHandler {
    async fn handle(&self, channel: ForwardedChannel) -> Result<()> {
        let cfg = self.cfg.clone();
        pw_session::forwarded::serve(
            &self.runtime,
            channel,
            |guard, stream, request| async move {
                if request.protocol != pw_session::forwarded::Protocol::Kubernetes
                    || request.app_assertion.is_some()
                {
                    return Err(Error::access_denied(
                        "Kubernetes channel requires its protocol without an app assertion",
                    ));
                }
                let context = guard.context().clone();
                let audit = cfg.audit.as_ref().map(|log| crate::forward::KubeAuditCtx {
                    log: log.clone(),
                    user: context.identity().username.clone(),
                    cluster: cfg.authorizer.cluster.name.clone(),
                });
                crate::forward::serve_kube_http_guarded(
                    stream,
                    cfg.upstream_addr.clone(),
                    cfg.authorizer.clone(),
                    context,
                    &self.runtime,
                    audit,
                    Some(guard),
                )
                .await
            },
        )
        .await
    }

    async fn shutdown(&self) -> Result<()> {
        self.runtime.shutdown().await
    }
}

type KubeRelayConfigFactory =
    dyn Fn(Arc<RelayIdentity>) -> Result<Arc<KubeRelayConfig>> + Send + Sync;

pub struct KubeRelayDialer {
    proxy_sni: String,
    config: Arc<KubeRelayConfigFactory>,
}

impl KubeRelayDialer {
    pub fn new(proxy_sni: String, config: Arc<KubeRelayConfig>) -> Self {
        Self {
            proxy_sni,
            config: Arc::new(move |_| Ok(config.clone())),
        }
    }

    pub fn new_with_factory<F>(proxy_sni: String, config: F) -> Self
    where
        F: Fn(Arc<RelayIdentity>) -> Result<Arc<KubeRelayConfig>> + Send + Sync + 'static,
    {
        Self {
            proxy_sni,
            config: Arc::new(config),
        }
    }
}

#[async_trait]
impl RelayEndpointDialer for KubeRelayDialer {
    async fn dial(
        &self,
        _endpoint: &str,
        address: SocketAddr,
        identity: Arc<RelayIdentity>,
        deadlines: RelayDialDeadlines,
    ) -> Result<Box<dyn RelaySession>> {
        let trust = identity.live_trust(SystemTime::now())?;
        let trust_pems = trust.public_keys().to_vec();
        let config = pw_tls::client_config(
            &trust_pems,
            Some((&identity.cert_pem, &identity.key_pem)),
            &[ALPN_TUNNEL_TLS],
        )?;
        let connector = TlsConnector::from(Arc::new(config));
        let server_name = ServerName::try_from(self.proxy_sni.clone())
            .map_err(|error| Error::bad_parameter(format!("proxy sni: {error}")))?;
        let tcp = tokio::time::timeout(deadlines.tcp, TcpStream::connect(address))
            .await
            .map_err(|_| Error::unavailable("relay TCP connect timed out"))?
            .map_err(|error| Error::unavailable(format!("dial proxy {address}: {error}")))?;
        let tls = tokio::time::timeout(deadlines.tls, connector.connect(server_name, tcp))
            .await
            .map_err(|_| Error::unavailable("relay TLS handshake timed out"))?
            .map_err(pw_tls::transport_error)?;
        let config = (self.config)(identity.clone())?;
        let handler = Arc::new(KubeChannelHandler::new(config));
        let ssh_key = pw_tunnel::generate_host_key()?;
        let session = tokio::time::timeout(
            deadlines.ssh,
            pw_identity::forwarded::establish(tls, ssh_key, &trust_pems, handler),
        )
        .await
        .map_err(|_| Error::unavailable("relay SSH handshake timed out"))??;
        Ok(Box::new(session))
    }
}
