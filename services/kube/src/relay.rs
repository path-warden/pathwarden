//! Kube relay: run the impersonating kube forwarder behind the reverse tunnel (Requirement 12; the
//! `pathward-proxy-kube` single-port path).
//!
//! A kube relay dials the proxy over `pathward-tunnel-tls` (mTLS) and runs the inner SSH server
//! ([`pw_tunnel::serve_relay_with`]). For each channel the proxy opens, the user's TLS certificate
//! arrives as a length-prefixed header (written by the proxy from the mTLS peer cert); the relay
//! verifies it against the cluster CA, enforces the RBAC kube check, and forwards to the upstream API
//! server with the caller's impersonation headers ([`crate::serve_kube`]). This is the remote
//! counterpart of the co-located `KubeAccessSvc` listener: the API server need only be reachable from
//! the relay, not from the proxy. The reconnect loop re-establishes the tunnel with backoff.

use crate::serve_kube;
use crate::verify::KubeCertVerifier;
use async_trait::async_trait;
use pw_errs::{Error, Result};
use pw_rbac::{Checker, KubeCluster};
use pw_tunnel::{read_cert_header, ChannelHandler, RwStream};
use rustls::pki_types::ServerName;
use std::collections::BTreeMap;
use std::sync::Arc;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

const ALPN_TUNNEL_TLS: &[u8] = b"pathward-tunnel-tls";

/// Everything a kube relay needs to authorize and forward a channel: the cluster-CA verifier, the RBAC
/// checker, the cluster identity, the role→groups impersonation map, the upstream API server address,
/// and an optional audit log for exec/port-forward events.
pub struct KubeRelayConfig {
    pub verifier: Arc<KubeCertVerifier>,
    pub checker: Arc<dyn Checker>,
    pub cluster: KubeCluster,
    pub role_kube_groups: BTreeMap<String, Vec<String>>,
    pub upstream_addr: String,
    pub audit: Option<Arc<dyn pw_audit::Log>>,
}

/// A [`pw_tunnel::ChannelHandler`] that runs the kube forwarder per channel: read the user-certificate
/// header the proxy wrote, then hand the channel stream to [`crate::serve_kube`] (verify → RBAC kube
/// check → impersonate → forward). A channel whose header fails verification or the RBAC check is
/// dropped without any bytes reaching the API server.
pub struct KubeChannelHandler {
    cfg: Arc<KubeRelayConfig>,
}

impl KubeChannelHandler {
    pub fn new(cfg: Arc<KubeRelayConfig>) -> Self {
        KubeChannelHandler { cfg }
    }
}

#[async_trait]
impl ChannelHandler for KubeChannelHandler {
    async fn handle(&self, mut stream: Box<dyn RwStream>) -> Result<()> {
        let cert = read_cert_header(&mut stream).await?;
        let c = &self.cfg;
        serve_kube(
            &mut *stream,
            &cert,
            &c.verifier,
            c.checker.as_ref(),
            &c.cluster,
            &c.role_kube_groups,
            &c.upstream_addr,
            c.audit.clone(),
        )
        .await
    }
}

/// Dial the proxy once (mTLS on `pathward-tunnel-tls`) and serve kube channels until the tunnel closes.
pub async fn connect_and_serve_kube(
    proxy_addr: &str,
    proxy_sni: &str,
    relay_cert_pem: &str,
    relay_key_pem: &str,
    ca_pems: &[String],
    cfg: Arc<KubeRelayConfig>,
) -> Result<()> {
    let config = pw_tls::client_config(
        ca_pems,
        Some((relay_cert_pem, relay_key_pem)),
        &[ALPN_TUNNEL_TLS],
    )?;
    let connector = TlsConnector::from(Arc::new(config));
    let server_name = ServerName::try_from(proxy_sni.to_string())
        .map_err(|e| Error::bad_parameter(format!("proxy sni {proxy_sni}: {e}")))?;
    let tcp = TcpStream::connect(proxy_addr)
        .await
        .map_err(|e| Error::unavailable(format!("dial proxy {proxy_addr}: {e}")))?;
    let tls = connector
        .connect(server_name, tcp)
        .await
        .map_err(|e| Error::unavailable(format!("tunnel tls: {e}")))?;

    let host_key = pw_tunnel::generate_host_key()?;
    let handler: Arc<dyn ChannelHandler> = Arc::new(KubeChannelHandler::new(cfg));
    pw_tunnel::serve_relay_with(tls, host_key, handler).await
}

/// Run the kube relay with a reconnect loop (backoff 1s→60s) until `shutdown` fires.
#[allow(clippy::too_many_arguments)]
pub async fn run_kube_relay(
    proxy_addr: String,
    proxy_sni: String,
    relay_cert_pem: String,
    relay_key_pem: String,
    ca_pems: Vec<String>,
    cfg: Arc<KubeRelayConfig>,
    shutdown: CancellationToken,
) -> Result<()> {
    pw_tunnel::run_reconnecting(shutdown, pw_tunnel::Backoff::default(), || {
        let (pa, ps, cert, key, ca, cfg) = (
            proxy_addr.clone(),
            proxy_sni.clone(),
            relay_cert_pem.clone(),
            relay_key_pem.clone(),
            ca_pems.clone(),
            cfg.clone(),
        );
        async move { connect_and_serve_kube(&pa, &ps, &cert, &key, &ca, cfg).await }
    })
    .await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_ca::{CaType, CertAuthority, Encryptor, Issuer, TlsCertReq};
    use pw_rbac::{Action, LabelSelector, ResourceKind, Role, RoleChecker, Rule};
    use pw_test_support::{required, TestResult};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn kube_role() -> Role {
        Role {
            name: "kube-dev".into(),
            allow: vec![Rule {
                resources: vec![ResourceKind::KubeCluster],
                actions: vec![Action::Read],
                labels: LabelSelector::default(),
            }],
            deny: Vec::new(),
            session_ttl: None,
            require_mfa: false,
        }
    }

    /// An upstream that echoes the received request head in its response body (so a test can assert the
    /// injected impersonation headers reached the API server).
    async fn header_echo_upstream() -> TestResult<String> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = format!("127.0.0.1:{}", listener.local_addr()?.port());
        tokio::spawn(async move {
            loop {
                let (mut sock, _) = match listener.accept().await {
                    Ok(connection) => connection,
                    Err(error) => {
                        tracing::debug!(%error, "kube echo listener stopped");
                        return;
                    }
                };
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    let mut byte = [0u8; 1];
                    loop {
                        match sock.read(&mut byte).await {
                            Ok(0) => return,
                            Err(error) => {
                                tracing::debug!(%error, "kube echo read failed");
                                return;
                            }
                            Ok(_) => head.push(byte[0]),
                        }
                        if head.ends_with(b"\r\n\r\n") {
                            break;
                        }
                    }
                    let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", head.len());
                    if let Err(error) = sock.write_all(resp.as_bytes()).await {
                        tracing::debug!(%error, "kube echo response head write failed");
                        return;
                    }
                    if let Err(error) = sock.write_all(&head).await {
                        tracing::debug!(%error, "kube echo response body write failed");
                    }
                });
            }
        });
        Ok(addr)
    }

    async fn user_cert(ca: &CertAuthority, roles: Vec<String>) -> TestResult<Vec<u8>> {
        let pair = ca
            .issue_tls(TlsCertReq {
                username: "alice".into(),
                roles,
                traits: Default::default(),
                cluster: "test".into(),
                ttl: Duration::from_secs(3600),
                renewable: false,
                bot_name: None,
                pinned_ip: None,
                route_to_app: None,
                route_to_database: None,
                route_to_cluster: None,
                bot_instance: None,
                generation: None,
                mfa_verified: false,
            })
            .await?;
        Ok(pw_ca::pem_to_der(&pair.cert_pem)?)
    }

    fn cfg_for(ca_pem: String, upstream: String) -> TestResult<Arc<KubeRelayConfig>> {
        let mut groups = BTreeMap::new();
        groups.insert("kube-dev".to_string(), vec!["developers".to_string()]);
        Ok(Arc::new(KubeRelayConfig {
            verifier: Arc::new(KubeCertVerifier::from_pem(&[ca_pem])?),
            checker: Arc::new(RoleChecker::new(vec![kube_role()])),
            cluster: KubeCluster {
                name: "test".into(),
                labels: Default::default(),
            },
            role_kube_groups: groups,
            upstream_addr: upstream,
            audit: None,
        }))
    }

    #[tokio::test]
    async fn handler_verifies_header_and_forwards_with_impersonation() -> TestResult {
        let ca = CertAuthority::new("test", Encryptor::from_master(b"k")?)?;
        let der = user_cert(&ca, vec!["kube-dev".into()]).await?;
        let ca_pem = required(
            ca.ca_certs(CaType::Tls).await?.into_iter().next(),
            "kube relay CA certificate",
        )?;
        let upstream = header_echo_upstream().await?;
        let handler = KubeChannelHandler::new(cfg_for(ca_pem, upstream)?);

        let (mut client, server) = tokio::io::duplex(8192);
        let h = tokio::spawn(async move { handler.handle(Box::new(server)).await });

        // The proxy writes [u32 len][cert DER] then bridges the user's kube stream.
        client.write_all(&(der.len() as u32).to_be_bytes()).await?;
        client.write_all(&der).await?;
        client
            .write_all(b"GET /api HTTP/1.1\r\nHost: k\r\nContent-Length: 0\r\n\r\n")
            .await?;

        // Read the response until the echoed head reveals the injected headers.
        let mut buf = Vec::new();
        let mut tmp = [0u8; 512];
        loop {
            let n = client.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            let text = String::from_utf8_lossy(&buf).to_lowercase();
            if text.contains("impersonate-user: alice")
                && text.contains("impersonate-group: developers")
            {
                break;
            }
        }
        let text = String::from_utf8_lossy(&buf).to_lowercase();
        assert!(
            text.contains("impersonate-user: alice"),
            "user injected: {text}"
        );
        assert!(
            text.contains("impersonate-group: developers"),
            "group injected: {text}"
        );
        drop(client);
        h.await??;
        Ok(())
    }

    #[tokio::test]
    async fn handler_rejects_cert_from_other_ca() -> TestResult {
        // A user cert signed by a different CA fails verification — the handler errors and nothing is
        // forwarded (the API server address is unroutable so a leak would also fail loudly).
        let ca = CertAuthority::new("test", Encryptor::from_master(b"k")?)?;
        let der = user_cert(&ca, vec!["kube-dev".into()]).await?;
        let other = CertAuthority::new("other", Encryptor::from_master(b"x")?)?;
        let other_ca_pem = required(
            other.ca_certs(CaType::Tls).await?.into_iter().next(),
            "other kube relay CA certificate",
        )?;
        let handler = KubeChannelHandler::new(cfg_for(other_ca_pem, "127.0.0.1:1".into())?);

        let (mut client, server) = tokio::io::duplex(4096);
        client.write_all(&(der.len() as u32).to_be_bytes()).await?;
        client.write_all(&der).await?;
        assert!(handler.handle(Box::new(server)).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn handler_denies_cert_without_kube_role() -> TestResult {
        // Deny-by-default: a valid cert lacking a kube-granting role is refused before any forward.
        let ca = CertAuthority::new("test", Encryptor::from_master(b"k")?)?;
        let der = user_cert(&ca, vec!["viewer".into()]).await?;
        let ca_pem = required(
            ca.ca_certs(CaType::Tls).await?.into_iter().next(),
            "kube relay CA certificate",
        )?;
        let handler = KubeChannelHandler::new(cfg_for(ca_pem, "127.0.0.1:1".into())?);

        let (mut client, server) = tokio::io::duplex(4096);
        client.write_all(&(der.len() as u32).to_be_bytes()).await?;
        client.write_all(&der).await?;
        assert!(matches!(
            handler.handle(Box::new(server)).await,
            Err(Error::AccessDenied(_))
        ));
        Ok(())
    }
}
