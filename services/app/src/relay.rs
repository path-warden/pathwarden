//! Application reverse relay. The inner SSH client receives channels from an authenticated
//! proxy TLS connection. Each channel carries possession-backed source identity and a monitored
//! authority lease; stopped acknowledgement follows joined application I/O cleanup.

use crate::http_proxy::{HttpProxy, UpstreamConnector};
use crate::{pick_dial_target, AppSpec};
use async_trait::async_trait;
use pw_errs::{Error, Result};
use pw_identity::{
    forwarded::{ForwardedChannel, ForwardedHandler},
    RouteToApp,
};
use pw_session::app::ForwardedAssertion;
use pw_session::guard::SessionRuntime;
use pw_tunnel::connection::{RelayDialDeadlines, RelayEndpointDialer, RelaySession};
use pw_tunnel::identity::RelayIdentity;
use rustls::pki_types::ServerName;
use rustls::ClientConfig;
use std::collections::BTreeMap;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const ALPN_TUNNEL_TLS: &[u8] = b"pathward-tunnel-tls";

/// Bridges a verified channel to the configured app upstream: a raw TCP copy for `tcp://` apps, or
/// an HTTP reverse-proxy (with JWT injection) for `http(s)://` apps.
pub struct AppBridge {
    apps: Arc<BTreeMap<String, PreparedApp>>,
    runtime: SessionRuntime,
}

impl AppBridge {
    pub fn new(apps: BTreeMap<String, AppSpec>) -> Result<Self> {
        Ok(Self {
            apps: prepare_apps(apps)?,
            runtime: SessionRuntime::forwarded(),
        })
    }
}

struct PreparedApp {
    spec: AppSpec,
    http: Option<Arc<UpstreamConnector>>,
}

fn prepare_apps(apps: BTreeMap<String, AppSpec>) -> Result<Arc<BTreeMap<String, PreparedApp>>> {
    apps.into_iter()
        .map(|(name, spec)| {
            let http = if spec.uri.starts_with("http://") || spec.uri.starts_with("https://") {
                Some(Arc::new(UpstreamConnector::new(
                    &spec.uri,
                    &spec.tls_ca_pems,
                )?))
            } else {
                None
            };
            Ok((name, PreparedApp { spec, http }))
        })
        .collect::<Result<BTreeMap<_, _>>>()
        .map(Arc::new)
}

impl AppBridge {
    fn bridge_tcp<S>(
        &self,
        mut stream: S,
        route: RouteToApp,
    ) -> impl Future<Output = Result<()>> + Send + 'static
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let target = self
            .apps
            .get(&route.name)
            .ok_or_else(|| Error::not_found(format!("unknown app: {}", route.name)))
            .and_then(|app| pick_dial_target(&app.spec, route.target_port));
        async move {
            let target = target?;
            if !target.starts_with("tcp://") {
                return Err(Error::bad_parameter(
                    "raw application bridge requires a TCP target",
                ));
            }
            let mut upstream = TcpStream::connect(authority_of(&target))
                .await
                .map_err(Error::unavailable)?;
            tokio::io::copy_bidirectional(&mut stream, &mut upstream)
                .await
                .map_err(Error::unavailable)?;
            Ok(())
        }
    }
}

impl ForwardedHandler for AppBridge {
    async fn handle(&self, channel: ForwardedChannel) -> Result<()> {
        let route = channel
            .context()
            .certificate()
            .and_then(|cert| cert.route_to_app.clone())
            .ok_or_else(|| Error::access_denied("authenticated application source has no route"))?;
        let app = self
            .apps
            .get(&route.name)
            .ok_or_else(|| Error::not_found(format!("unknown app: {}", route.name)))?;
        let target = pick_dial_target(&app.spec, route.target_port)?;
        pw_session::forwarded::serve(
            &self.runtime,
            channel,
            |guard, stream, request| async move {
                if request.protocol == pw_session::forwarded::Protocol::Kubernetes
                    || (app.http.is_some()
                        && request.protocol != pw_session::forwarded::Protocol::App)
                {
                    return Err(Error::access_denied(
                        "protocol does not match the app target",
                    ));
                }
                if let Some(connector) = &app.http {
                    let assertion = request.app_assertion.ok_or_else(|| {
                        Error::access_denied("HTTP request has no authenticated assertion")
                    })?;
                    let connector = if target == app.spec.uri {
                        connector.clone()
                    } else {
                        Arc::new(connector.with_uri(&target)?)
                    };
                    HttpProxy::new(
                        &target,
                        Arc::new(ForwardedAssertion::new(assertion)),
                        connector,
                    )?
                    .single_request()
                    .serve(&self.runtime, guard, stream)
                    .await
                } else {
                    if request.app_assertion.is_some() {
                        return Err(Error::access_denied(
                            "TCP channel cannot consume an HTTP assertion",
                        ));
                    }
                    guard
                        .run_until_cancelled(self.bridge_tcp(stream, route))
                        .await
                }
            },
        )
        .await
    }

    async fn shutdown(&self) -> Result<()> {
        self.runtime.shutdown().await
    }
}

/// Strip the `scheme://` and any path from a URI, leaving `host:port` for dialing.
fn authority_of(uri: &str) -> String {
    let rest = uri.split_once("://").map(|(_, r)| r).unwrap_or(uri);
    rest.split('/').next().unwrap_or(rest).to_string()
}

/// Build the relay's mTLS client config for dialing the proxy tunnel listener.
fn tunnel_client_config(
    relay_cert_pem: &str,
    relay_key_pem: &str,
    ca_pems: &[String],
) -> Result<ClientConfig> {
    // The shared client-config builder (fail-closed on empty roots / missing key).
    pw_tls::client_config(
        ca_pems,
        Some((relay_cert_pem, relay_key_pem)),
        &[ALPN_TUNNEL_TLS],
    )
}

async fn bounded_stage<T, F>(deadline: Duration, name: &'static str, stage: F) -> Result<T>
where
    F: Future<Output = Result<T>>,
{
    tokio::time::timeout(deadline, stage)
        .await
        .map_err(|_| Error::unavailable(format!("relay {name} timed out")))?
}

/// Production dialer for one resolved relay endpoint.
pub struct AppRelayDialer {
    proxy_sni: String,
    apps: Arc<BTreeMap<String, PreparedApp>>,
}

impl AppRelayDialer {
    pub fn new(proxy_sni: String, apps: BTreeMap<String, AppSpec>) -> Result<Self> {
        Ok(Self {
            proxy_sni,
            apps: prepare_apps(apps)?,
        })
    }
}

#[async_trait]
impl RelayEndpointDialer for AppRelayDialer {
    async fn dial(
        &self,
        _endpoint: &str,
        address: SocketAddr,
        identity: Arc<RelayIdentity>,
        deadlines: RelayDialDeadlines,
    ) -> Result<Box<dyn RelaySession>> {
        let trust = identity.live_trust(SystemTime::now())?;
        let trust_pems = trust.public_keys().to_vec();
        let config = tunnel_client_config(&identity.cert_pem, &identity.key_pem, &trust_pems)?;
        let connector = TlsConnector::from(Arc::new(config));
        let server_name = ServerName::try_from(self.proxy_sni.clone())
            .map_err(|error| Error::bad_parameter(format!("proxy sni: {error}")))?;
        let tcp = bounded_stage(deadlines.tcp, "TCP connect", async {
            TcpStream::connect(address)
                .await
                .map_err(|error| Error::unavailable(format!("dial proxy {address}: {error}")))
        })
        .await?;
        let tls = bounded_stage(deadlines.tls, "TLS handshake", async {
            connector
                .connect(server_name, tcp)
                .await
                .map_err(pw_tls::transport_error)
        })
        .await?;
        let handler = Arc::new(AppBridge {
            apps: self.apps.clone(),
            runtime: SessionRuntime::forwarded(),
        });
        let ssh_key = pw_tunnel::generate_host_key()?;
        let session = bounded_stage(
            deadlines.ssh,
            "SSH handshake",
            pw_identity::forwarded::establish(tls, ssh_key, &trust_pems, handler),
        )
        .await?;
        Ok(Box::new(session))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_test_support::TestResult;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn route(name: &str) -> RouteToApp {
        RouteToApp {
            name: name.into(),
            session_id: "s".into(),
            target_port: 0,
            cluster: "test".into(),
        }
    }

    #[tokio::test]
    async fn bridge_tcp_app_to_upstream() -> TestResult {
        // Upstream echo on a fixed port.
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        tokio::spawn(async move {
            let result: TestResult = async {
                let (mut sock, _) = listener.accept().await?;
                let mut buf = [0u8; 16];
                let n = sock.read(&mut buf).await?;
                sock.write_all(&buf[..n]).await?;
                Ok(())
            }
            .await;
            if let Err(error) = result {
                tracing::debug!(%error, "app relay echo fixture stopped");
            }
        });

        let mut apps = BTreeMap::new();
        apps.insert(
            "echo".to_string(),
            AppSpec {
                uri: format!("tcp://127.0.0.1:{port}"),
                tcp_ports: Vec::new(),
                tls_ca_pems: Vec::new(),
            },
        );
        let bridge = AppBridge::new(apps)?;

        // The channel side is one end of a duplex; bridge the other end to the upstream.
        let (mut client, server) = tokio::io::duplex(1024);
        let handle =
            tokio::spawn(async move { bridge.bridge_tcp(Box::new(server), route("echo")).await });
        client.write_all(b"ping").await?;
        let mut buf = [0u8; 4];
        client.read_exact(&mut buf).await?;
        assert_eq!(&buf, b"ping");
        drop(client);
        handle.await??;
        Ok(())
    }

    #[tokio::test]
    async fn bridge_rejects_unknown_app() -> TestResult {
        let bridge = AppBridge::new(BTreeMap::new())?;
        let (_client, server) = tokio::io::duplex(64);
        assert!(matches!(
            bridge.bridge_tcp(Box::new(server), route("nope")).await,
            Err(Error::NotFound(_))
        ));
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn every_production_dial_stage_has_a_finite_deadline() -> TestResult {
        for name in ["TCP connect", "TLS handshake", "SSH handshake"] {
            let error = bounded_stage(
                Duration::from_secs(1),
                name,
                std::future::pending::<Result<()>>(),
            )
            .await
            .err()
            .ok_or_else(|| Error::internal("stalled stage unexpectedly completed"))?;
            assert!(error.to_string().contains(name));
            assert!(error.to_string().contains("timed out"));
        }
        Ok(())
    }

    #[test]
    fn authority_of_strips_scheme_and_path() {
        assert_eq!(authority_of("tcp://host:5432"), "host:5432");
        assert_eq!(authority_of("http://host:8080/path"), "host:8080");
        assert_eq!(authority_of("host:9000"), "host:9000");
    }
}
