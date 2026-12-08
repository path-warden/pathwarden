//! Pinned, one-hop app forwarding between two members of the same cluster.
//! The peer CA identifies the ingress proxy; it never authorizes the original user.
use crate::{transport_source_binding, verify_certificate_der, AuthContext};
use pw_errs::{Error, Result};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use serde::{de, Deserialize};
use std::fmt;
use std::io::{BufReader, Read};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::{client, server, TlsAcceptor, TlsConnector};

const ALPN: &[u8] = b"pathward-replica-peer";
const TIMEOUT: Duration = Duration::from_secs(5);
const MAX_RELAY: usize = 512;
const MAX_CERT: usize = 64 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Endpoint {
    address: String,
    server_name: String,
    leaf_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    replica_id: String,
    listen_addr: SocketAddr,
    cert_pem: PathBuf,
    key_pem: PathBuf,
    ca_pem: PathBuf,
    #[serde(deserialize_with = "one_peer")]
    peers: (String, Endpoint),
}

// Do not deserialize to a map that silently overwrites duplicate peer IDs. Discovery
// and retrying a handoff across multiple possible owners are outside this profile.
fn one_peer<'de, D: de::Deserializer<'de>>(d: D) -> std::result::Result<(String, Endpoint), D::Error> {
    struct One;
    impl<'de> de::Visitor<'de> for One {
        type Value = (String, Endpoint);
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("exactly one remote replica")
        }
        fn visit_map<M: de::MapAccess<'de>>(self, mut map: M) -> std::result::Result<Self::Value, M::Error> {
            let peer = map.next_entry()?.ok_or_else(|| de::Error::custom("missing replica peer"))?;
            if map.next_key::<de::IgnoredAny>()?.is_some() {
                return Err(de::Error::custom("multiple replica peer entries"));
            }
            Ok(peer)
        }
    }
    d.deserialize_map(One)
}

fn file(path: &Path) -> Result<BufReader<std::fs::File>> {
    if !path.is_absolute() {
        return Err(Error::bad_parameter("replica configuration and credential paths must be absolute"));
    }
    Ok(BufReader::new(std::fs::File::open(path).map_err(Error::unavailable)?))
}

fn expiry(der: &[u8]) -> Result<SystemTime> {
    let (_, cert) = x509_parser::parse_x509_certificate(der)
        .map_err(|_| Error::bad_parameter("invalid replica certificate"))?;
    let secs = u64::try_from(cert.validity().not_after.timestamp()).map_err(Error::bad_parameter)?;
    UNIX_EPOCH.checked_add(Duration::from_secs(secs)).ok_or_else(|| Error::bad_parameter("invalid replica expiry"))
}

/// The only constructor consumes an authenticated peer transport and verifies original user DER.
pub struct ReplicaChannel {
    context: AuthContext,
    stream: server::TlsStream<TcpStream>,
}
impl ReplicaChannel {
    pub fn context(&self) -> &AuthContext { &self.context }
}
impl AsyncRead for ReplicaChannel {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}
impl AsyncWrite for ReplicaChannel {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

pub struct ReplicaPeers {
    listen: SocketAddr,
    remote_id: String,
    remote_addr: String,
    remote_name: ServerName<'static>,
    remote_pin: [u8; 32],
    local_expiry: SystemTime,
    acceptor: TlsAcceptor,
    connector: TlsConnector,
}

impl ReplicaPeers {
    pub fn from_env() -> Result<Option<Arc<Self>>> {
        let Some(path) = std::env::var_os("PATHWARD_REPLICA_PEER_CONFIG") else { return Ok(None) };
        Ok(Some(Arc::new(Self::from_file(path.as_ref())?)))
    }

    pub fn from_file(path: &Path) -> Result<Self> {
        const LIMIT: u64 = 64 * 1024;
        let mut buf = Vec::new();
        file(path)?.take(LIMIT + 1).read_to_end(&mut buf).map_err(Error::unavailable)?;
        if buf.len() as u64 > LIMIT { return Err(Error::bad_parameter("replica config too large")); }
        let config: Config = serde_json::from_slice(&buf).map_err(Error::bad_parameter)?;
        Self::load(config)
    }

    fn load(config: Config) -> Result<Self> {
        let (id, remote) = config.peers;
        let numeric = remote.address.parse::<SocketAddr>().ok();
        if numeric.is_none() {
            let (name, port) = remote.address.rsplit_once(':')
                .ok_or_else(|| Error::bad_parameter("peer address requires a host and port"))?;
            rustls::pki_types::DnsName::try_from(name)
                .map_err(|_| Error::bad_parameter("invalid peer DNS address"))?;
            port.parse::<std::num::NonZeroU16>().map_err(Error::bad_parameter)?;
        }
        if id.trim().is_empty() || config.replica_id.trim().is_empty() || id == config.replica_id || numeric == Some(config.listen_addr) {
            return Err(Error::bad_parameter("replicas require distinct identities and endpoints"));
        }
        let mut pin = [0; 32];
        hex::decode_to_slice(remote.leaf_sha256, &mut pin).map_err(Error::bad_parameter)?;
        let certs = rustls_pemfile::certs(&mut file(&config.cert_pem)?)
            .collect::<std::io::Result<Vec<_>>>().map_err(Error::bad_parameter)?;
        let leaf = certs.first().ok_or_else(|| Error::bad_parameter("missing local replica certificate"))?;
        let local_expiry = expiry(leaf.as_ref())?;
        if ring::digest::digest(&ring::digest::SHA256, leaf.as_ref()).as_ref() == pin {
            return Err(Error::bad_parameter("local and remote replica certificates must differ"));
        }
        let key = rustls_pemfile::private_key(&mut file(&config.key_pem)?).map_err(Error::bad_parameter)?
            .ok_or_else(|| Error::bad_parameter("missing replica private key"))?;
        let mut roots = RootCertStore::empty();
        for cert in rustls_pemfile::certs(&mut file(&config.ca_pem)?) {
            roots.add(cert.map_err(Error::bad_parameter)?).map_err(Error::bad_parameter)?;
        }
        let roots = Arc::new(roots);
        let provider = pw_tls::crypto_provider();
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(roots.clone(), provider.clone())
            .build().map_err(Error::bad_parameter)?;
        let mut server = ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions().map_err(Error::bad_parameter)?
            .with_client_cert_verifier(verifier).with_single_cert(certs.clone(), key.clone_key()).map_err(Error::bad_parameter)?;
        let mut client = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions().map_err(Error::bad_parameter)?
            .with_root_certificates(roots).with_client_auth_cert(certs, key).map_err(Error::bad_parameter)?;
        server.alpn_protocols = vec![ALPN.to_vec()];
        client.alpn_protocols = vec![ALPN.to_vec()];
        Ok(Self { listen: config.listen_addr, remote_id: id, remote_addr: remote.address,
            remote_name: ServerName::try_from(remote.server_name).map_err(Error::bad_parameter)?,
            remote_pin: pin, local_expiry, acceptor: TlsAcceptor::from(Arc::new(server)), connector: TlsConnector::from(Arc::new(client)) })
    }

    pub fn listen_addr(&self) -> SocketAddr { self.listen }
    pub fn remote_id(&self) -> &str { &self.remote_id }

    fn verify_peer(&self, alpn: Option<&[u8]>, chain: Option<&[CertificateDer<'_>]>) -> Result<SystemTime> {
        let leaf = chain.and_then(|c| c.first()).ok_or_else(|| Error::unauthenticated("missing replica peer"))?;
        if alpn != Some(ALPN) || ring::digest::digest(&ring::digest::SHA256, leaf.as_ref()).as_ref() != self.remote_pin {
            return Err(Error::access_denied("replica peer protocol or certificate mismatch"));
        }
        let until = expiry(leaf.as_ref())?.min(self.local_expiry);
        if until <= SystemTime::now() { return Err(Error::unauthenticated("replica certificate expired")); }
        Ok(until)
    }

    pub async fn open(&self, peer: &str, relay_id: &str, der: &[u8]) -> Result<client::TlsStream<TcpStream>> {
        if peer != self.remote_id || relay_id.is_empty() || relay_id.len() > MAX_RELAY || der.is_empty() || der.len() > MAX_CERT {
            return Err(Error::bad_parameter("invalid replica destination or source certificate"));
        }
        tokio::time::timeout(TIMEOUT, async {
            let tcp = TcpStream::connect(self.remote_addr.as_str()).await.map_err(Error::unavailable)?;
            let mut tls = self.connector.connect(self.remote_name.clone(), tcp).await.map_err(Error::unauthenticated)?;
            let conn = tls.get_ref().1;
            self.verify_peer(conn.alpn_protocol(), conn.peer_certificates())?;
            tls.write_u16(relay_id.len() as u16).await.map_err(Error::unavailable)?;
            tls.write_all(relay_id.as_bytes()).await.map_err(Error::unavailable)?;
            tls.write_u32(der.len() as u32).await.map_err(Error::unavailable)?;
            tls.write_all(der).await.map_err(Error::unavailable)?;
            tls.flush().await.map_err(Error::unavailable)?;
            Ok(tls)
        }).await.map_err(|_| Error::unavailable("replica handoff deadline exceeded"))?
    }

    pub async fn accept(&self, tcp: TcpStream, user_roots: &[String]) -> Result<(String, ReplicaChannel)> {
        tokio::time::timeout(TIMEOUT, async {
            let mut stream = self.acceptor.accept(tcp).await.map_err(Error::unauthenticated)?;
            let conn = stream.get_ref().1;
            let until = self.verify_peer(conn.alpn_protocol(), conn.peer_certificates())?;
            let n = stream.read_u16().await.map_err(Error::bad_parameter)? as usize;
            if n == 0 || n > MAX_RELAY { return Err(Error::bad_parameter("invalid replica relay length")); }
            let mut relay = vec![0; n];
            stream.read_exact(&mut relay).await.map_err(Error::bad_parameter)?;
            let relay = String::from_utf8(relay).map_err(Error::bad_parameter)?;
            let n = stream.read_u32().await.map_err(Error::bad_parameter)? as usize;
            if n == 0 || n > MAX_CERT { return Err(Error::bad_parameter("invalid replica credential length")); }
            let mut der = vec![0; n];
            stream.read_exact(&mut der).await.map_err(Error::bad_parameter)?;
            let identity = verify_certificate_der(&der, user_roots)?;
            if !identity.route_to_app.as_ref().is_some_and(|r| r.cluster == identity.cluster && !r.name.is_empty() && !r.name.starts_with("pathway/"))
                || identity.pinned_ip.is_some() || identity.route_to_cluster.is_some() || identity.route_to_database.is_some() {
                return Err(Error::access_denied("replica requires a local application-scoped credential"));
            }
            let context = AuthContext::from_certificate(identity, &der, None, transport_source_binding(Some(&der), None)).shorten_deadline(until);
            Ok((relay, ReplicaChannel { context, stream }))
        }).await.map_err(|_| Error::unavailable("replica handoff deadline exceeded"))?
    }
}
