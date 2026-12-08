use pw_identity::replica::ReplicaPeers;
use rcgen::{BasicConstraints, CertificateParams, CustomExtension, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair};
use std::path::{Path, PathBuf};
use std::os::unix::fs::DirBuilderExt;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::net::TcpListener;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

struct Authority {
    cert: rcgen::Certificate,
    issuer: rcgen::Issuer<'static, KeyPair>,
}

impl Authority {
    fn new(name: &str) -> TestResult<Self> {
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.distinguished_name.push(DnType::CommonName, name);
        let cert = params.self_signed(&key)?;
        let issuer = rcgen::Issuer::new(params, key);
        Ok(Self { cert, issuer })
    }

    fn sign(&self, params: CertificateParams) -> TestResult<(String, String, Vec<u8>)> {
        let key = KeyPair::generate()?;
        let cert = params.signed_by(&key, &self.issuer)?;
        let der = cert.der().to_vec();
        Ok((cert.pem(), key.serialize_pem(), der))
    }
}

fn peer_params(name: &str) -> TestResult<CertificateParams> {
    let mut params = CertificateParams::new(vec!["localhost".into()])?;
    params.distinguished_name.push(DnType::CommonName, name);
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth, ExtendedKeyUsagePurpose::ServerAuth];
    Ok(params)
}

fn user_params(cluster: &str, app: Option<&str>, route_cluster: Option<&str>) -> TestResult<CertificateParams> {
    let mut params = CertificateParams::default();
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    params.distinguished_name.push(DnType::CommonName, "alice");
    params.distinguished_name.push(DnType::CustomDnType(vec![2, 5, 4, 9]), cluster);
    if let Some(app) = app {
        let route_cluster = route_cluster.map_or(cluster, |value| value);
        let route = pw_identity::RouteToApp { name: app.into(), session_id: "test-session".into(), target_port: 443, cluster: route_cluster.into() };
        let oid = pw_identity::OID_ROUTE_TO_APP.split('.').map(str::parse).collect::<Result<Vec<u64>, _>>()?;
        params.custom_extensions.push(CustomExtension::from_oid_content(&oid, serde_json::to_vec(&route)?));
    }
    Ok(params)
}

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    dir: PathBuf,
    listener: TcpListener,
    user_ca: Authority,
    other_user_ca: Authority,
    a: ReplicaPeers,
    b: ReplicaPeers,
    user_roots: Vec<String>,
}

impl Fixture {
    async fn new(client_peer_ca: bool, wrong_peer_pin: bool) -> TestResult<Self> {
        let dir = std::env::temp_dir().join(format!("pathwarden-replica-{}-{}", std::process::id(), NEXT_DIR.fetch_add(1, Ordering::Relaxed)));
        std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let peer_ca = Authority::new("replica-peer-ca")?;
        let other_ca = Authority::new("unlisted-peer-ca")?;
        let user_ca = Authority::new("user-ca")?;
        let other_user_ca = Authority::new("unlisted-user-ca")?;
        let (a_pem, a_key, a_der) = if client_peer_ca { &other_ca } else { &peer_ca }.sign(peer_params("replica-a")?)?;
        let (b_pem, b_key, b_der) = peer_ca.sign(peer_params("replica-b")?)?;
        let a_listener = TcpListener::bind("127.0.0.1:0").await?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let a_addr = a_listener.local_addr()?;
        let b_addr = listener.local_addr()?;
        let peer_ca_pem = peer_ca.cert.pem();
        let a_paths = write_identity(&dir, "a", &a_pem, &a_key, &peer_ca_pem)?;
        let b_paths = write_identity(&dir, "b", &b_pem, &b_key, &peer_ca_pem)?;
        let a_config = write_config(&dir, "a", a_addr, &a_paths, "b", b_addr, &b_der)?;
        let b_config = write_config(&dir, "b", b_addr, &b_paths, "a", a_addr,
            if wrong_peer_pin { &[0; 32] } else { &a_der })?;
        let a = ReplicaPeers::from_file(&a_config)?;
        let b = ReplicaPeers::from_file(&b_config)?;
        let user_roots = vec![user_ca.cert.pem()];
        Ok(Self { dir, listener, user_ca, other_user_ca, a, b, user_roots })
    }

    fn user(&self, ca: &Authority, cluster: &str, app: Option<&str>, route_cluster: Option<&str>) -> TestResult<Vec<u8>> {
        Ok(ca.sign(user_params(cluster, app, route_cluster)?)?.2)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.dir); }
}

fn write_identity(dir: &Path, id: &str, cert: &str, key: &str, ca: &str) -> TestResult<(PathBuf, PathBuf, PathBuf)> {
    let cert_path = dir.join(format!("{id}.crt"));
    let key_path = dir.join(format!("{id}.key"));
    let ca_path = dir.join(format!("{id}.ca"));
    std::fs::write(&cert_path, cert)?;
    std::fs::write(&key_path, key)?;
    std::fs::write(&ca_path, ca)?;
    Ok((cert_path, key_path, ca_path))
}

fn write_config(
    dir: &Path, id: &str, listen: std::net::SocketAddr, paths: &(PathBuf, PathBuf, PathBuf),
    remote: &str, address: std::net::SocketAddr, pin_der: &[u8],
) -> TestResult<PathBuf> {
    let path = dir.join(format!("{id}.json"));
    let value = serde_json::json!({
        "replica_id": id,
        "listen_addr": listen,
        "cert_pem": paths.0,
        "key_pem": paths.1,
        "ca_pem": paths.2,
        "peers": { remote: { "address": format!("localhost:{}", address.port()), "server_name": "localhost", "leaf_sha256": hex::encode(ring::digest::digest(&ring::digest::SHA256, pin_der).as_ref()) } }
    });
    std::fs::write(&path, serde_json::to_vec(&value)?)?;
    Ok(path)
}

async fn handoff(fixture: &Fixture, credential: Vec<u8>) -> TestResult<pw_errs::Result<()>> {
    let accept = async {
        let (tcp, _) = fixture.listener.accept().await?;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(fixture.b.accept(tcp, &fixture.user_roots).await.map(|_| ()))
    };
    let open = fixture.a.open(fixture.a.remote_id(), "payments", &credential);
    let (_, accepted) = tokio::time::timeout(std::time::Duration::from_secs(8), async {
        tokio::join!(open, accept)
    }).await?;
    accepted
}

#[tokio::test]
async fn rejects_wrong_peer_pin_and_unlisted_peer_ca() -> TestResult {
    let fixture = Fixture::new(false, true).await?;
    let credential = fixture.user(&fixture.user_ca, "leaf", Some("payments"), None)?;
    let result = handoff(&fixture, credential).await?;
    assert!(result.is_err());

    let unlisted = Fixture::new(true, false).await?;
    let result = handoff(&unlisted, unlisted.user(&unlisted.user_ca, "leaf", Some("payments"), None)?).await?;
    assert!(result.is_err());
    Ok(())
}

#[tokio::test]
async fn rejects_forwarded_credentials_outside_user_ca_scope() -> TestResult {
    let fixture = Fixture::new(false, false).await?;
    handoff(&fixture, fixture.user(&fixture.user_ca, "leaf", Some("payments"), None)?).await??;
    for (cluster, app, ca) in [("leaf", None, &fixture.user_ca), ("other", Some("payments"), &fixture.user_ca), ("leaf", Some("payments"), &fixture.other_user_ca)] {
        let credential = fixture.user(ca, cluster, app, (cluster == "other").then_some("leaf"))?;
        let result = handoff(&fixture, credential).await?;
        assert!(result.is_err(), "accepted invalid forwarded credential");
    }
    Ok(())
}
