//! Disposable isolated-fixture operator bootstrap, mirroring the server's admin bootstrap seam.
use pw_ca::{CertAuthority, Encryptor, Issuer, TlsCertReq};
use std::{collections::BTreeMap, io::Write, os::unix::fs::{DirBuilderExt, OpenOptionsExt}, path::PathBuf, sync::Arc, time::Duration};
type Result<T, E = Box<dyn std::error::Error>> = std::result::Result<T, E>;
#[tokio::main]
async fn main() -> Result<()> {
    pw_tls::install_crypto_provider()?;
    let mut args = std::env::args().skip(1);
    let database = args.next().ok_or("isolated fixture database required")?;
    let output = PathBuf::from(args.next().ok_or("new private credential directory required")?);
    let cluster = args.next().ok_or("isolated fixture cluster required")?;
    let owner = args.next().ok_or("explicit isolated fixture owner required")?;
    let login = args.next().ok_or("explicit approved guest login required")?;
    // Private PostgreSQL drills pass the connection secret in the environment, never in argv.
    let (backend, role): (Arc<dyn pw_backend::Backend>, &str) = if database == "--wp7-private-pg" {
        (pw_backend_pg::PgBackend::connect(&std::env::var("PATHWARD_PG_URL")?).await?, "wp7-ssh")
    } else {
        (pw_backend_sqlite::SqliteBackend::open(&database).await?, "pathway-user")
    };
    let audit = Arc::new(pw_audit::BackendLog::new(backend.clone()));
    let ca = CertAuthority::load_or_init(&cluster, Arc::new(Encryptor::from_env_strict(false)?), backend.clone(), audit).await?;
    let pair = ca.issue_tls(TlsCertReq {
        username: owner.clone(), roles: vec![role.into()],
        traits: BTreeMap::from([("logins".into(), vec![login.clone()])]),
        cluster, ttl: Duration::from_secs(3600), renewable: false,
        bot_name: None, pinned_ip: None, route_to_app: None, route_to_database: None,
        route_to_cluster: None, bot_instance: None, host_binding: None, generation: None,
        mfa_verified: false, operation_id: uuid::Uuid::new_v4().to_string(),
        actor: "isolated-qualification-operator".into(), expires: None, checks: Vec::new(),
    }).await?;
    let trust = pw_authclient::TrustEnrollment::issue_for_certificate(&ca, &pair.cert_pem, &format!("recovery:{}", pair.release_ref.operation_id)).await?;
    std::fs::DirBuilder::new().mode(0o700).create(&output)?;
    let trust = serde_json::to_vec(&trust)?;
    for (name, bytes) in [("tls-cert.pem", pair.cert_pem.as_bytes()), ("tls-key.pem", pair.key_pem.as_bytes()), ("trust.json", trust.as_slice())] {
        let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(output.join(name))?;
        file.write_all(bytes)?; file.sync_all()?;
    }
    println!("Issued {owner} ownership and explicit {login}-login policy with only {role} role; operation {}", pair.release_ref.operation_id);
    Ok(())
}
