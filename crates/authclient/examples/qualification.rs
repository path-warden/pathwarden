use pw_authclient::{Client, ClientTimeouts, TrustEnrollment};
use std::{path::PathBuf, time::Duration};
use std::os::unix::fs::OpenOptionsExt;
use std::io::Write;

type Result<T = (), E = Box<dyn std::error::Error + Send + Sync>> = std::result::Result<T, E>;

#[tokio::main]
async fn main() -> Result {
    let mut args = std::env::args().skip(1);
    let root = PathBuf::from(args.next().ok_or("qualification root required")?);
    let action = args.next().ok_or("create/get/delete action required")?;
    let operation = args.next().ok_or("stable operation or pathway ID required")?;
    let address = std::env::var("PATHWARD_QUALIFICATION_ADDRESS")?;
    let cluster = std::env::var("PATHWARD_QUALIFICATION_CLUSTER")?;
    let server_name = std::env::var("PATHWARD_QUALIFICATION_SERVER_NAME")?;
    let keys = PathBuf::from(std::env::var_os("PATHWARD_QUALIFICATION_KEYS")
        .ok_or("qualification credential directory required")?);
    let (cert_file, key_file, trust_file) =
        (keys.join("tls-cert.pem"), keys.join("tls-key.pem"), keys.join("trust.json"));
    let cert = std::fs::read_to_string(cert_file)?;
    let key = std::fs::read_to_string(key_file)?;
    let mut trust: TrustEnrollment = serde_json::from_slice(&std::fs::read(trust_file)?)?;
    let recovery = trust.recovery_client(&address, &cluster)?.with_server_name(&server_name)?;
    let view = recovery.trust_view(pw_ca::CaType::Tls).await?;
    trust.install_view(view.clone())?;
    recovery.acknowledge(&view).await?;
    let certs = rustls_pemfile::certs(&mut cert.as_bytes()).collect::<std::result::Result<Vec<_>, _>>()?;
    let private_key = rustls_pemfile::private_key(&mut key.as_bytes())?.ok_or("missing private key")?;
    let client = Client::new_with_timeouts(
        &address, Some((certs, private_key)), view.public_keys().concat().as_bytes(),
        ClientTimeouts { connect: Duration::from_secs(5), tls_handshake: Duration::from_secs(5), request: Duration::from_secs(80) },
    )?.with_server_name(&server_name)?;
    client.set_trust(view)?;
    if action == "access" {
        let ttl_secs = match std::env::var("PATHWARD_QUALIFICATION_ACCESS_TTL_SECS") {
            Ok(value) => value.parse::<u64>()?,
            Err(std::env::VarError::NotPresent) => 120,
            Err(error) => return Err(error.into()),
        };
        use std::os::unix::fs::DirBuilderExt;
        let headers = [("content-type", "application/json"), ("idempotency-key", operation.as_str())];
        let app_body = serde_json::to_vec(&serde_json::json!({
            "app_name":format!("pathway/{operation}"),"session_id":operation,"target_port":0,"ttl_secs":ttl_secs
        }))?;
        let app = client.do_with_headers(http::Method::POST, "/auth/v1/issue/tls/app", &app_body, &headers).await?.into_result()?;
        let app: serde_json::Value = serde_json::from_slice(&app)?;
        let login = std::env::var("PATHWARD_QUALIFICATION_LOGIN")?;
        let ssh_body = serde_json::to_vec(&serde_json::json!({"principals":[login],"ttl_secs":ttl_secs}))?;
        let ssh = client.do_with_headers(http::Method::POST, "/auth/v1/issue/ssh", &ssh_body, &headers).await?.into_result()?;
        let ssh: serde_json::Value = serde_json::from_slice(&ssh)?;
        let trust: TrustEnrollment = serde_json::from_value(app["trust"].clone())?;
        let view = trust.live_view(&cluster, std::time::SystemTime::now())?;
        view.check(std::time::SystemTime::now() + Duration::from_secs(30))?;
        let roots = view.public_keys().concat();
        let dir = root.join(format!("access-{operation}"));
        std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
        for (name, bytes) in [
            ("tls-cert.pem", app["cert_pem"].as_str().ok_or("missing access certificate")?),
            ("tls-key.pem", app["key_pem"].as_str().ok_or("missing access key")?),
            ("ssh-key", ssh["key"].as_str().ok_or("missing SSH key")?),
            ("ssh-key-cert.pub", ssh["cert"].as_str().ok_or("missing SSH certificate")?),
            ("ca.pem", roots.as_str()),
        ] {
            let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(dir.join(name))?;
            file.write_all(bytes.as_bytes())?;
            file.sync_all()?;
        }
        println!("Authenticated owner-access credentials staged privately: {}", dir.display());
        return Ok(());
    }
    if action == "release" {
        let release: pw_audit::ReleaseRef = serde_json::from_slice(&std::fs::read(root.join("release.json"))?)?;
        client.check_audit_release(&release).await?;
        println!("PASS authenticated validation of actual durable provisioning release");
        return Ok(());
    }
    let (method, path, body) = match action.as_str() {
        "create" => {
            let profile_path = std::env::var_os("PATHWARD_QUALIFICATION_PROFILE").ok_or("qualification profile path required")?;
            let profile: serde_json::Value = serde_json::from_slice(&std::fs::read(profile_path)?)?;
            let kernel = profile["kernel_digest"].as_str().ok_or("missing kernel digest")?;
            let rootfs = profile["rootfs_digest"].as_str().ok_or("missing rootfs digest")?;
            let egress = match std::env::var_os("PATHWARD_QUALIFICATION_EGRESS") {
                Some(path) => serde_json::from_slice::<serde_json::Value>(&std::fs::read(path)?)?,
                None => serde_json::json!({"mode":"restricted","allowed":[]}),
            };
            let body = serde_json::json!({"spec": {
                "backend":"remote", "image":{"kernel_rootfs":{"kernel":format!("sha256:{kernel}"),"rootfs":format!("sha256:{rootfs}")}},
                "vcpus":1,"mem_mib":512,"disk_mib":1024,"network":"tap",
                "egress":egress,"labels":profile["host_labels"],"ttl_secs":600,"identity":null
            },"roles":["pathway-user"]});
            (http::Method::POST, "/auth/v1/pathways".to_owned(), serde_json::to_vec(&body)?)
        }
        "get" => (http::Method::GET, format!("/auth/v1/pathways/{operation}"), Vec::new()),
        "delete" => (http::Method::DELETE, format!("/auth/v1/pathways/{operation}"), Vec::new()),
        "ssh" => (http::Method::POST, "/auth/v1/issue/ssh".to_owned(),
            serde_json::to_vec(&serde_json::json!({
                "principals":[std::env::var("PATHWARD_QUALIFICATION_LOGIN")?],"ttl_secs":60
            }))?),
        _ => return Err("unknown action".into()),
    };
    let response = client.do_with_headers(method, &path, &body, &[("content-type", "application/json"), ("idempotency-key", &operation)]).await?;
    let body = response.into_result()?;
    let output = root.join(format!("{action}-{operation}.json"));
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&output)?;
    file.write_all(&body)?;
    file.sync_all()?;
    println!("Authenticated {action} accepted; protected response: {}", output.display());
    Ok(())
}
