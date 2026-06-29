//! `pathward` — end-user CLI for pathwarden (Requirement 22.3).
//!
//! `login` obtains a short-lived client certificate (here via a join token; the production CLI also
//! supports `--browser` SSO) and writes it under `~/.pathward/keys/<cluster>/`. `whoami` prints the
//! identity decoded from that certificate. `app` exercises the app-JWT issuance path using the
//! stored certificate.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use base64::Engine;
use clap::{Parser, Subcommand};
use pw_errs::{Error, Result};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(name = "pathward", about = "pathwarden end-user CLI")]
struct Cli {
    /// Auth service address (host:port).
    #[arg(long, default_value = "127.0.0.1:3025")]
    auth_addr: String,
    /// Cluster name (selects the key directory).
    #[arg(long, default_value = "pathwarden")]
    cluster: String,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Obtain a certificate with a join token and store it locally.
    Login {
        #[arg(long, default_value = "")]
        token: String,
        #[arg(long, default_value = "cli")]
        node_name: String,
        /// Use the browser SSO login flow (poll a login token) instead of a join token.
        #[arg(long, default_value_t = false)]
        browser: bool,
    },
    /// Print the identity from the stored certificate.
    Whoami,
    /// Request an application JWT using the stored certificate.
    App {
        #[arg(long)]
        name: String,
    },
    /// Obtain an SSH certificate for `user@node` and store it for use with `ssh -i`.
    Ssh {
        #[arg(value_name = "USER@NODE")]
        target: String,
    },
    /// Obtain a short-lived TLS client certificate for Kubernetes access.
    Kube,
    /// Obtain a certificate to access a resource in a trusted leaf cluster (cross-cluster).
    Cluster {
        /// Target leaf cluster name.
        #[arg(long)]
        cluster: String,
        /// Optional target app on the leaf.
        #[arg(long)]
        app: Option<String>,
    },
    /// Manage ephemeral Pathways (create/list/get/delete).
    Pathway {
        #[command(subcommand)]
        action: PathwayAction,
    },
}

#[derive(Subcommand)]
enum PathwayAction {
    /// Create a Pathway and wait until it is Ready.
    Create {
        #[arg(long, default_value = "mock")]
        backend: String,
        /// OCI image reference (used for OCI-image backends like the mock/Kata).
        #[arg(long, default_value = "demo")]
        image: String,
        #[arg(long, default_value_t = 1)]
        vcpus: u32,
        #[arg(long, default_value_t = 256)]
        mem_mib: u32,
        #[arg(long, default_value_t = 512)]
        disk_mib: u32,
        /// Network mode: in_memory | tap | vsock | user_mode.
        #[arg(long, default_value = "in_memory")]
        network: String,
        /// Egress mode: unrestricted | restricted.
        #[arg(long, default_value = "unrestricted")]
        egress: String,
        #[arg(long, default_value_t = 600)]
        ttl_secs: u64,
    },
    /// List your Pathways.
    List,
    /// Show one Pathway.
    Get { id: String },
    /// Delete a Pathway.
    Delete { id: String },
    /// Print how to SSH into a Pathway.
    Ssh { id: String },
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(msg) => {
            println!("{msg}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<String> {
    let cli = Cli::parse();
    let base = format!("http://{}/auth/v1", cli.auth_addr);
    let keys_dir = keys_dir(&cli.cluster)?;
    let client = reqwest::Client::new();

    match cli.command {
        Command::Login {
            token,
            node_name,
            browser,
        } => {
            if browser {
                return browser_login(&client, &base, &keys_dir).await;
            }
            let resp = client
                .post(format!("{base}/join"))
                .json(&serde_json::json!({"token": token, "node_name": node_name}))
                .send()
                .await
                .map_err(|e| Error::unavailable(format!("join request: {e}")))?;
            if !resp.status().is_success() {
                let status = resp.status();
                let body = resp.text().await.unwrap_or_default();
                return Err(Error::access_denied(format!("login failed ({status}): {body}")));
            }
            let body: serde_json::Value = resp
                .json()
                .await
                .map_err(|e| Error::internal(format!("decode join: {e}")))?;
            let cert = field(&body, "cert_pem")?;
            let key = field(&body, "key_pem")?;
            let ca = field(&body, "ca_cert_pem")?;
            std::fs::create_dir_all(&keys_dir)
                .map_err(|e| Error::internal(format!("create keys dir: {e}")))?;
            write_file(&keys_dir.join("tls-cert.pem"), &cert, 0o644)?;
            write_file(&keys_dir.join("tls-key.pem"), &key, 0o600)?;
            write_file(&keys_dir.join("tls-ca-cert.pem"), &ca, 0o644)?;
            Ok(format!("logged in; credentials written to {}", keys_dir.display()))
        }
        Command::Whoami => {
            let pem = read_cert(&keys_dir)?;
            let der = pw_ca::pem_to_der(&pem)?;
            let id = pw_identity::parse_cert_der(&der)?;
            Ok(format!(
                "user: {}\nroles: {}\ncluster: {}",
                id.identity.username,
                id.identity.roles.join(", "),
                id.cluster
            ))
        }
        Command::App { name } => {
            let bearer = bearer(&keys_dir)?;
            let resp = client
                .post(format!("{base}/issue/jwt/app"))
                .header("authorization", &bearer)
                .json(&serde_json::json!({"app_name": name}))
                .send()
                .await
                .map_err(|e| Error::unavailable(format!("app jwt request: {e}")))?;
            if !resp.status().is_success() {
                let status = resp.status();
                let body = resp.text().await.unwrap_or_default();
                return Err(Error::access_denied(format!("app jwt failed ({status}): {body}")));
            }
            let body: serde_json::Value = resp
                .json()
                .await
                .map_err(|e| Error::internal(format!("decode jwt: {e}")))?;
            let token = field(&body, "token")?;
            Ok(format!("app token for {name}:\n{token}"))
        }
        Command::Ssh { target } => {
            let (login, node) = target
                .split_once('@')
                .ok_or_else(|| Error::bad_parameter("target must be user@node"))?;
            let bearer = bearer(&keys_dir)?;
            let resp = client
                .post(format!("{base}/issue/ssh"))
                .header("authorization", &bearer)
                .json(&serde_json::json!({"principals": [login]}))
                .send()
                .await
                .map_err(|e| Error::unavailable(format!("ssh cert request: {e}")))?;
            if !resp.status().is_success() {
                let status = resp.status();
                return Err(Error::access_denied(format!(
                    "ssh cert failed ({status}): {}",
                    resp.text().await.unwrap_or_default()
                )));
            }
            let body: serde_json::Value = resp
                .json()
                .await
                .map_err(|e| Error::internal(format!("decode ssh: {e}")))?;
            let cert = field(&body, "cert")?;
            let key = field(&body, "key")?;
            let cert_path = keys_dir.join("ssh-cert");
            let key_path = keys_dir.join("ssh-key");
            std::fs::create_dir_all(&keys_dir)
                .map_err(|e| Error::internal(format!("create keys dir: {e}")))?;
            write_file(&cert_path, &cert, 0o644)?;
            write_file(&key_path, &key, 0o600)?;
            Ok(format!(
                "ssh certificate written. Connect with:\n  ssh -i {} -o CertificateFile={} {login}@{node}",
                key_path.display(),
                cert_path.display()
            ))
        }
        Command::Kube => {
            let bearer = bearer(&keys_dir)?;
            let resp = client
                .post(format!("{base}/issue/tls"))
                .header("authorization", &bearer)
                .json(&serde_json::json!({}))
                .send()
                .await
                .map_err(|e| Error::unavailable(format!("kube cert request: {e}")))?;
            if !resp.status().is_success() {
                let status = resp.status();
                return Err(Error::access_denied(format!(
                    "kube cert failed ({status}): {}",
                    resp.text().await.unwrap_or_default()
                )));
            }
            let body: serde_json::Value = resp
                .json()
                .await
                .map_err(|e| Error::internal(format!("decode kube: {e}")))?;
            let cert = field(&body, "cert_pem")?;
            let key = field(&body, "key_pem")?;
            write_file(&keys_dir.join("kube-cert.pem"), &cert, 0o644)?;
            write_file(&keys_dir.join("kube-key.pem"), &key, 0o600)?;
            Ok(format!(
                "kube client certificate written to {}",
                keys_dir.display()
            ))
        }
        Command::Cluster { cluster, app } => {
            let bearer = bearer(&keys_dir)?;
            let mut body = serde_json::json!({ "cluster": cluster });
            if let Some(a) = &app {
                body["app"] = serde_json::json!(a);
            }
            let resp = client
                .post(format!("{base}/issue/tls/cluster"))
                .header("authorization", &bearer)
                .json(&body)
                .send()
                .await
                .map_err(|e| Error::unavailable(format!("cluster cert request: {e}")))?;
            if !resp.status().is_success() {
                let status = resp.status();
                let text = resp.text().await.unwrap_or_default();
                // 403 means the root denies routing to this cluster (unknown or not permitted).
                // "Offline" is reported at connection time by the proxy, not here.
                return Err(Error::access_denied(format!(
                    "cross-cluster cert failed ({status}): {text}"
                )));
            }
            let b: serde_json::Value = resp
                .json()
                .await
                .map_err(|e| Error::internal(format!("decode cluster cert: {e}")))?;
            let cert = field(&b, "cert_pem")?;
            let key = field(&b, "key_pem")?;
            write_file(&keys_dir.join(format!("cluster-{cluster}-cert.pem")), &cert, 0o644)?;
            write_file(&keys_dir.join(format!("cluster-{cluster}-key.pem")), &key, 0o600)?;
            Ok(format!(
                "cross-cluster certificate for {cluster} written to {}",
                keys_dir.display()
            ))
        }
        Command::Pathway { action } => pathway_command(&client, &base, &keys_dir, action).await,
    }
}

async fn pathway_command(
    client: &reqwest::Client,
    base: &str,
    keys_dir: &std::path::Path,
    action: PathwayAction,
) -> Result<String> {
    let bearer = bearer(keys_dir)?;
    match action {
        PathwayAction::Create {
            backend,
            image,
            vcpus,
            mem_mib,
            disk_mib,
            network,
            egress,
            ttl_secs,
        } => {
            let body = serde_json::json!({
                "spec": {
                    "backend": backend,
                    "image": {"oci": image},
                    "vcpus": vcpus,
                    "mem_mib": mem_mib,
                    "disk_mib": disk_mib,
                    "network": network,
                    "egress": {"mode": egress, "allowed": []},
                    "ttl_secs": ttl_secs
                },
                "roles": []
            });
            let pw = pathway_request(client, reqwest::Method::POST, &format!("{base}/pathways"), &bearer, Some(body)).await?;
            Ok(format!(
                "pathway {} is {} on backend {}",
                field(&pw, "id")?,
                field(&pw, "status")?,
                field(&pw, "backend")?
            ))
        }
        PathwayAction::List => {
            let list = pathway_request(client, reqwest::Method::GET, &format!("{base}/pathways"), &bearer, None).await?;
            let arr = list.as_array().cloned().unwrap_or_default();
            if arr.is_empty() {
                return Ok("no pathways".to_string());
            }
            let mut out = String::new();
            for p in arr {
                out.push_str(&format!(
                    "{}  {}  {}\n",
                    field(&p, "id").unwrap_or_default(),
                    field(&p, "status").unwrap_or_default(),
                    field(&p, "backend").unwrap_or_default()
                ));
            }
            Ok(out.trim_end().to_string())
        }
        PathwayAction::Get { id } => {
            let pw = pathway_request(client, reqwest::Method::GET, &format!("{base}/pathways/{id}"), &bearer, None).await?;
            Ok(serde_json::to_string_pretty(&pw).unwrap_or_else(|_| pw.to_string()))
        }
        PathwayAction::Delete { id } => {
            let _ = pathway_request(client, reqwest::Method::DELETE, &format!("{base}/pathways/{id}"), &bearer, None).await?;
            Ok(format!("deleted pathway {id}"))
        }
        PathwayAction::Ssh { id } => Ok(format!(
            "To reach pathway {id}, connect through the proxy on ALPN pathward-proxy-ssh presenting a \
             certificate routed to `pathway/{id}` (issued by your operator). The in-VM agent serves \
             the SSH session over that tunnel."
        )),
    }
}

/// Send an authenticated Pathways API request, returning the JSON body (or `null` for empty 2xx).
async fn pathway_request(
    client: &reqwest::Client,
    method: reqwest::Method,
    url: &str,
    bearer: &str,
    body: Option<serde_json::Value>,
) -> Result<serde_json::Value> {
    let mut req = client.request(method, url).header("authorization", bearer);
    if let Some(b) = body {
        req = req.json(&b);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| Error::unavailable(format!("pathway request: {e}")))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        return Err(Error::access_denied(format!("pathway request failed ({status}): {text}")));
    }
    let text = resp
        .text()
        .await
        .map_err(|e| Error::internal(format!("read pathway response: {e}")))?;
    if text.trim().is_empty() {
        return Ok(serde_json::Value::Null);
    }
    serde_json::from_str(&text).map_err(|e| Error::internal(format!("decode pathway response: {e}")))
}

/// Browser login: create a login token, point the user at the web login page, then poll until the
/// proxy fulfills it with a certificate (Requirement 17).
async fn browser_login(
    client: &reqwest::Client,
    base: &str,
    keys_dir: &std::path::Path,
) -> Result<String> {
    let created: serde_json::Value = client
        .post(format!("{base}/login_tokens"))
        .send()
        .await
        .map_err(|e| Error::unavailable(format!("create login token: {e}")))?
        .json()
        .await
        .map_err(|e| Error::internal(format!("decode login token: {e}")))?;
    let token_id = field(&created, "token_id")?;
    println!("Open this URL in your browser to sign in:\n  https://<proxy>/web/login?login_token={token_id}");

    // Poll every 2s for up to 5 minutes.
    for _ in 0..150 {
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        let resp = client
            .get(format!("{base}/login_tokens/{token_id}"))
            .send()
            .await
            .map_err(|e| Error::unavailable(format!("poll login token: {e}")))?;
        if resp.status().as_u16() == 404 {
            return Err(Error::not_found("login token expired"));
        }
        let token: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| Error::internal(format!("decode poll: {e}")))?;
        if token.get("status").and_then(|s| s.as_str()) == Some("fulfilled") {
            std::fs::create_dir_all(keys_dir)
                .map_err(|e| Error::internal(format!("create keys dir: {e}")))?;
            write_file(&keys_dir.join("tls-cert.pem"), &field(&token, "cert_pem")?, 0o644)?;
            write_file(&keys_dir.join("tls-key.pem"), &field(&token, "key_pem")?, 0o600)?;
            write_file(&keys_dir.join("tls-ca-cert.pem"), &field(&token, "ca_cert_pem")?, 0o644)?;
            return Ok(format!("logged in; credentials written to {}", keys_dir.display()));
        }
    }
    Err(Error::unavailable("browser login timed out"))
}

fn field(v: &serde_json::Value, key: &str) -> Result<String> {
    v.get(key)
        .and_then(|x| x.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| Error::internal(format!("missing field: {key}")))
}

fn keys_dir(cluster: &str) -> Result<PathBuf> {
    let home = std::env::var("HOME").map_err(|_| Error::internal("HOME not set"))?;
    Ok(PathBuf::from(home)
        .join(".pathward")
        .join("keys")
        .join(cluster))
}

fn read_cert(keys_dir: &std::path::Path) -> Result<String> {
    let path = keys_dir.join("tls-cert.pem");
    std::fs::read_to_string(&path)
        .map_err(|e| Error::not_found(format!("read {} (run `login` first): {e}", path.display())))
}

fn bearer(keys_dir: &std::path::Path) -> Result<String> {
    let pem = read_cert(keys_dir)?;
    let der = pw_ca::pem_to_der(&pem)?;
    Ok(format!(
        "Bearer {}",
        base64::engine::general_purpose::STANDARD.encode(der)
    ))
}

fn write_file(path: &std::path::Path, content: &str, _mode: u32) -> Result<()> {
    std::fs::write(path, content).map_err(|e| Error::internal(format!("write {}: {e}", path.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(_mode))
            .map_err(|e| Error::internal(format!("chmod {}: {e}", path.display())))?;
    }
    Ok(())
}
