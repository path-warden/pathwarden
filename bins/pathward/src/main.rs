//! `pathward` — end-user CLI for pathwarden (Requirement 22.3).
//!
//! `login` obtains a short-lived client certificate (here via a join token; the production CLI also
//! supports `--browser` SSO) and writes it under `~/.pathward/keys/<cluster>/`. `whoami` prints the
//! identity decoded from that certificate. `app` exercises the app-JWT issuance path using the
//! stored certificate.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use http::Method;
use pw_authclient::Client;
use pw_errs::{Error, Result};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(name = "pathward", about = "pathwarden end-user CLI")]
struct Cli {
    /// Proxy address (host:port) — the mTLS ingress the CLI reaches the cluster through.
    #[arg(long, default_value = "127.0.0.1:443", env = "PATHWARD_PROXY_ADDR")]
    proxy_addr: String,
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
    let keys_dir = keys_dir(&cli.cluster)?;

    match cli.command {
        Command::Login {
            token,
            node_name,
            browser,
        } => {
            // Login has no client cert yet: use a bootstrap (TOFU) client. The join response carries
            // the CA the subsequent commands pin.
            let client = boot_client(&cli.proxy_addr)?;
            if browser {
                return browser_login(&client, &keys_dir).await;
            }
            let body = authed_json(
                &client,
                Method::POST,
                "/auth/v1/join",
                Some(serde_json::json!({"token": token, "node_name": node_name})),
            )
            .await?;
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
            let client = user_client(&cli.proxy_addr, &keys_dir)?;
            let body = authed_json(
                &client,
                Method::POST,
                "/auth/v1/issue/jwt/app",
                Some(serde_json::json!({"app_name": name})),
            )
            .await?;
            Ok(format!("app token for {name}:\n{}", field(&body, "token")?))
        }
        Command::Ssh { target } => {
            let (login, node) = target
                .split_once('@')
                .ok_or_else(|| Error::bad_parameter("target must be user@node"))?;
            let client = user_client(&cli.proxy_addr, &keys_dir)?;
            let body = authed_json(
                &client,
                Method::POST,
                "/auth/v1/issue/ssh",
                Some(serde_json::json!({"principals": [login]})),
            )
            .await?;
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
            let client = user_client(&cli.proxy_addr, &keys_dir)?;
            let body = authed_json(
                &client,
                Method::POST,
                "/kube/v1/kubeconfig",
                Some(serde_json::json!({})),
            )
            .await?;
            let kubeconfig = field(&body, "kubeconfig")?;
            let path = keys_dir.join("kubeconfig");
            std::fs::create_dir_all(&keys_dir)
                .map_err(|e| Error::internal(format!("create keys dir: {e}")))?;
            write_file(&path, &kubeconfig, 0o600)?;
            Ok(format!(
                "kubeconfig written to {p}\n  use it with:  export KUBECONFIG={p}",
                p = path.display()
            ))
        }
        Command::Cluster { cluster, app } => {
            let client = user_client(&cli.proxy_addr, &keys_dir)?;
            let mut body = serde_json::json!({ "cluster": cluster });
            if let Some(a) = &app {
                body["app"] = serde_json::json!(a);
            }
            let b = authed_json(&client, Method::POST, "/auth/v1/issue/tls/cluster", Some(body)).await?;
            let cert = field(&b, "cert_pem")?;
            let key = field(&b, "key_pem")?;
            write_file(&keys_dir.join(format!("cluster-{cluster}-cert.pem")), &cert, 0o644)?;
            write_file(&keys_dir.join(format!("cluster-{cluster}-key.pem")), &key, 0o600)?;
            Ok(format!(
                "cross-cluster certificate for {cluster} written to {}",
                keys_dir.display()
            ))
        }
        Command::Pathway { action } => {
            let client = user_client(&cli.proxy_addr, &keys_dir)?;
            pathway_command(&client, action).await
        }
    }
}

async fn pathway_command(client: &Client, action: PathwayAction) -> Result<String> {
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
            let pw = authed_json(client, Method::POST, "/auth/v1/pathways", Some(body)).await?;
            Ok(format!(
                "pathway {} is {} on backend {}",
                field(&pw, "id")?,
                field(&pw, "status")?,
                field(&pw, "backend")?
            ))
        }
        PathwayAction::List => {
            let list = authed_json(client, Method::GET, "/auth/v1/pathways", None).await?;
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
            let pw = authed_json(client, Method::GET, &format!("/auth/v1/pathways/{id}"), None).await?;
            Ok(serde_json::to_string_pretty(&pw).unwrap_or_else(|_| pw.to_string()))
        }
        PathwayAction::Delete { id } => {
            authed_json(client, Method::DELETE, &format!("/auth/v1/pathways/{id}"), None).await?;
            Ok(format!("deleted pathway {id}"))
        }
        PathwayAction::Ssh { id } => Ok(format!(
            "To reach pathway {id}, connect through the proxy on ALPN pathward-proxy-ssh presenting a \
             certificate routed to `pathway/{id}` (issued by your operator). The in-VM agent serves \
             the SSH session over that tunnel."
        )),
    }
}

/// Bootstrap (TOFU) client with no client cert, for the token-based login/join flow.
fn boot_client(proxy_addr: &str) -> Result<Client> {
    Client::new(proxy_addr, None, None)
}

/// mTLS client presenting the stored user certificate for authenticated commands.
fn user_client(proxy_addr: &str, keys_dir: &std::path::Path) -> Result<Client> {
    let read = |name: &str| {
        std::fs::read_to_string(keys_dir.join(name))
            .map_err(|e| Error::not_found(format!("read {name} (run `login` first): {e}")))
    };
    let cert = read("tls-cert.pem")?;
    let key = read("tls-key.pem")?;
    let ca = read("tls-ca-cert.pem")?;
    Client::with_identity(proxy_addr, &cert, &key, ca.as_bytes())
}

/// Perform a request over the client, returning the JSON body (or `Null` for an empty 2xx) and
/// mapping non-2xx statuses to errors.
async fn authed_json(
    client: &Client,
    method: Method,
    path: &str,
    body: Option<serde_json::Value>,
) -> Result<serde_json::Value> {
    let bytes = match &body {
        Some(v) => {
            serde_json::to_vec(v).map_err(|e| Error::internal(format!("encode body: {e}")))?
        }
        None => Vec::new(),
    };
    let headers: &[(&str, &str)] = if body.is_some() {
        &[("content-type", "application/json")]
    } else {
        &[]
    };
    let out = client
        .do_with_headers(method, path, &bytes, headers)
        .await?
        .into_result()?;
    if out.is_empty() {
        return Ok(serde_json::Value::Null);
    }
    serde_json::from_slice(&out).map_err(|e| Error::internal(format!("decode response: {e}")))
}

/// Browser login: create a login token, point the user at the web login page, then poll until the
/// proxy fulfills it with a certificate (Requirement 17).
async fn browser_login(client: &Client, keys_dir: &std::path::Path) -> Result<String> {
    let created = authed_json(client, Method::POST, "/auth/v1/login_tokens", None).await?;
    let token_id = field(&created, "token_id")?;
    println!("Open this URL in your browser to sign in:\n  https://<proxy>/web/login?login_token={token_id}");

    // Poll every 2s for up to 5 minutes.
    for _ in 0..150 {
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        match authed_json(
            client,
            Method::GET,
            &format!("/auth/v1/login_tokens/{token_id}"),
            None,
        )
        .await
        {
            Ok(token) => {
                if token.get("status").and_then(|s| s.as_str()) == Some("fulfilled") {
                    std::fs::create_dir_all(keys_dir)
                        .map_err(|e| Error::internal(format!("create keys dir: {e}")))?;
                    write_file(&keys_dir.join("tls-cert.pem"), &field(&token, "cert_pem")?, 0o644)?;
                    write_file(&keys_dir.join("tls-key.pem"), &field(&token, "key_pem")?, 0o600)?;
                    write_file(&keys_dir.join("tls-ca-cert.pem"), &field(&token, "ca_cert_pem")?, 0o644)?;
                    return Ok(format!("logged in; credentials written to {}", keys_dir.display()));
                }
            }
            Err(Error::NotFound(_)) => return Err(Error::not_found("login token expired")),
            Err(e) => return Err(e),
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
