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
use pw_authclient::{Client, TrustEnrollment};
use pw_errs::{Error, Result};
use pw_join::{JoinCtx, JoinMethod, JoinTarget};
use ring::signature::KeyPair;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use tokio::process::Command as ProcessCommand;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::time::Instant;


#[derive(Parser)]
#[command(name = "pathward", about = "pathwarden end-user CLI")]
struct Cli {
    /// Proxy address (host:port) — the mTLS ingress the CLI reaches the cluster through.
    #[arg(long, default_value = "127.0.0.1:443", env = "PATHWARD_PROXY_ADDR")]
    proxy_addr: String,
    /// Cluster name (selects the key directory).
    #[arg(long, default_value = "pathwarden", env = "PATHWARD_CLUSTER")]
    cluster: String,
    #[command(subcommand)]
    command: Command,
    /// Reuse a prior issuance attempt after an ambiguous response.
    #[arg(long, global = true)]
    operation_id: Option<String>,
}

#[derive(Subcommand)]
enum Command {
    /// Obtain a certificate with a join token and store it locally.
    Login {
        #[arg(long, default_value = "")]
        token: String,
        #[arg(long, default_value = "cli")]
        node_name: String,
        /// Root CA PEM file used to verify the proxy before enrollment.
        #[arg(long, env = "PATHWARD_ROOT_CA")]
        ca: String,
        /// Use the browser SSO login flow (poll a login token) instead of a join token.
        #[arg(long, default_value_t = false)]
        browser: bool,
        /// Require this connector (or `local` recovery). Takes precedence over an identifier hint.
        #[arg(long, requires = "browser")]
        auth: Option<String>,
        /// Route the browser login using an email/domain identifier hint.
        #[arg(long, requires = "browser")]
        identifier: Option<String>,
        /// Registered HTTPS destination for a credential-free success redirect.
        #[arg(long, requires = "browser")]
        cli_return_uri: Option<String>,
    },
    /// Remove the local credential profile. This does not revoke already-issued credentials.
    Logout,
    /// Manage local credential profiles.
    Profile {
        #[command(subcommand)]
        action: ProfileAction,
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
    /// Run a finite-trust loopback Kubernetes proxy and write its kubeconfig.
    /// The default targets the co-located listener; --proxy selects a remote kube relay.
    Kube {
        /// Select a remote kube relay through the single proxy port.
        #[arg(long, default_value_t = false)]
        proxy: bool,
        /// Loopback address the local kube proxy listens on.
        #[arg(long, default_value = "127.0.0.1:8443")]
        listen: String,
        /// SNI to present to the proxy for the tunnel (must match its server cert; with `--proxy`).
        #[arg(long, default_value = "localhost")]
        proxy_sni: String,
    },
    /// Obtain a certificate to access a resource in a trusted leaf cluster (cross-cluster).
    Cluster {
        /// Target leaf cluster name.
        #[arg(long)]
        cluster: String,
        /// Exact target application on the leaf.
        #[arg(long)]
        app: String,
        /// Enrolled target port for a multi-port leaf application.
        #[arg(long, default_value_t = 0)]
        target_port: u16,
    },
    /// Internal stdio-only OpenSSH ProxyCommand helper.
    #[command(hide = true)]
    SshProxy,
    /// Manage ephemeral Pathways (create/list/get/delete).
    Pathway {
        #[command(subcommand)]
        action: PathwayAction,
    },
}

#[derive(Subcommand)]
enum ProfileAction {
    /// Remove certificates, keys, trust, and pending local operation state.
    Cleanup,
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
    Get {
        id: String,
        /// Require one-time native approval before reading this Pathway.
        #[arg(long)]
        headless: bool,
    },
    Delete { id: String },
    /// Open an interactive protected SSH session to the selected Pathway.
    Ssh {
        id: String,
        #[arg(long, default_value = "root")]
        login: String,
        /// Execute exactly one command instead of opening a shell.
        #[arg(long)]
        exec: Option<String>,
        /// Operator-issued routed TLS certificate (must route to pathway/<ID>).
        #[arg(long, env = "PATHWARD_PATHWAY_CERT")]
        route_cert: PathBuf,
        /// Private key corresponding to --route-cert.
        #[arg(long, env = "PATHWARD_PATHWAY_KEY")]
        route_key: PathBuf,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    if let Err(error) = pw_tls::install_crypto_provider() {
        eprintln!("error: {error}");
        return ExitCode::FAILURE;
    }
    match run().await {
        Ok(msg) => {
            if !msg.is_empty() {
                println!("{msg}");
            }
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
            ca,
            browser,
            auth,
            identifier,
            cli_return_uri,
        } => {
            let ca_pem = std::fs::read(&ca)
                .map_err(|e| Error::not_found(format!("read root CA {ca}: {e}")))?;
            let client = boot_client(&cli.proxy_addr, &ca_pem)?;
            if browser {
                return browser_login(
                    &client,
                    &keys_dir,
                    &cli.proxy_addr,
                    auth.as_deref(),
                    identifier.as_deref(),
                    cli_return_uri.as_deref(),
                )
                .await;
            }
            let ctx = JoinCtx {
                token,
                method: JoinMethod::Token,
                target: JoinTarget::Node(node_name),
            };
            ctx.validate()?;
            let join_id = pw_authclient::join_operation_id(&ctx.token, &ctx.target, ctx.method);
            let request = serde_json::to_value(ctx)
                .map_err(|e| Error::internal(format!("join encode: {e}")))?;
            let (operation_id, _operation_lock) = prepare_operation(
                &keys_dir,
                cli.operation_id.or(Some(join_id)),
                "join",
                &request,
            )?;
            let body = authed_json_operation(
                &client,
                Method::POST,
                "/auth/v1/join",
                Some(request),
                &operation_id,
            )
            .await?;
            let cert = field(&body, "cert_pem")?;
            let key = field(&body, "key_pem")?;
            let trust: TrustEnrollment = serde_json::from_value(
                body.get("trust")
                    .cloned()
                    .ok_or_else(|| Error::internal("missing field: trust"))?,
            )
            .map_err(|e| Error::bad_parameter(format!("invalid trust enrollment: {e}")))?;
            install_bundle(&keys_dir, &cli.cluster, &cert, &key, &trust)?;
            Ok(format!(
                "logged in; credentials written to {}",
                keys_dir.display()
            ))
        }
        Command::Logout => {
            cleanup_profile(&keys_dir)?;
            Ok(format!(
                "local profile removed from {}; issued credentials were not centrally revoked",
                keys_dir.display()
            ))
        }
        Command::Profile { action } => match action {
            ProfileAction::Cleanup => {
                cleanup_profile(&keys_dir)?;
                Ok(format!(
                    "local profile removed from {}; issued credentials were not centrally revoked",
                    keys_dir.display()
                ))
            }
        },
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
            let client = user_client(&cli.proxy_addr, &keys_dir).await?;
            let (operation_id, _operation_lock) = prepare_operation(
                &keys_dir,
                cli.operation_id.clone(),
                "issue_jwt_app",
                &serde_json::json!({"app_name": name}),
            )?;
            let body = authed_json_operation(
                &client,
                Method::POST,
                "/auth/v1/issue/jwt/app",
                Some(serde_json::json!({"app_name": name})),
                &operation_id,
            )
            .await?;
            Ok(format!(
                "operation_id: {operation_id}\napp token for {name}:\n{}",
                field(&body, "token")?
            ))
        }
        Command::Ssh { target } => {
            let (login, node) = target
                .split_once('@')
                .ok_or_else(|| Error::bad_parameter("target must be user@node"))?;
            let client = user_client(&cli.proxy_addr, &keys_dir).await?;
            let (operation_id, _operation_lock) = prepare_operation(
                &keys_dir,
                cli.operation_id.clone(),
                "issue_ssh",
                &serde_json::json!({"principals": [login]}),
            )?;
            let body = authed_json_operation(
                &client,
                Method::POST,
                "/auth/v1/issue/ssh",
                Some(serde_json::json!({"principals": [login]})),
                &operation_id,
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
                "operation_id: {operation_id}\nssh certificate written. Connect with:\n  ssh -i {} -o CertificateFile={} {login}@{node}",
                key_path.display(),
                cert_path.display()
            ))
        }
        Command::Kube {
            proxy,
            listen,
            proxy_sni,
        } => {
            let (target, private_credentials) = if proxy {
                (
                    KubeTarget::new(&cli.proxy_addr, &proxy_sni, pw_mux::ALPN_PROXY_KUBE)?,
                    None,
                )
            } else {
                let client = user_client(&cli.proxy_addr, &keys_dir).await?;
                let (operation_id, _operation_lock) = prepare_operation(
                    &keys_dir,
                    cli.operation_id.clone(),
                    "kubeconfig",
                    &serde_json::json!({}),
                )?;
                let body = authed_json_operation(
                    &client,
                    Method::POST,
                    "/kube/v1/kubeconfig",
                    Some(serde_json::json!({})),
                    &operation_id,
                )
                .await?;
                let addr = field(&body, "server_addr")?;
                let authority = addr
                    .parse::<http::uri::Authority>()
                    .map_err(|error| Error::bad_parameter(format!("kube endpoint: {error}")))?;
                let target = KubeTarget::new(
                    &addr,
                    authority.host().trim_matches(['[', ']']),
                    pw_mux::ALPN_HTTP11,
                )?;
                let material = body.get("credentials").ok_or_else(|| {
                    Error::unavailable("kube response omitted finite credentials")
                })?;
                let cert = field(material, "cert_pem")?;
                let key = field(material, "key_pem")?;
                let trust: TrustEnrollment =
                    serde_json::from_value(material.get("trust").cloned().ok_or_else(|| {
                        Error::unavailable("kube response omitted trust enrollment")
                    })?)
                    .map_err(|error| Error::unavailable(format!("decode kube trust: {error}")))?;
                let private = tempfile::Builder::new()
                    .prefix(".kube-")
                    .tempdir_in(&keys_dir)
                    .map_err(|error| {
                        Error::internal(format!("create private kube credentials: {error}"))
                    })?;
                install_bundle(private.path(), &cli.cluster, &cert, &key, &trust)?;
                (target, Some(private))
            };
            let identity_dir = private_credentials
                .as_ref()
                .map_or(keys_dir.as_path(), tempfile::TempDir::path);
            run_kube_local_proxy(
                &cli.proxy_addr,
                target,
                &listen,
                &keys_dir,
                identity_dir,
                &cli.cluster,
            )
            .await
        }
        Command::Cluster {
            cluster,
            app,
            target_port,
        } => {
            let client = user_client(&cli.proxy_addr, &keys_dir).await?;
            let body = serde_json::json!({
                "cluster": cluster,
                "app": app,
                "target_port": target_port,
            });
            let (operation_id, _operation_lock) =
                prepare_operation(&keys_dir, cli.operation_id.clone(), "issue_cluster", &body)?;
            let b = authed_json_operation(
                &client,
                Method::POST,
                "/auth/v1/issue/tls/cluster",
                Some(body),
                &operation_id,
            )
            .await?;
            let cert = field(&b, "cert_pem")?;
            let key = field(&b, "key_pem")?;
            write_file(
                &keys_dir.join(format!("cluster-{cluster}-cert.pem")),
                &cert,
                0o644,
            )?;
            write_file(
                &keys_dir.join(format!("cluster-{cluster}-key.pem")),
                &key,
                0o600,
            )?;
            Ok(format!(
                "operation_id: {operation_id}\ncross-cluster certificate for {cluster} written to {}",
                keys_dir.display()
            ))
        }
        Command::SshProxy => ssh_proxy_stdio(&keys_dir, &cli.proxy_addr).await,
        Command::Pathway { action } => {
            let client = user_client(&cli.proxy_addr, &keys_dir).await?;
            pathway_command(
                &client,
                action,
                &keys_dir,
                &cli.proxy_addr,
                &cli.cluster,
                cli.operation_id,
            )
            .await
        }
    }
}

async fn pathway_command(
    client: &Client,
    action: PathwayAction,
    keys_dir: &std::path::Path,
    proxy_addr: &str,
    cluster: &str,
    requested_operation_id: Option<String>,
) -> Result<String> {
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
            let (operation_id, _operation_lock) =
                prepare_operation(keys_dir, requested_operation_id, "pathway.create", &body)?;
            let pw = authed_json_operation(
                client,
                Method::POST,
                "/auth/v1/pathways",
                Some(body),
                &operation_id,
            )
            .await?;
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
        PathwayAction::Get { id, headless } => {
            if headless && requested_operation_id.is_some() {
                return Err(Error::bad_parameter(
                    "--operation-id is not supported for headless pathway reads",
                ));
            }
            if headless {
                headless_pathway_get(
                    client,
                    keys_dir,
                    proxy_addr,
                    cluster,
                    &id,
                    requested_operation_id,
                )
                .await
            } else {
                let path = safe_pathway_path(&id)?;
                let pw = authed_json(client, Method::GET, &path, None).await?;
                Ok(serde_json::to_string_pretty(&pw).unwrap_or_else(|_| pw.to_string()))
            }
        }
        PathwayAction::Delete { id } => {
            let request = serde_json::json!({ "pathway_id": id });
            let (operation_id, _operation_lock) =
                prepare_operation(keys_dir, requested_operation_id, "pathway.delete", &request)?;
            authed_json_operation(
                client,
                Method::DELETE,
                &format!("/auth/v1/pathways/{id}"),
                None,
                &operation_id,
            )
            .await?;
            Ok(format!("deleted pathway {id}"))
        }
        PathwayAction::Ssh {
            id,
            login,
            exec,
            route_cert,
            route_key,
        } => pathway_ssh(
            client,
            SshPathwayRequest {
                keys_dir,
                proxy_addr,
                cluster,
                id: &id,
                login: &login,
                exec: exec.as_deref(),
                route_cert: &route_cert,
                route_key: &route_key,
            },
        )
        .await,
    }
}

struct SshPathwayRequest<'a> {
    keys_dir: &'a Path,
    proxy_addr: &'a str,
    cluster: &'a str,
    id: &'a str,
    login: &'a str,
    exec: Option<&'a str>,
    route_cert: &'a Path,
    route_key: &'a Path,
}

async fn pathway_ssh(client: &Client, request: SshPathwayRequest<'_>) -> Result<String> {
    let SshPathwayRequest {
        keys_dir,
        proxy_addr,
        cluster,
        id,
        login,
        exec,
        route_cert,
        route_key,
    } = request;
    let _ = safe_pathway_path(id)?;
    if id.starts_with('-') || exec.is_some_and(|s| s.is_empty() || s.contains('\0')) {
        return Err(Error::bad_parameter("invalid SSH destination or empty exec command"));
    }
    if login.is_empty() || !login.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')) {
        return Err(Error::bad_parameter("invalid SSH login"));
    }
    let credentials = UserCredentials::load(keys_dir)?;
    let route_pem = std::fs::read_to_string(route_cert)
        .map_err(|e| Error::not_found(format!("read routed certificate: {e}")))?;
    let route_identity = pw_identity::parse_cert_der(&pw_ca::pem_to_der(&route_pem)?)?;
    let expected_route = format!("pathway/{id}");
    if route_identity.route_to_app.as_ref().map(|r| r.name.as_str()) != Some(expected_route.as_str()) {
        return Err(Error::access_denied("routed certificate does not select requested pathway"));
    }
    if route_identity.cluster != cluster || route_identity.is_expired(SystemTime::now()) {
        return Err(Error::access_denied("routed certificate is not valid for this profile"));
    }
    let action = pw_session::execution::SshChannelAction::new(exec, None);
    let signer = requester_key()?;
    let request = pw_authclient::NativeActionRequest {
        target_digest: pw_session::execution::ssh_target_digest(&expected_route, login),
        action_digest: action.action_digest,
        context: if exec.is_some() { "ssh-exec" } else { "ssh-shell" }.into(),
        kind: "ssh".into(),
        requester_key: hex::encode(signer.public_key().as_ref()),
        operation_id: None,
        ttl_secs: NATIVE_ACTION_MAX_WAIT.as_secs(),
    };
    let (challenge_id, signature, _) = await_native_approval(
        client, proxy_addr, &credentials.identity.identity.username, &signer, &request,
    ).await?;
    let mut child = ProcessCommand::new("ssh");
    child.arg("-F").arg("/dev/null")
        .arg("-o").arg("ProxyCommand=\"$PATHWARD_SSH_HELPER\" ssh-proxy")
        .arg("-o").arg("IdentitiesOnly=yes")
        .arg("-o").arg("StrictHostKeyChecking=yes")
        .arg("-o").arg(format!("CertificateFile={}", keys_dir.join("ssh-cert").display()))
        .arg("-i").arg(keys_dir.join("ssh-key"))
        .arg("-o").arg("SendEnv=PATHWARD_ACTION_ID")
        .arg("-o").arg("SendEnv=PATHWARD_ACTION_SIGNATURE")
        .arg("-l").arg(login).arg("--").arg(id);
    if let Some(command) = exec { child.arg(command); }
    child.env("PATHWARD_PROXY_ADDR", proxy_addr)
        .env("PATHWARD_CLUSTER", cluster)
        .env("PATHWARD_SSH_HELPER", std::env::current_exe().map_err(|e| Error::internal(format!("locate pathward: {e}")))?)
        .env("PATHWARD_PATHWAY_ID", id)
        .env("PATHWARD_PATHWAY_CERT", route_cert).env("PATHWARD_PATHWAY_KEY", route_key)
        .env("PATHWARD_ACTION_ID", challenge_id).env("PATHWARD_ACTION_SIGNATURE", signature);
    let status = child.status().await.map_err(|e| Error::unavailable(format!("start ssh: {e}")))?;
    if status.success() { Ok(String::new()) } else { Err(Error::unavailable(format!("ssh exited with {status}"))) }
}

async fn ssh_proxy_stdio(keys_dir: &Path, proxy_addr: &str) -> Result<String> {
    let id = std::env::var("PATHWARD_PATHWAY_ID").map_err(|_| Error::bad_parameter("missing pathway route"))?;
    let route_cert = std::env::var("PATHWARD_PATHWAY_CERT").map_err(|_| Error::bad_parameter("missing routed certificate"))?;
    let route_key = std::env::var("PATHWARD_PATHWAY_KEY").map_err(|_| Error::bad_parameter("missing routed key"))?;
    let credentials = UserCredentials::load(keys_dir)?;
    let route_pem = std::fs::read_to_string(&route_cert).map_err(|e| Error::not_found(format!("read routed certificate: {e}")))?;
    let expected = format!("pathway/{id}");
    let identity = pw_identity::parse_cert_der(&pw_ca::pem_to_der(&route_pem)?)?;
    if identity.route_to_app.as_ref().map(|r| r.name.as_str()) != Some(expected.as_str()) {
        return Err(Error::access_denied("routed certificate route mismatch"));
    }
    let view = credentials.trust.live_view(&credentials.identity.cluster, SystemTime::now())?;
    let key = std::fs::read_to_string(&route_key).map_err(|e| Error::not_found(format!("read routed key: {e}")))?;
    let outer = pw_tls::client_config(view.public_keys(), Some((&route_pem, &key)), &[pw_mux::ALPN_PROXY_SSH_DEVICE])?;
    let inner = pw_tls::client_config(view.public_keys(), Some((&credentials.cert, &credentials.key)), &[pw_mux::ALPN_SSH_DEVICE_V1])?;
    let authority = proxy_addr.parse::<http::uri::Authority>().map_err(|e| Error::bad_parameter(format!("proxy address: {e}")))?;
    let name = rustls::pki_types::ServerName::try_from(authority.host().trim_matches(['[', ']']).to_owned())
        .map_err(|e| Error::bad_parameter(format!("proxy server name: {e}")))?;
    let tcp = tokio::time::timeout(Duration::from_secs(10), tokio::net::TcpStream::connect(proxy_addr)).await
        .map_err(|_| Error::unavailable("proxy connect timed out"))?.map_err(|e| Error::unavailable(format!("proxy connect: {e}")))?;
    let outer = tokio::time::timeout(Duration::from_secs(10), tokio_rustls::TlsConnector::from(Arc::new(outer)).connect(name.clone(), tcp))
        .await.map_err(|_| Error::unavailable("outer TLS timed out"))?
        .map_err(|e| Error::unauthenticated(format!("outer TLS: {e}")))?;
    if outer.get_ref().1.alpn_protocol() != Some(pw_mux::ALPN_PROXY_SSH_DEVICE) {
        return Err(Error::unauthenticated("outer TLS negotiated unexpected ALPN"));
    }
    let mut tls = tokio::time::timeout(Duration::from_secs(10), tokio_rustls::TlsConnector::from(Arc::new(inner)).connect(name, outer))
        .await.map_err(|_| Error::unavailable("inner TLS timed out"))?
        .map_err(|e| Error::unauthenticated(format!("inner TLS: {e}")))?;
    if tls.get_ref().1.alpn_protocol() != Some(pw_mux::ALPN_SSH_DEVICE_V1) {
        return Err(Error::unauthenticated("inner TLS negotiated unexpected ALPN"));
    }
    let (mut read, mut write) = tokio::io::split(&mut tls);
    let mut stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    use tokio::io::AsyncWriteExt;
    let output = async {
        let count = tokio::io::copy(&mut read, &mut stdout).await?;
        stdout.flush().await?;
        Ok::<_, std::io::Error>(count)
    };
    tokio::pin!(output);
    let count = tokio::select! {
        drained = &mut output => drained,
        uploaded = tokio::io::copy(&mut stdin, &mut write) => {
            uploaded.map_err(|e| Error::unavailable(format!("SSH input: {e}")))?;
            write.shutdown().await.map_err(|e| Error::unavailable(format!("SSH half-close: {e}")))?;
            output.await
        }
    }.map_err(|e| Error::unavailable(format!("SSH output: {e}")))?;
    if count == 0 { return Err(Error::unavailable("SSH peer closed before data exchange")); }
    Ok(String::new())
}
fn validate_native_id(id: &str) -> Result<()> {
    let (prefix, hex_part) = id
        .split_once('.')
        .ok_or_else(|| Error::access_denied("invalid native action ID"))?;
    if prefix != "a1"
        || hex_part.len() != 64
        || !hex_part.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(Error::access_denied("invalid native action ID"));
    }
    Ok(())
}
fn verify_native_identity_payload(
    payload: &[u8],
    start: &pw_authclient::NativeActionStart,
    principal: &str,
) -> Result<()> {
    let tuple: serde_json::Value = serde_json::from_slice(payload)
        .map_err(|_| Error::access_denied("invalid native signing payload"))?;
    let request = tuple
        .get(3)
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| Error::access_denied("native request payload missing"))?;
    for (key, expected) in [
        ("principal", serde_json::Value::String(principal.to_owned())),
        ("subject_binding", serde_json::Value::String(start.subject_binding.clone())),
        ("session_id", serde_json::Value::String(start.session_id.clone())),
        ("algorithm", serde_json::Value::String("ed25519".into())),
    ] {
        if request.get(key) != Some(&expected) {
            return Err(Error::access_denied(format!(
                "native origin payload mismatch: {key}"
            )));
        }
    }
    Ok(())
}


fn safe_pathway_path(id: &str) -> Result<String> {
    if id.is_empty()
        || id == "."
        || id == ".."
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(Error::bad_parameter("invalid pathway ID"));
    }
    Ok(format!("/auth/v1/pathways/{id}"))
}

async fn headless_pathway_get(
    client: &Client,
    keys_dir: &std::path::Path,
    proxy_addr: &str,
    cluster: &str,
    id: &str,
    operation_id: Option<String>,
) -> Result<String> {
    let credentials = UserCredentials::load(keys_dir)?;
    if credentials.identity.cluster != cluster
        || credentials.identity.identity.username.is_empty()
    {
        return Err(Error::access_denied("profile identity does not match requested cluster"));
    }
    let (target_digest, action_digest) =
        pw_authclient::pathway_read_digests(cluster, id)?;
    let signer = requester_key()?;
    let requester_key = hex::encode(signer.public_key().as_ref());
    let request = pw_authclient::NativeActionRequest {
        target_digest,
        action_digest,
        context: "pathway.read".into(),
        kind: "cli".into(),
        requester_key,
        operation_id,
        ttl_secs: NATIVE_ACTION_MAX_WAIT.as_secs(),
    };
    let path = safe_pathway_path(id)?;
    let (challenge_id, signature_hex, deadline) = await_native_approval(
        client, proxy_addr, &credentials.identity.identity.username, &signer, &request,
    ).await?;
    let response = tokio::time::timeout_at(
        deadline,
        client.do_with_headers(
            Method::GET,
            &path,
            &[],
            &[
                ("pathwarden-action-id", &challenge_id),
                ("pathwarden-action-signature", &signature_hex),
            ],
        ),
    )
    .await
    .map_err(|_| Error::unavailable("native read result not confirmed before approval expired"))??
    .into_result()?;
    let value: serde_json::Value = serde_json::from_slice(&response)
        .map_err(|error| Error::unavailable(format!("pathway response: {error}")))?;
    serde_json::to_string_pretty(&value)
        .map_err(|error| Error::internal(format!("pathway response encode: {error}")))
}

fn requester_key() -> Result<ring::signature::Ed25519KeyPair> {
    let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new())
        .map_err(|_| Error::internal("requester key generation failed"))?;
    ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
        .map_err(|_| Error::internal("requester key initialization failed"))
}

async fn await_native_approval(
    client: &Client,
    proxy_addr: &str,
    username: &str,
    signer: &ring::signature::Ed25519KeyPair,
    request: &pw_authclient::NativeActionRequest,
) -> Result<(String, String, Instant)> {
    let local_end = Instant::now() + NATIVE_ACTION_MAX_WAIT;

    let start = tokio::time::timeout_at(local_end, client.native_action_start(request))
        .await.map_err(|_| Error::unavailable("native approval start timed out"))??;
    if start.subject_binding.is_empty() || start.session_id.is_empty() {
        return Err(Error::access_denied("native approval origin echo missing"));
    }
    let payload = Client::verify_native_signing_payload(&start, request)?;
    verify_native_identity_payload(&payload, &start, username)?;
    validate_native_id(&start.id)?;
    eprintln!(
        "approval required: https://{proxy_addr}/web/review/action?id={} (target {}, action {})",
        start.id,
        request.target_digest,
        request.action_digest,
    );
    let deadline = native_action_deadline(local_end, start.expires_at_unix, Instant::now(), SystemTime::now())?;
    let poll = async {
        loop {
            let status = match client.native_action_status(&start.id).await {
                Ok(status) => status,
                Err(Error::NotFound(_)) => return Err(Error::unavailable("native approval expired")),
                Err(error) => return Err(error),
            };
            match status.status.as_str() {
                "approved" => return Ok(()),
                "pending" => tokio::time::sleep(Duration::from_millis(500)).await,
                "denied" => return Err(Error::access_denied("native approval denied")),
                "cancelled" => return Err(Error::unavailable("native approval cancelled")),
                "expired" => return Err(Error::unavailable("native approval expired")),
                _ => return Err(Error::unavailable("unknown native approval status")),
            }
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {
            let _ = tokio::time::timeout(Duration::from_secs(2), client.native_action_cancel(&start.id)).await;
            return Err(Error::unavailable("native approval cancelled"));
        }
        result = tokio::time::timeout_at(deadline, poll) => {
            result.map_err(|_| Error::unavailable("native approval expired"))??;
        }
    }
    let signature = signer.sign(&payload);
    let signature_hex = hex::encode(signature.as_ref());
    Ok((start.id, signature_hex, deadline))
}

const NATIVE_ACTION_MAX_WAIT: Duration = Duration::from_secs(120);

fn native_action_deadline(local_end: Instant, expires_at_unix: u64, sample: Instant, wall: SystemTime) -> Result<Instant> {
    let expiry = UNIX_EPOCH
        .checked_add(Duration::from_secs(expires_at_unix))
        .ok_or_else(|| Error::unavailable("native approval expiry unavailable"))?;
    let remaining = expiry.duration_since(wall)
        .map_err(|_| Error::unavailable("native approval expired"))?
        .min(local_end.saturating_duration_since(sample));
    if remaining.is_zero() {
        return Err(Error::unavailable("native approval expired"));
    }
    Ok(sample + remaining)
}


/// Build a verified client for token-based login.
fn boot_client(proxy_addr: &str, ca_pem: &[u8]) -> Result<Client> {
    Client::new(proxy_addr, None, ca_pem)
}

fn keys_dir(cluster: &str) -> Result<PathBuf> {
    if !matches!(std::path::Path::new(cluster).components().next(), Some(std::path::Component::Normal(_)))
        || !cluster.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(Error::bad_parameter("cluster must be a single profile name"));
    }
    let home = std::env::var("HOME").map_err(|_| Error::internal("HOME not set"))?;
    Ok(PathBuf::from(home)
        .join(".pathward")
        .join("keys")
        .join(cluster))
}

/// Build authenticated traffic only from the persisted finite signed trust view.
async fn user_client(proxy_addr: &str, keys_dir: &std::path::Path) -> Result<Client> {
    let mut credentials = UserCredentials::load(keys_dir)?;
    let now = SystemTime::now();
    let (view, acknowledgement) = match credentials
        .trust
        .live_view(&credentials.identity.cluster, now)
    {
        Ok(view)
            if view.valid_until().duration_since(now).unwrap_or_default()
                > Duration::from_secs(60) =>
        {
            (view, None)
        }
        _ => {
            let (view, recovery) = credentials.refresh_trust(proxy_addr, keys_dir).await?;
            (view, Some(recovery))
        }
    };
    let client = Client::with_trust_identity(
        proxy_addr,
        &credentials.cert,
        &credentials.key,
        view.clone(),
    )?;
    if let Some(recovery) = acknowledgement {
        acknowledge_trust(&recovery, &view).await?;
    }
    Ok(client)
}

struct UserCredentials {
    cert: String,
    key: String,
    identity: pw_identity::CertIdentity,
    trust: TrustEnrollment,
    _lock: std::fs::File,
}

impl UserCredentials {
    fn load(keys_dir: &std::path::Path) -> Result<Self> {
        let lock = credential_lock(keys_dir)?;
        let read = |name: &str| {
            std::fs::read_to_string(keys_dir.join(name)).map_err(|error| {
                Error::not_found(format!("read {name} (run `login` first): {error}"))
            })
        };
        let cert = read("tls-cert.pem")?;
        let key = read("tls-key.pem")?;
        let bytes = std::fs::read(keys_dir.join("trust.json")).map_err(|error| {
            Error::access_denied(format!(
                "missing trust.json; re-run login to migrate this credential store: {error}"
            ))
        })?;
        let trust = serde_json::from_slice(&bytes).map_err(|error| {
            Error::access_denied(format!("invalid trust.json; re-run login: {error}"))
        })?;
        let identity = pw_identity::parse_cert_der(&pw_ca::pem_to_der(&cert)?)?;
        if identity.not_after <= SystemTime::now() {
            return Err(Error::unauthenticated(
                "stored client certificate expired; re-run login",
            ));
        }
        Ok(Self {
            cert,
            key,
            identity,
            trust,
            _lock: lock,
        })
    }

    async fn refresh_trust(
        &mut self,
        proxy_addr: &str,
        keys_dir: &std::path::Path,
    ) -> Result<(pw_ca::TrustView, pw_authclient::RecoveryClient)> {
        let recovery = self
            .trust
            .recovery_client(proxy_addr, &self.identity.cluster)?;
        let view = tokio::time::timeout(
            Duration::from_secs(5),
            recovery.trust_view(pw_ca::CaType::Tls),
        )
        .await
        .map_err(|_| Error::unavailable("trust recovery timed out"))??;
        if self.identity.not_after <= SystemTime::now() {
            return Err(Error::unauthenticated(
                "client certificate expired during trust recovery",
            ));
        }
        self.trust.install_view(view.clone())?;
        write_trust(keys_dir, &self.trust)?;
        Ok((view, recovery))
    }
}

fn credential_lock(keys_dir: &std::path::Path) -> Result<std::fs::File> {
    std::fs::create_dir_all(keys_dir)
        .map_err(|error| Error::internal(format!("create keys dir: {error}")))?;
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let lock = options
        .open(keys_dir.join(".credentials.lock"))
        .map_err(|error| Error::unavailable(format!("open credential lock: {error}")))?;
    lock.try_lock()
        .map_err(|error| Error::unavailable(format!("credential store busy: {error}")))?;
    Ok(lock)
}

async fn acknowledge_trust(
    recovery: &pw_authclient::RecoveryClient,
    view: &pw_ca::TrustView,
) -> Result<()> {
    tokio::time::timeout(Duration::from_secs(5), recovery.acknowledge(view))
        .await
        .map_err(|_| Error::unavailable("trust acknowledgement timed out"))?
}

fn install_bundle(
    keys_dir: &std::path::Path,
    cluster: &str,
    cert: &str,
    key: &str,
    trust: &TrustEnrollment,
) -> Result<()> {
    let identity = pw_identity::parse_cert_der(&pw_ca::pem_to_der(cert)?)?;
    if identity.cluster != cluster {
        return Err(Error::access_denied(
            "trust enrollment cluster differs from authenticated identity",
        ));
    }
    trust.live_view(cluster, SystemTime::now())?;
    let _lock = credential_lock(keys_dir)?;
    write_file(&keys_dir.join("tls-cert.pem"), cert, 0o644)?;
    write_file(&keys_dir.join("tls-key.pem"), key, 0o600)?;
    write_trust(keys_dir, trust)
}

fn write_trust(keys_dir: &std::path::Path, trust: &TrustEnrollment) -> Result<()> {
    let bytes = serde_json::to_string(trust)
        .map_err(|e| Error::internal(format!("encode trust enrollment: {e}")))?;
    write_file(&keys_dir.join("trust.json"), &bytes, 0o600)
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

async fn authed_json_operation(
    client: &Client,
    method: Method,
    path: &str,
    body: Option<serde_json::Value>,
    operation_id: &str,
) -> Result<serde_json::Value> {
    let bytes = match &body {
        Some(v) => {
            serde_json::to_vec(v).map_err(|e| Error::internal(format!("encode body: {e}")))?
        }
        None => Vec::new(),
    };
    let mut headers = Vec::new();
    if body.is_some() {
        headers.push(("content-type", "application/json"));
    }
    headers.push(("idempotency-key", operation_id));
    let out = client
        .do_with_headers(method, path, &bytes, &headers)
        .await?
        .into_result()?;
    if out.is_empty() {
        return Ok(serde_json::Value::Null);
    }
    serde_json::from_slice(&out).map_err(|e| Error::internal(format!("decode response: {e}")))
}

fn prepare_operation(
    keys_dir: &std::path::Path,
    requested: Option<String>,
    action: &str,
    request: &serde_json::Value,
) -> Result<(String, std::fs::File)> {
    use std::io::Read;
    const MAX_BYTES: u64 = 256 * 1024;
    const MAX_ENTRIES: usize = 1024;
    #[derive(serde::Serialize, serde::Deserialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    struct Invocation {
        id: String,
        action: String,
        request: String,
        source: String,
    }
    std::fs::create_dir_all(keys_dir)
        .map_err(|error| Error::internal(format!("create operation state: {error}")))?;
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let lock = options
        .open(keys_dir.join(".operations.lock"))
        .map_err(|error| Error::unavailable(format!("open operation lock: {error}")))?;
    lock.try_lock()
        .map_err(|error| Error::unavailable(format!("operation state busy: {error}")))?;
    // Hold the stable inode lock before reading either source identity or prior invocations.
    let source = if action == "join" {
        Vec::new()
    } else {
        std::fs::read(keys_dir.join("tls-cert.pem")).map_err(|error| {
            Error::access_denied(format!("read issuance source certificate: {error}"))
        })?
    };
    let id = requested.unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    if id.is_empty() || id.len() > 128 || id.bytes().any(|byte| byte.is_ascii_control()) {
        return Err(Error::bad_parameter("invalid operation-id"));
    }
    let request_bytes = serde_json::to_vec(request)
        .map_err(|error| Error::internal(format!("request fingerprint: {error}")))?;
    let current = Invocation {
        id: id.clone(),
        action: action.to_owned(),
        request: pw_authclient::operation_key("pathward.cli.request", &[&request_bytes]),
        source: pw_authclient::operation_key("pathward.cli.source", &[&source]),
    };
    let path = keys_dir.join(".operations.json");
    let mut records: Vec<Invocation> = match std::fs::File::open(&path) {
        Ok(file) => {
            let mut bytes = Vec::new();
            file.take(MAX_BYTES + 1)
                .read_to_end(&mut bytes)
                .map_err(|error| Error::internal(format!("read operation state: {error}")))?;
            if bytes.len() as u64 > MAX_BYTES {
                return Err(Error::internal("operation state exceeds bounded size"));
            }
            serde_json::from_slice(&bytes)
                .map_err(|error| Error::internal(format!("decode operation state: {error}")))?
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(error) => return Err(Error::internal(format!("read operation state: {error}"))),
    };
    if records.len() > MAX_ENTRIES {
        return Err(Error::internal("operation state exceeds entry limit"));
    }
    if let Some(old) = records.iter().find(|old| old.id == id) {
        if old != &current {
            return Err(Error::bad_parameter(
                "operation-id conflicts with a prior invocation",
            ));
        }
    } else {
        if records.len() == MAX_ENTRIES {
            return Err(Error::internal("operation state exceeds entry limit"));
        }
        records.push(current);
        let bytes = serde_json::to_string(&records)
            .map_err(|error| Error::internal(format!("encode operation state: {error}")))?;
        if bytes.len() as u64 > MAX_BYTES {
            return Err(Error::internal("operation state exceeds bounded size"));
        }
        write_file(&path, &bytes, 0o600)?;
    }
    eprintln!("operation_id: {id}");
    Ok((id, lock))
}

/// Browser login: create a login token, point the user at the web login page, then poll until the
/// proxy fulfills it with a certificate (Requirement 17).
async fn browser_login(
    client: &Client,
    keys_dir: &std::path::Path,
    proxy_addr: &str,
    connector: Option<&str>,
    identifier: Option<&str>,
    cli_return_uri: Option<&str>,
) -> Result<String> {
    let (key, csr_pem) = client_key_csr()?;
    browser_login_with(
        BrowserLoginConfig {
            proxy_addr,
            keys_dir,
            connector,
            max_polls: 150,
            client_key: key,
        },
        || {
            authed_json(
                client,
                Method::POST,
                "/auth/v1/login_tokens",
                Some(serde_json::json!({
                    "connector": connector,
                    "identifier": identifier,
                    "cli_return_uri": cli_return_uri,
                    "client_csr_pem": csr_pem,
                })),
            )
        },
        |path, authorization| async move {
            let bytes = client
                .do_with_headers(
                    Method::GET,
                    &path,
                    &[],
                    &[("authorization", &authorization)],
                )
                .await?
                .into_result()?;
            serde_json::from_slice(&bytes)
                .map_err(|_| Error::internal("invalid device poll response"))
        },
        || tokio::time::sleep(std::time::Duration::from_secs(2)),
    )
    .await
}

struct BrowserLoginConfig<'a> {
    proxy_addr: &'a str,
    keys_dir: &'a std::path::Path,
    connector: Option<&'a str>,
    max_polls: usize,
    client_key: rcgen::KeyPair,
}

async fn browser_login_with<Create, CreateFuture, Poll, PollFuture, Wait, WaitFuture>(
    config: BrowserLoginConfig<'_>,
    create: Create,
    mut poll: Poll,
    mut wait: Wait,
) -> Result<String>
where
    Create: FnOnce() -> CreateFuture,
    CreateFuture: std::future::Future<Output = Result<serde_json::Value>>,
    Poll: FnMut(std::sync::Arc<str>, std::sync::Arc<str>) -> PollFuture,
    PollFuture: std::future::Future<Output = Result<serde_json::Value>>,
    Wait: FnMut() -> WaitFuture,
    WaitFuture: std::future::Future<Output = ()>,
{
    let BrowserLoginConfig {
        proxy_addr,
        keys_dir,
        connector,
        max_polls,
        client_key,
    } = config;
    let created = create().await?;
    let token_id = field(&created, "token_id")?;
    let secret = field(&created, "poll_secret")?;
    let path: std::sync::Arc<str> = format!("/auth/v1/login_tokens/{token_id}").into();
    let authorization: std::sync::Arc<str> = format!("Bearer {secret}").into();
    let selected = created.get("connector").and_then(|v| v.as_str());
    if connector.zip(selected).is_some_and(|(requested, actual)| requested != actual) {
        return Err(Error::access_denied("device connector selection changed"));
    }
    let url = match connector.or(selected) {
        Some("local") => format!("https://{proxy_addr}/web/login?login_token={token_id}"),
        Some(name) => {
            format!("https://{proxy_addr}/web/sso/{name}/login?login_token_id={token_id}")
        }
        None => format!("https://{proxy_addr}/web/login?login_token={token_id}"),
    };
    println!("Open this URL in your browser to sign in:\n  {url}");

    for _ in 0..max_polls {
        wait().await;
        match poll(path.clone(), authorization.clone()).await {
            Ok(token) => {
                if token.get("status").and_then(|s| s.as_str()) == Some("fulfilled") {
                    let cert = field(&token, "cert_pem")?;
                    if token.get("key_pem").is_some_and(|v| !v.is_null()) {
                        return Err(Error::access_denied(
                            "server returned legacy private key; upgrade the server before login",
                        ));
                    }
                    let cert_der = pw_ca::pem_to_der(&cert)?;
                    verify_client_key_matches_certificate(&cert_der, &client_key)?;
                    let trust: TrustEnrollment = serde_json::from_value(
                        token
                            .get("trust")
                            .cloned()
                            .ok_or_else(|| Error::internal("missing field: trust"))?,
                    )
                    .map_err(|e| Error::bad_parameter(format!("invalid trust enrollment: {e}")))?;
                    let cluster = pw_identity::parse_cert_der(&cert_der)?.cluster;
                    install_bundle(keys_dir, &cluster, &cert, &client_key.serialize_pem(), &trust)?;
                    return Ok(format!(
                        "logged in; credentials written to {}",
                        keys_dir.display()
                    ));
                }
            }
            Err(Error::NotFound(_)) => return Err(Error::not_found("login token expired")),
            Err(e) => return Err(e),
        }
    }
    Err(Error::unavailable("browser login timed out"))
}

fn client_key_csr() -> Result<(rcgen::KeyPair, String)> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_87)
        .map_err(|e| Error::internal(format!("generate ML-DSA-87 client key: {e}")))?;
    let csr = rcgen::CertificateParams::default()
        .serialize_request(&key)
        .map_err(|e| Error::internal(format!("create client CSR: {e}")))?;
    let csr_pem = csr
        .pem()
        .map_err(|e| Error::internal(format!("serialize client CSR: {e}")))?;
    Ok((key, csr_pem))
}
fn verify_client_key_matches_certificate(cert_der: &[u8], key: &rcgen::KeyPair) -> Result<()> {
    let (_, certificate) = x509_parser::parse_x509_certificate(cert_der)
        .map_err(|e| Error::bad_parameter(format!("invalid client certificate: {e:?}")))?;
    if certificate.tbs_certificate.subject_pki.raw != rcgen::PublicKeyData::subject_public_key_info(key) {
        return Err(Error::access_denied(
            "released certificate does not match the generated client key",
        ));
    }
    Ok(())
}
fn field(v: &serde_json::Value, key: &str) -> Result<String> {
    v.get(key)
        .and_then(|x| x.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| Error::internal(format!("missing field: {key}")))
}

fn read_cert(keys_dir: &std::path::Path) -> Result<String> {
    let path = keys_dir.join("tls-cert.pem");
    std::fs::read_to_string(&path)
        .map_err(|e| Error::not_found(format!("read {} (run `login` first): {e}", path.display())))
}

/// Remove all locally-held profile material. This is deliberately local-only: the cluster may
/// continue accepting an already-issued certificate until its normal expiry or revocation.
fn cleanup_profile(keys_dir: &std::path::Path) -> Result<()> {
    let _credential_lock = credential_lock(keys_dir)?;
    let operation_lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(keys_dir.join(".operations.lock"))
        .map_err(|error| Error::unavailable(format!("open operation lock: {error}")))?;
    operation_lock
        .try_lock()
        .map_err(|error| Error::unavailable(format!("operation state busy: {error}")))?;
    for entry in std::fs::read_dir(keys_dir)
        .map_err(|e| Error::unavailable(format!("list profile files: {e}")))?
    {
        let entry = entry.map_err(|e| Error::unavailable(format!("read profile entry: {e}")))?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if !matches!(name, "tls-cert.pem" | "tls-key.pem" | "trust.json" | ".operations.json" | "ssh-cert" | "ssh-key" | "kubeconfig")
            && !(name.starts_with("cluster-") && (name.ends_with("-cert.pem") || name.ends_with("-key.pem")))
        {
            continue;
        }
        let path = entry.path();
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(Error::unavailable(format!(
                    "remove local profile file {}: {error}",
                    path.display()
                )))
            }
        }
    }
    Ok(())
}

fn write_file(path: &std::path::Path, content: &str, mode: u32) -> Result<()> {
    use std::io::Write;
    let tmp = path.with_extension(format!("{}.tmp", uuid::Uuid::new_v4()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    let mut file = options
        .open(&tmp)
        .map_err(|error| Error::internal(format!("create {}: {error}", tmp.display())))?;
    file.write_all(content.as_bytes())
        .and_then(|_| file.sync_all())
        .map_err(|error| Error::internal(format!("sync {}: {error}", tmp.display())))?;
    std::fs::rename(&tmp, path)
        .map_err(|error| Error::internal(format!("publish {}: {error}", path.display())))?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    std::fs::File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| Error::internal(format!("sync {}: {error}", parent.display())))?;
    Ok(())
}

/// A minimal kubeconfig pointing kubectl at the local proxy over cleartext HTTP; identity is carried
/// by the local proxy's mTLS certificate to the pathward proxy, not by kubectl.
fn render_local_kubeconfig(cluster: &str, listen: &str) -> String {
    format!(
        "apiVersion: v1\n\
         kind: Config\n\
         clusters:\n\
         - name: {cluster}\n\
         \x20 cluster:\n\
         \x20   server: http://{listen}\n\
         contexts:\n\
         - name: {cluster}\n\
         \x20 context:\n\
         \x20   cluster: {cluster}\n\
         \x20   user: {cluster}\n\
         current-context: {cluster}\n\
         users:\n\
         - name: {cluster}\n\
         \x20 user: {{}}\n"
    )
}

/// Run a local kube proxy: listen on `listen`, and for each inbound kubectl connection open a
/// `pathward-proxy-kube` mTLS connection to the proxy (presenting the user's certificate) and bridge
/// the streams. The proxy routes the tunnel to a remote kube relay, which impersonates the caller
/// against the upstream API server (Requirement 12). Writes a kubeconfig pointing at `listen` and then
/// serves until the process is stopped.
struct KubeTarget {
    addr: Arc<str>,
    server_name: rustls::pki_types::ServerName<'static>,
    alpn: &'static [u8],
}

impl KubeTarget {
    fn new(addr: &str, sni: &str, alpn: &'static [u8]) -> Result<Self> {
        let server_name = rustls::pki_types::ServerName::try_from(sni.to_owned())
            .map_err(|error| Error::bad_parameter(format!("kube server name {sni}: {error}")))?;
        Ok(Self {
            addr: Arc::from(addr),
            server_name,
            alpn,
        })
    }
}

async fn run_kube_local_proxy(
    proxy_addr: &str,
    target: KubeTarget,
    listen: &str,
    keys_dir: &std::path::Path,
    identity_dir: &std::path::Path,
    cluster: &str,
) -> Result<String> {
    let (initial, recovery) = prepare_kube_authority(proxy_addr, identity_dir, target.alpn).await?;
    let (installed, current) = tokio::sync::watch::channel(initial.clone());
    acknowledge_trust(&recovery, &initial.view).await?;
    let kc_path = keys_dir.join("kubeconfig");
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .map_err(|error| Error::unavailable(format!("bind {listen}: {error}")))?;
    let bound = listener
        .local_addr()
        .map_err(|error| Error::unavailable(format!("local kube address: {error}")))?;
    if !bound.ip().is_loopback() {
        return Err(Error::bad_parameter(
            "the credential-bearing kube proxy must bind loopback",
        ));
    }
    write_file(
        &kc_path,
        &render_local_kubeconfig(cluster, &bound.to_string()),
        0o600,
    )?;
    println!(
        "kube proxy listening on {bound}; kubeconfig at {p}\n  use it with:  export KUBECONFIG={p}",
        p = kc_path.display()
    );

    let refresh_addr: Arc<str> = Arc::from(proxy_addr);
    let identity_dir = identity_dir.to_owned();
    let alpn = target.alpn;
    let mut maintenance = tokio::task::JoinSet::<Result<()>>::new();
    maintenance.spawn(async move {
        loop {
            let delay = installed
                .borrow()
                .view
                .valid_until()
                .duration_since(SystemTime::now())
                .unwrap_or_default()
                / 2;
            tokio::time::sleep(delay.min(Duration::from_secs(60))).await;
            let (next, recovery) =
                prepare_kube_authority(&refresh_addr, &identity_dir, alpn).await?;
            // New connections see the verifier before its installation is acknowledged.
            // Existing connections retain their own immutable snapshot and deadline.
            installed
                .send(next.clone())
                .map_err(|_| Error::unavailable("kube trust consumer stopped"))?;
            acknowledge_trust(&recovery, &next.view).await?;
        }
    });
    let mut connections = tokio::task::JoinSet::<Result<()>>::new();
    let shutdown = kube_shutdown_signal();
    tokio::pin!(shutdown);
    let mut clock = tokio::time::interval(Duration::from_millis(100));
    clock.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut outcome = loop {
        tokio::select! {
            biased;
            ended = maintenance.join_next() => {
                break match ended {
                    Some(Ok(Err(error))) => Err(error),
                    Some(Err(error)) => Err(Error::internal(format!("kube trust worker failed: {error}"))),
                    _ => Err(Error::unavailable("kube trust worker stopped")),
                };
            }
            ended = connections.join_next(), if !connections.is_empty() => {
                match ended {
                    Some(Ok(Err(error))) => tracing_err(format!("tunnel failed: {error}")),
                    Some(Err(error)) => break Err(Error::internal(format!("kube connection worker failed: {error}"))),
                    _ => {}
                }
            }
            result = &mut shutdown => break result.map(|()| "kube proxy stopped".to_owned()),
            _ = clock.tick() => {
                let authority = current.borrow();
                if let Err(error) = authority.check() {
                    let now = SystemTime::now();
                    if now >= authority.source_expires || now < authority.view.valid_until() {
                        break Err(error);
                    }
                    // Expired views deny new connections while independent recovery refreshes.
                }
            }
            accepted = listener.accept() => {
                let (inbound, _) = match accepted {
                    Ok(accepted) => accepted,
                    Err(error) => break Err(Error::unavailable(format!("accept: {error}"))),
                };
                let authority = current.borrow().clone();
                if let Err(error) = authority.check() {
                    tracing_err(format!("kube authority unavailable: {error}"));
                    continue;
                }
                connections.spawn(bridge_kube_connection(
                    inbound, target.addr.clone(), target.server_name.clone(), authority,
                ));
            }
        }
    };
    drop(listener);
    maintenance.abort_all();
    connections.abort_all();
    while let Some(ended) = maintenance.join_next().await {
        let error = match ended {
            Ok(Err(error)) => Some(error),
            Err(error) if !error.is_cancelled() => Some(Error::internal(format!(
                "kube trust worker failed: {error}"
            ))),
            _ => None,
        };
        if outcome.is_ok() {
            if let Some(error) = error {
                outcome = Err(error);
            }
        }
    }
    while let Some(ended) = connections.join_next().await {
        if let Err(error) = ended {
            if !error.is_cancelled() && outcome.is_ok() {
                outcome = Err(Error::internal(format!(
                    "kube connection worker failed: {error}"
                )));
            }
        }
    }
    outcome
}

struct KubeAuthority {
    connector: tokio_rustls::TlsConnector,
    view: pw_ca::TrustView,
    source_expires: SystemTime,
    deadline: tokio::time::Instant,
}

impl KubeAuthority {
    fn check(&self) -> Result<()> {
        let now = SystemTime::now();
        self.view.check(now)?;
        if now >= self.source_expires || tokio::time::Instant::now() >= self.deadline {
            return Err(Error::unauthenticated(
                "kube trust or source certificate expired",
            ));
        }
        Ok(())
    }
}

async fn prepare_kube_authority(
    proxy_addr: &str,
    keys_dir: &std::path::Path,
    alpn: &'static [u8],
) -> Result<(Arc<KubeAuthority>, pw_authclient::RecoveryClient)> {
    let mut credentials = UserCredentials::load(keys_dir)?;
    let (view, recovery) = credentials.refresh_trust(proxy_addr, keys_dir).await?;
    let config = pw_tls::client_config(
        view.public_keys(),
        Some((&credentials.cert, &credentials.key)),
        &[alpn],
    )?;
    let remaining = view
        .valid_until()
        .min(credentials.identity.not_after)
        .duration_since(SystemTime::now())
        .map_err(|_| Error::unauthenticated("kube authority expired during installation"))?;
    let authority = Arc::new(KubeAuthority {
        connector: tokio_rustls::TlsConnector::from(Arc::new(config)),
        view,
        source_expires: credentials.identity.not_after,
        deadline: tokio::time::Instant::now()
            .checked_add(remaining)
            .ok_or_else(|| Error::unavailable("kube authority deadline overflow"))?,
    });
    authority.check()?;
    Ok((authority, recovery))
}

async fn bridge_kube_connection(
    mut inbound: tokio::net::TcpStream,
    proxy_addr: Arc<str>,
    server_name: rustls::pki_types::ServerName<'static>,
    authority: Arc<KubeAuthority>,
) -> Result<()> {
    authority.check()?;
    let work = async {
        let tcp = tokio::net::TcpStream::connect(proxy_addr.as_ref())
            .await
            .map_err(|error| Error::unavailable(format!("dial proxy: {error}")))?;
        let mut tls = authority
            .connector
            .connect(server_name, tcp)
            .await
            .map_err(|error| Error::unavailable(format!("tunnel TLS: {error}")))?;
        tokio::io::copy_bidirectional(&mut inbound, &mut tls)
            .await
            .map_err(|error| Error::unavailable(format!("tunnel bridge: {error}")))?;
        Ok(())
    };
    // Pin the entire operation once: cancelling and recreating the copy future loses buffers.
    tokio::pin!(work);
    let expiry = tokio::time::sleep_until(authority.deadline);
    tokio::pin!(expiry);
    let mut clock = tokio::time::interval(Duration::from_millis(100));
    clock.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            biased;
            _ = &mut expiry => return Err(Error::unauthenticated("kube tunnel reached its authority deadline")),
            _ = clock.tick() => authority.check()?,
            result = &mut work => {
                authority.check()?;
                return result;
            }
        }
    }
}

async fn kube_shutdown_signal() -> Result<()> {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .map_err(|error| Error::internal(format!("monitor termination: {error}")))?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result.map_err(|error| Error::internal(format!("monitor interrupt: {error}"))),
            signal = terminate.recv() => signal.ok_or_else(|| Error::unavailable("termination signal stream closed")),
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c()
        .await
        .map_err(|error| Error::internal(format!("monitor interrupt: {error}")))
}

/// Print a proxy-side error to stderr (the CLI has no tracing subscriber).
fn tracing_err(msg: String) {
    eprintln!("kube proxy: {msg}");
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_test_support::TestResult;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn bridge_authority(
        ttl: Duration,
    ) -> TestResult<(Arc<KubeAuthority>, rustls::ServerConfig)> {
        use pw_ca::{CaType, CertAuthority, Encryptor, Issuer, RotationPolicy, TlsCertReq};
        let backend: Arc<dyn pw_backend::Backend> = pw_backend::memory::MemoryBackend::new();
        let audit = Arc::new(pw_audit::BackendLog::new(backend.clone()));
        let ca = CertAuthority::load_or_init_with_policy(
            "localhost",
            Encryptor::from_master(b"kube-bridge-regression")?,
            backend,
            audit,
            RotationPolicy::new(ttl + Duration::from_secs(5), Duration::from_secs(1), ttl)?,
        )
        .await?;
        let pair = ca
            .issue_tls(TlsCertReq {
                username: "localhost".into(),
                checks: Vec::new(),
                roles: vec!["proxy".into()],
                traits: Default::default(),
                cluster: "localhost".into(),
                ttl: Duration::from_secs(60),
                renewable: false,
                bot_name: None,
                pinned_ip: None,
                route_to_app: None,
                route_to_database: None,
                route_to_cluster: None,
                bot_instance: None,
                host_binding: None,
                generation: None,
                mfa_verified: false,
                operation_id: uuid::Uuid::new_v4().to_string(),
                actor: "system".into(),
                expires: None,
            })
            .await?;
        let view = ca.trust_view(CaType::Tls).await?;
        let client = pw_tls::client_config(
            view.public_keys(),
            Some((&pair.cert_pem, &pair.key_pem)),
            &[pw_mux::ALPN_HTTP11],
        )?;
        let server = pw_tls::server_config(
            &pair.cert_pem,
            &pair.key_pem,
            view.public_keys(),
            &[pw_mux::ALPN_HTTP11],
        )?;
        let source_expires =
            pw_identity::parse_cert_der(&pw_ca::pem_to_der(&pair.cert_pem)?)?.not_after;
        let deadline = tokio::time::Instant::now()
            + view
                .valid_until()
                .min(source_expires)
                .duration_since(SystemTime::now())?;
        Ok((
            Arc::new(KubeAuthority {
                connector: tokio_rustls::TlsConnector::from(Arc::new(client)),
                view,
                source_expires,
                deadline,
            }),
            server,
        ))
    }

    #[tokio::test]
    async fn kube_bridge_closes_pending_tls_at_view_expiry() -> TestResult {
        let (authority, _) = bridge_authority(Duration::from_secs(1)).await?;
        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let local = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let mut caller = tokio::net::TcpStream::connect(local.local_addr()?).await?;
        let (inbound, _) = local.accept().await?;
        let work = bridge_kube_connection(
            inbound,
            upstream.local_addr()?.to_string().into(),
            rustls::pki_types::ServerName::try_from("localhost")?,
            authority,
        );
        let stalled = async {
            let (mut tcp, _) = upstream.accept().await?;
            let mut bytes = Vec::new();
            tcp.read_to_end(&mut bytes).await?;
            assert!(
                !bytes.is_empty(),
                "the bridge must begin a TLS handshake before expiry"
            );
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
        };
        let (result, peer) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(work, stalled)
        })
        .await?;
        assert!(matches!(result, Err(Error::Unauthenticated(_))));
        peer?;
        assert_eq!(caller.read(&mut [0; 1]).await?, 0);
        Ok(())
    }

    #[tokio::test]
    async fn kube_bridge_preserves_buffered_bytes_across_clock_ticks() -> TestResult {
        let (authority, server) = bridge_authority(Duration::from_secs(15)).await?;
        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let local = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let mut caller = tokio::net::TcpStream::connect(local.local_addr()?).await?;
        let (inbound, _) = local.accept().await?;
        let work = bridge_kube_connection(
            inbound,
            upstream.local_addr()?.to_string().into(),
            rustls::pki_types::ServerName::try_from("localhost")?,
            authority,
        );
        let payload: Vec<u8> = (0..16 * 1024 * 1024).map(|n| (n % 251) as u8).collect();
        let send = async {
            caller.write_all(&payload).await?;
            caller.shutdown().await?;
            let mut receipt = [0; 8];
            caller.read_exact(&mut receipt).await?;
            assert_eq!(&receipt, b"complete");
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
        };
        let receive = async {
            let (tcp, _) = upstream.accept().await?;
            let mut tls = tokio_rustls::TlsAcceptor::from(Arc::new(server))
                .accept(tcp)
                .await?;
            // Fill kernel and copy buffers, spanning several clock checks while writes block.
            tokio::time::sleep(Duration::from_millis(600)).await;
            let mut received = Vec::new();
            tls.read_to_end(&mut received).await?;
            assert_eq!(received, payload);
            tls.write_all(b"complete").await?;
            tls.shutdown().await?;
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
        };
        let (result, sent, received) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(work, send, receive)
        })
        .await?;
        result?;
        sent?;
        received?;
        Ok(())
    }

    #[test]
    fn native_action_deadline_uses_shorter_of_server_expiry_and_original_local_budget() -> Result<()> {
        let sample = Instant::now();
        let wall = UNIX_EPOCH + Duration::from_secs(1000);
        let end = sample + Duration::from_secs(50);
        assert_eq!(native_action_deadline(end, 1010, sample, wall)?, sample + Duration::from_secs(10));
        assert_eq!(native_action_deadline(end, 1600, sample, wall)?, end);
        assert!(native_action_deadline(end, 1000, sample, wall).is_err());
        assert!(native_action_deadline(sample, 1600, sample, wall).is_err());
        Ok(())
    }

    use std::sync::atomic::{AtomicUsize, Ordering};

    static TEST_DIR_ID: AtomicUsize = AtomicUsize::new(0);

    fn test_dir(name: &str) -> PathBuf {
        let id = TEST_DIR_ID.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("pathward-{name}-{}-{id}", std::process::id()))
    }

    #[test]
    fn required_response_fields_fail_explicitly() {
        let response = serde_json::json!({"status": "fulfilled"});
        let error = field(&response, "cert_pem").err();
        assert!(matches!(error, Some(Error::Internal(message)) if message.contains("cert_pem")));
    }

    #[test]
    fn credential_file_write_preserves_content_and_mode() -> TestResult {
        let dir =
            std::env::temp_dir().join(format!("pathward-client-file-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir)?;
        let path = dir.join("tls-key.pem");
        write_file(&path, "private-key", 0o600)?;
        assert_eq!(std::fs::read_to_string(&path)?, "private-key");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path)?.permissions().mode() & 0o777,
                0o600
            );
        }

        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[tokio::test]
    async fn browser_login_reports_expired_token() -> TestResult {
        let dir = test_dir("browser-expired");
        let result = browser_login_with(
            BrowserLoginConfig {
                proxy_addr: "proxy.example.com:443",
                keys_dir: &dir,
                connector: None,
                max_polls: 1,
                client_key: rcgen::KeyPair::generate()?,
            },
            || {
                std::future::ready(Ok(
                    serde_json::json!({"token_id": "expired", "poll_secret":"private"}),
                ))
            },
            |_, _| std::future::ready(Err(Error::not_found("gone"))),
            || std::future::ready(()),
        )
        .await;
        assert!(matches!(result, Err(Error::NotFound(message)) if message.contains("expired")));
        Ok(())
    }

    #[tokio::test]
    async fn browser_login_propagates_poll_response_failure() -> TestResult {
        let dir = test_dir("browser-failure");
        let result = browser_login_with(
            BrowserLoginConfig {
                proxy_addr: "proxy.example.com:443",
                keys_dir: &dir,
                connector: None,
                max_polls: 1,
                client_key: rcgen::KeyPair::generate()?,
            },
            || {
                std::future::ready(Ok(
                    serde_json::json!({"token_id": "token-2", "poll_secret":"private"}),
                ))
            },
            |_, _| std::future::ready(Err(Error::unavailable("proxy response failed"))),
            || std::future::ready(()),
        )
        .await;
        assert!(
            matches!(result, Err(Error::Unavailable(message)) if message.contains("response failed"))
        );
        Ok(())
    }

    #[tokio::test]
    async fn browser_login_times_out_after_configured_poll_limit() -> TestResult {
        let dir = test_dir("browser-timeout");
        let polls = AtomicUsize::new(0);
        let result = browser_login_with(
            BrowserLoginConfig {
                proxy_addr: "proxy.example.com:443",
                keys_dir: &dir,
                connector: Some("okta"),
                max_polls: 2,
                client_key: rcgen::KeyPair::generate()?,
            },
            || {
                std::future::ready(Ok(
                    serde_json::json!({"token_id": "pending", "poll_secret":"private"}),
                ))
            },
            |path, authorization| {
                assert_eq!(&*path, "/auth/v1/login_tokens/pending");
                assert_eq!(&*authorization, "Bearer private");
                polls.fetch_add(1, Ordering::Relaxed);
                std::future::ready(Ok(serde_json::json!({"status": "pending"})))
            },
            || std::future::ready(()),
        )
        .await;
        assert!(
            matches!(result, Err(Error::Unavailable(message)) if message.contains("timed out"))
        );
        assert_eq!(polls.load(Ordering::Relaxed), 2);
        Ok(())
    }
    #[test]
    fn operation_state_rejects_mismatched_reuse() -> TestResult {
        let dir = test_dir("operation-state");
        std::fs::create_dir_all(&dir)?;
        write_file(&dir.join("tls-cert.pem"), "source-certificate", 0o600)?;
        let request = serde_json::json!({"app_name": "one"});
        let (id, _lock) = prepare_operation(&dir, Some("fixed".into()), "issue_jwt_app", &request)?;
        assert_eq!(id, "fixed");
        assert!(matches!(
            prepare_operation(&dir, Some("fixed".into()), "issue_jwt_app", &request),
            Err(Error::Unavailable(_))
        ));
        drop(_lock);
        let (recovered, lock) =
            prepare_operation(&dir, Some("fixed".into()), "issue_jwt_app", &request)?;
        assert_eq!(recovered, id);
        drop(lock);
        let conflict = prepare_operation(
            &dir,
            Some("fixed".into()),
            "issue_jwt_app",
            &serde_json::json!({"app_name": "two"}),
        );
        assert!(
            matches!(conflict, Err(Error::BadParameter(message)) if message.contains("conflicts"))
        );
        write_file(
            &dir.join("tls-cert.pem"),
            "changed-source-certificate",
            0o600,
        )?;
        assert!(matches!(
            prepare_operation(&dir, Some("fixed".into()), "issue_jwt_app", &request),
            Err(Error::BadParameter(_))
        ));
        assert!(!std::fs::read_to_string(dir.join(".operations.json"))?.contains("app_name"));
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }
}

/// Generated command reference and the documented-command check (REQ-386, REQ-387, REQ-405).
#[cfg(test)]
mod docs {
    use super::Cli;
    use clap::{CommandFactory, Parser};
    use std::path::PathBuf;

    const BIN: &str = "pathward";
    const PACKAGE: &str = "pathward";

    fn repository_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    #[test]
    fn cli_reference_is_current() -> Result<(), String> {
        let rendered = pw_docs::render_cli_for_package(&Cli::command(), PACKAGE);
        pw_docs::check_reference(
            &repository_root(),
            BIN,
            PACKAGE,
            &rendered,
            pw_docs::bless_requested(),
        )
    }

    #[test]
    fn documented_commands_parse() -> Result<(), String> {
        let failures = pw_docs::command_failures(&repository_root(), BIN, |argv| {
            Cli::try_parse_from(argv).map(|_| ())
        })
        .map_err(|e| e.to_string())?;
        if failures.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "{} documented `{BIN}` command(s) do not parse:\n{}",
                failures.len(),
                failures.join("\n")
            ))
        }
    }
}
