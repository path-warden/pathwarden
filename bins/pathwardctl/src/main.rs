//! `pathwardctl` — admin CLI for pathwarden (Requirement 22.1-2).
//!
//! Reaches the cluster through the proxy's single-port ingress over **mTLS**, presenting an admin
//! certificate + key as the TLS client credential. The proxy CA-verifies the presented certificate
//! and injects the verified identity, while the CLI uses finite signed trust views from a private
//! enrollment (including an independently pinned recovery credential).
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use base64::Engine;
use clap::{Parser, Subcommand};
use http::Method;
use pw_authclient::{Client, TrustEnrollment};
use pw_ca::CaType;
use pw_config::relay::{load_relay_config, resolve_relay, RelayOverrides};
use pw_errs::{Error, Result};
use pw_identity::parse_cert_der;
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::ExitCode;

mod okta;
mod release;
mod sso;
mod teleport_import;
mod workload;
mod workload_preflight;

#[derive(Parser)]
#[command(name = "pathwardctl", about = "pathwarden admin CLI")]
struct Cli {
    /// Proxy address (host:port) — the mTLS ingress the admin CLI reaches the cluster through.
    #[arg(long, default_value = "127.0.0.1:443", env = "PATHWARDCTL_PROXY_ADDR")]
    proxy_addr: String,
    /// Path to the admin certificate PEM. Required for every command except a dry-run `import`.
    #[arg(long, env = "PATHWARDCTL_CERT")]
    cert: Option<PathBuf>,
    /// Path to the admin private key PEM.
    #[arg(long, env = "PATHWARDCTL_KEY")]
    key: Option<PathBuf>,
    /// Private trust enrollment JSON (finite signed views + independently enrolled recovery credential).
    #[arg(long, env = "PATHWARDCTL_TRUST")]
    trust: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Manage versioned SSO candidates without changing file-owned connectors.
    Sso {
        #[command(subcommand)]
        action: sso::Action,
    },
    /// Enroll a disabled Okta integration or manage its inactive candidate.
    Okta {
        #[command(subcommand)]
        action: okta::Action,
    },
    /// Manage locks.
    Lock {
        #[command(subcommand)]
        action: LockAction,
    },
    /// Certificate authority operations.
    Ca {
        #[command(subcommand)]
        action: CaAction,
    },
    /// Search the audit log.
    Audit {
        /// Filter by event type (e.g. cert.issued).
        #[arg(long)]
        kind: Option<String>,
        /// Maximum number of events.
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Administer Pathways across all owners.
    Pathway {
        #[command(subcommand)]
        action: PathwayAction,
    },
    /// Trusted-cluster (federation) operations.
    Federation {
        #[command(subcommand)]
        action: FederationAction,
    },
    /// Manage RBAC roles.
    Role {
        #[command(subcommand)]
        action: RoleAction,
    },
    /// Provision relays (mint a join token + generate config YAML).
    Relay {
        #[command(subcommand)]
        action: RelayAction,
    },
    /// Manage database resource definitions.
    Database {
        #[command(subcommand)]
        action: DatabaseAction,
    },
    /// Manage agent/service auto-upgrades (advertise versions, register signed artifacts).
    Upgrade {
        #[command(subcommand)]
        action: UpgradeAction,
    },
    /// Administer native workload identities, issuer bots and public trust diagnostics.
    Workload {
        #[command(subcommand)]
        action: workload::Action,
    },
    /// Import configuration from another access system. Dry-run by default; use `--apply` to create
    /// the mapped roles (specs/teleport-import).
    Import {
        /// Path to a Teleport resource export (`tctl get roles,users,nodes`), or `-` for stdin.
        #[arg(long)]
        from_teleport: PathBuf,
        /// Create the mapped roles via the admin API. Without this, only the plan is printed.
        #[arg(long)]
        apply: bool,
    },
    /// Sign or verify a release artifact with a detached ES256 signature (offline; reuses the cluster
    /// upgrade-signing format). Used by the release build to publish tamper-evident binaries
    /// (specs/supply-chain-hardening).
    Release {
        #[command(subcommand)]
        action: ReleaseAction,
    },
}

#[derive(Subcommand)]
enum ReleaseAction {
    /// Sign an artifact, printing its detached ES256 signature to stdout.
    Sign {
        /// Path to the artifact (release binary) to sign.
        #[arg(long)]
        artifact: PathBuf,
        /// Path to the ES256 release **private** key PEM.
        #[arg(long)]
        key: PathBuf,
    },
    /// Verify an artifact against a detached signature and the release public key. Fails closed.
    Verify {
        /// Path to the artifact to verify.
        #[arg(long)]
        artifact: PathBuf,
        /// The detached signature string produced by `release sign`.
        #[arg(long)]
        signature: String,
        /// Path to the ES256 release **public** key PEM.
        #[arg(long)]
        pubkey: PathBuf,
    },
}

#[derive(Subcommand)]
enum UpgradeAction {
    /// Advertise the approved target version for an agent kind (e.g. relay, connector).
    SetVersion {
        #[arg(long)]
        kind: String,
        #[arg(long)]
        version: String,
    },
    /// Register a cluster-signed upgrade artifact from a file.
    Register {
        #[arg(long)]
        kind: String,
        #[arg(long)]
        version: String,
        /// Path to the artifact binary.
        #[arg(long)]
        file: PathBuf,
    },
    /// Print the advertised target version for a kind.
    GetVersion {
        #[arg(long)]
        kind: String,
    },
    /// Agent decision check: given the current version, report whether an upgrade is available and
    /// verify the artifact's cluster signature (exercises the full agent decide+verify path).
    Check {
        #[arg(long)]
        kind: String,
        #[arg(long)]
        current: String,
    },
}

#[derive(Subcommand)]
enum RelayAction {
    /// Provision a relay: stores it in the cluster, mints a single-use join token, and prints the
    /// generated YAML + token (the token is shown once). Uses the same core as the web console.
    Create {
        /// Relay YAML used as the authoritative node and application definition.
        #[arg(long, value_name = "PATH", conflicts_with_all = ["node_name", "apps"])]
        config: Option<PathBuf>,
        /// Relay node name. Required unless `--config` is supplied.
        #[arg(long, required_unless_present = "config")]
        node_name: Option<String>,
        /// Roles to grant the relay; repeatable and/or comma-separated (e.g. `--role node,app`).
        #[arg(long = "role")]
        roles: Vec<String>,
        /// Advertised app as `name=uri`, repeatable. Required unless `--config` is supplied.
        #[arg(long = "app", required_unless_present = "config")]
        apps: Vec<String>,
        /// Join-token validity in seconds (default 1h; range 300..=604800).
        #[arg(long, default_value_t = 3600)]
        ttl_secs: u64,
    },
    /// List stored relay definitions.
    Ls,
}

#[derive(Subcommand)]
enum DatabaseAction {
    /// Create a database resource from a strict YAML document.
    Create {
        #[arg(long)]
        file: PathBuf,
    },
    /// Replace a database resource using the revision returned by `database ls`.
    Update {
        #[arg(long)]
        name: String,
        #[arg(long)]
        revision: String,
        #[arg(long)]
        file: PathBuf,
    },
    /// Disable a database resource using the revision returned by `database ls`.
    Disable {
        #[arg(long)]
        name: String,
        #[arg(long)]
        revision: String,
    },
    /// Delete a database resource using the revision returned by `database ls`.
    Rm {
        #[arg(long)]
        name: String,
        #[arg(long)]
        revision: String,
    },
    /// List database resource definitions and their current revisions.
    Ls,
}

/// Parse `--app name=uri` entries into the relay-provisioning `apps` JSON array.
fn parse_app(apps: &[String]) -> Result<serde_json::Value> {
    let mut out = Vec::new();
    for (index, a) in apps.iter().enumerate() {
        let (name, uri) = a.split_once('=').ok_or_else(|| {
            Error::bad_parameter(format!("--app[{index}]: expected name=uri"))
        })?;
        let (name, uri) = (name.trim(), uri.trim());
        if name.is_empty() || uri.is_empty() {
            return Err(Error::bad_parameter(format!(
                "--app[{index}]: need a non-empty name and URI"
            )));
        }
        out.push(serde_json::json!({ "name": name, "uri": uri, "tcp_ports": [] }));
    }
    if out.is_empty() {
        return Err(Error::bad_parameter(
            "relay create needs at least one --app name=uri",
        ));
    }
    Ok(serde_json::Value::Array(out))
}

fn relay_create_fields(
    config: Option<&PathBuf>,
    node_name: Option<String>,
    apps: &[String],
) -> Result<(String, serde_json::Value)> {
    if let Some(path) = config {
        if node_name.is_some() || !apps.is_empty() {
            return Err(Error::bad_parameter(
                "--config cannot be combined with --node-name or --app",
            ));
        }
        let resolved = resolve_relay(load_relay_config(path)?, RelayOverrides::default())?;
        let apps = serde_json::to_value(resolved.apps)
            .map_err(|error| Error::internal(format!("encode relay apps: {error}")))?;
        return Ok((resolved.node_name, apps));
    }

    let node_name = node_name.ok_or_else(|| {
        Error::bad_parameter("relay create needs --node-name unless --config is supplied")
    })?;
    Ok((node_name, parse_app(apps)?))
}

fn parse_database_resource_file(path: &PathBuf) -> Result<pw_database::DatabaseResource> {
    let text = std::fs::read_to_string(path)
        .map_err(|error| Error::not_found(format!("read {}: {error}", path.display())))?;
    let resource: pw_database::DatabaseResource = serde_yaml::from_str(&text)
        .map_err(|error| Error::bad_parameter(format!("parse {}: {error}", path.display())))?;
    resource.validate()?;
    Ok(resource)
}

#[derive(Subcommand)]
enum RoleAction {
    /// Create an editable role from a complete native JSON file, or a name and simple allow rules.
    Create {
        /// Role name for the allow-only shorthand.
        #[arg(required_unless_present = "file")]
        name: Option<String>,
        /// One native role object (allow, deny, selectors and session policy). Not a Teleport export.
        #[arg(long, conflicts_with_all = ["name", "allow"])]
        file: Option<PathBuf>,
        #[arg(long = "allow", required_unless_present = "file")]
        allow: Vec<String>,
    },
    /// List roles.
    Ls,
    /// Delete an editable role.
    Rm { name: String },
}

/// Parse `--allow resource[,resource]:action[,action]` specs into a role's allow-rule JSON array.
/// Resource/action names are passed through verbatim (snake_case); the server validates them.
fn parse_allow_rules(allow: &[String]) -> Result<serde_json::Value> {
    let mut rules = Vec::new();
    for spec in allow {
        if spec.matches(':').count() != 1 {
            return Err(Error::bad_parameter(format!(
                "invalid --allow '{spec}' (want exactly one ':' as in resource:action)"
            )));
        }
        let (res, acts) = spec.split_once(':').ok_or_else(|| {
            Error::bad_parameter(format!("invalid --allow '{spec}' (want resource:action)"))
        })?;
        let resources: Vec<&str> = res
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        let actions: Vec<&str> = acts
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if resources.is_empty() || actions.is_empty() {
            return Err(Error::bad_parameter(format!(
                "invalid --allow '{spec}' (need at least one resource and action)"
            )));
        }
        rules.push(serde_json::json!({ "resources": resources, "actions": actions }));
    }
    if rules.is_empty() {
        return Err(Error::bad_parameter(
            "role create needs at least one --allow rule",
        ));
    }
    Ok(serde_json::Value::Array(rules))
}

#[derive(Subcommand)]
enum FederationAction {
    /// Mint a single-use trusted-cluster join token (printed once). Run on the ROOT.
    Token {
        #[arg(long, default_value_t = 3600)]
        ttl_secs: u64,
    },
    /// List connected remote (leaf) clusters. Run on the ROOT.
    Ls,
    /// Revoke a remote (leaf) cluster. Run on the ROOT.
    Rm { name: String },
    /// Establish trust with a root (performs the join handshake). Run on the LEAF.
    Join {
        /// Local name for the root.
        #[arg(long)]
        name: String,
        /// Root proxy/auth address (host:port).
        #[arg(long)]
        root_addr: String,
        /// Root tunnel address (host:port).
        #[arg(long)]
        tunnel_addr: String,
        /// PEM file containing the root's normal TLS CA.
        #[arg(long, value_name = "FILE")]
        root_ca_file: PathBuf,
        /// PEM file containing the root's independent recovery CA.
        #[arg(long, value_name = "FILE")]
        root_recovery_ca_file: PathBuf,
        /// Single-use join token minted by the root.
        #[arg(long)]
        token: String,
        /// Role mapping `remote=local1,local2` (repeatable).
        #[arg(long = "map")]
        maps: Vec<String>,
    },
    /// List the roots this cluster trusts. Run on the LEAF.
    Trusted,
    /// Remove trust in a root. Run on the LEAF.
    Untrust { name: String },
}

/// Parse `remote=local1,local2` entries into a role-map JSON array.
fn parse_role_map(maps: &[String]) -> Result<serde_json::Value> {
    let role_map = pw_federation::parse_role_map(&maps.join(";"))?;
    serde_json::to_value(role_map)
        .map_err(|error| Error::internal(format!("encode role map: {error}")))
}

#[derive(Subcommand)]
enum PathwayAction {
    /// List every Pathway (all owners).
    List,
    /// Delete any Pathway by id.
    Delete { id: String },
}

#[derive(Subcommand)]
enum LockAction {
    /// Lock a user (blocks new access and, once wired, revokes sessions).
    Create {
        #[arg(long)]
        user: String,
        #[arg(long, default_value = "")]
        reason: String,
    },
    /// Remove a lock.
    Delete {
        #[arg(long)]
        user: String,
    },
}

#[derive(Subcommand)]
enum CaAction {
    /// Show durable CA rotation status (tls | ssh | jwt).
    Status {
        #[arg(long = "ca-type", default_value = "tls")]
        ca_type: String,
    },
    /// Rotate a CA (tls | ssh | jwt).
    Rotate {
        #[arg(long, default_value = "tls")]
        ca_type: String,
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

    // Import's dry-run is a pure offline translation and must not require a cluster connection; only
    // `--apply` needs the admin client. Handle it before building one (specs/teleport-import; REQ-181).
    if let Command::Import {
        from_teleport,
        apply,
    } = &cli.command
    {
        return run_import(&cli, from_teleport, *apply).await;
    }
    if let Command::Workload {
        action: workload::Action::Preflight { file },
    } = &cli.command
    {
        return workload::preflight_offline(file);
    }

    // Release signing/verification is a pure offline operation on local files — no cluster.
    if let Command::Release { action } = &cli.command {
        return run_release(action);
    }

    if matches!(&cli.command, Command::Sso { action: sso::Action::Schema }) {
        return Ok(pw_sso::resource::connector_schema().to_string());
    }

    let client = admin_client(&cli).await?;

    match cli.command {
        Command::Workload { action } => workload::execute(&client, action).await,
        Command::Okta { action } => action.execute(&client).await,
        Command::Sso { action } => action.execute(&client).await,
        Command::Lock { action } => match action {
            LockAction::Create { user, reason } => {
                call(
                    &client,
                    Method::POST,
                    "/auth/v1/locks",
                    Some(serde_json::json!({"target": user, "reason": reason})),
                )
                .await?;
                Ok(format!("locked {user}"))
            }
            LockAction::Delete { user } => {
                call(
                    &client,
                    Method::DELETE,
                    &format!("/auth/v1/locks/{user}"),
                    None,
                )
                .await?;
                Ok(format!("unlocked {user}"))
            }
        },
        Command::Ca { action } => match action {
            CaAction::Status { ca_type } => {
                let ca_type = parse_ca_type(&ca_type)?;
                call(
                    &client,
                    Method::GET,
                    &format!("/auth/v1/ca/status?type={}", ca_type_name(ca_type)),
                    None,
                )
                .await
            }
            CaAction::Rotate { ca_type } => {
                parse_ca_type(&ca_type)?;
                call(
                    &client,
                    Method::POST,
                    "/auth/v1/ca/rotate",
                    Some(serde_json::json!({"ca_type": ca_type})),
                )
                .await
            }
        },
        Command::Audit { kind, limit } => {
            let mut path = format!("/auth/v1/audit?limit={limit}");
            if let Some(k) = kind {
                path.push_str(&format!("&kind={k}"));
            }
            call(&client, Method::GET, &path, None).await
        }
        Command::Pathway { action } => match action {
            PathwayAction::List => call(&client, Method::GET, "/auth/v1/pathways", None).await,
            PathwayAction::Delete { id } => {
                let operation_id = uuid::Uuid::new_v4().to_string();
                call_operation(
                    &client,
                    Method::DELETE,
                    &format!("/auth/v1/pathways/{id}"),
                    None,
                    &operation_id,
                )
                .await?;
                Ok(format!("deleted pathway {id}"))
            }
        },
        Command::Federation { action } => match action {
            FederationAction::Token { ttl_secs } => {
                call(
                    &client,
                    Method::POST,
                    "/auth/v1/federation/tokens",
                    Some(serde_json::json!({ "ttl_secs": ttl_secs })),
                )
                .await
            }
            FederationAction::Ls => {
                call(
                    &client,
                    Method::GET,
                    "/auth/v1/federation/remote_clusters",
                    None,
                )
                .await
            }
            FederationAction::Rm { name } => {
                call(
                    &client,
                    Method::DELETE,
                    &format!("/auth/v1/federation/remote_clusters/{name}"),
                    None,
                )
                .await?;
                Ok(format!("revoked remote cluster {name}"))
            }
            FederationAction::Join {
                name,
                root_addr,
                tunnel_addr,
                root_ca_file,
                root_recovery_ca_file,
                token,
                maps,
            } => {
                let role_map = parse_role_map(&maps)?;
                let root_ca_pem = std::fs::read_to_string(&root_ca_file)
                    .map_err(|e| Error::not_found(format!("read root CA: {e}")))?;
                let root_recovery_ca_pem = std::fs::read_to_string(&root_recovery_ca_file)
                    .map_err(|e| Error::not_found(format!("read root recovery CA: {e}")))?;
                call(
                    &client,
                    Method::POST,
                    "/auth/v1/federation/trusted",
                    Some(serde_json::json!({
                        "name": name,
                        "root_proxy_addr": root_addr,
                        "root_ca_pem": root_ca_pem,
                        "root_recovery_ca_pem": root_recovery_ca_pem,
                        "tunnel_addr": tunnel_addr,
                        "token": token,
                        "role_map": role_map,
                    })),
                )
                .await?;
                Ok(format!("established trust with root {name}"))
            }
            FederationAction::Trusted => {
                call(&client, Method::GET, "/auth/v1/federation/trusted", None).await
            }
            FederationAction::Untrust { name } => {
                call(
                    &client,
                    Method::DELETE,
                    &format!("/auth/v1/federation/trusted/{name}"),
                    None,
                )
                .await?;
                Ok(format!("removed trust in root {name}"))
            }
        },
        Command::Role { action } => match action {
            RoleAction::Create { name, allow, file } => {
                let (name, body) = if let Some(file) = file {
                    let body = std::fs::read(&file).map_err(|e| {
                        Error::bad_parameter(format!("read role {}: {e}", file.display()))
                    })?;
                    let role: pw_rbac::Role = serde_json::from_slice(&body).map_err(|e| {
                        Error::bad_parameter(format!("parse role {}: {e}", file.display()))
                    })?;
                    role.validate()?;
                    (role.name, body)
                } else {
                    let name = name.ok_or_else(|| Error::bad_parameter("missing role name"))?;
                    let body = serde_json::to_vec(&serde_json::json!({
                        "name": name, "allow": parse_allow_rules(&allow)?,
                    })).map_err(|e| Error::internal(format!("encode role: {e}")))?;
                    (name, body)
                };
                client.do_with_headers(
                    Method::POST, "/auth/v1/roles", &body, &[("content-type", "application/json")],
                )
                .await?.into_result()?;
                Ok(format!("created role {name}"))
            }
            RoleAction::Ls => call(&client, Method::GET, "/auth/v1/roles", None).await,
            RoleAction::Rm { name } => {
                call(
                    &client,
                    Method::DELETE,
                    &format!("/auth/v1/roles/{name}"),
                    None,
                )
                .await?;
                Ok(format!("deleted role {name}"))
            }
        },
        Command::Relay { action } => match action {
            RelayAction::Create {
                config,
                node_name,
                roles,
                apps,
                ttl_secs,
            } => {
                let roles: Vec<String> = roles
                    .iter()
                    .flat_map(|r| r.split(','))
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                let (node_name, apps) = relay_create_fields(config.as_ref(), node_name, &apps)?;
                call(
                    &client,
                    Method::POST,
                    "/auth/v1/relays",
                    Some(serde_json::json!({
                        "node_name": node_name,
                        "roles": roles,
                        "apps": apps,
                        "ttl_secs": ttl_secs,
                    })),
                )
                .await
            }
            RelayAction::Ls => call(&client, Method::GET, "/auth/v1/relays/defs", None).await,
        },
        Command::Database { action } => match action {
            DatabaseAction::Create { file } => {
                let resource = parse_database_resource_file(&file)?;
                call(
                    &client,
                    Method::POST,
                    "/auth/v1/databases",
                    Some(serde_json::to_value(resource).map_err(|error| {
                        Error::internal(format!("encode database resource: {error}"))
                    })?),
                )
                .await
            }
            DatabaseAction::Update {
                name,
                revision,
                file,
            } => {
                let resource = parse_database_resource_file(&file)?;
                call(
                    &client,
                    Method::PUT,
                    &format!("/auth/v1/databases/{name}"),
                    Some(serde_json::json!({ "revision": revision, "resource": resource })),
                )
                .await
            }
            DatabaseAction::Disable { name, revision } => {
                call(
                    &client,
                    Method::POST,
                    &format!("/auth/v1/databases/{name}/disable"),
                    Some(serde_json::json!({ "revision": revision })),
                )
                .await
            }
            DatabaseAction::Rm { name, revision } => {
                call(
                    &client,
                    Method::DELETE,
                    &format!("/auth/v1/databases/{name}"),
                    Some(serde_json::json!({ "revision": revision })),
                )
                .await?;
                Ok(format!("deleted database resource {name}"))
            }
            DatabaseAction::Ls => call(&client, Method::GET, "/auth/v1/databases", None).await,
        },
        Command::Upgrade { ref action } => match action {
            UpgradeAction::SetVersion { kind, version } => {
                call(
                    &client,
                    Method::POST,
                    "/auth/v1/upgrades/versions",
                    Some(serde_json::json!({ "kind": kind, "version": version })),
                )
                .await?;
                Ok(format!("target version for {kind} set to {version}"))
            }
            UpgradeAction::Register {
                kind,
                version,
                file,
            } => {
                let bytes = std::fs::read(file)
                    .map_err(|e| Error::not_found(format!("read {}: {e}", file.display())))?;
                let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
                call(
                    &client,
                    Method::POST,
                    "/auth/v1/upgrades/artifacts",
                    Some(serde_json::json!({ "kind": kind, "version": version, "artifact_b64": b64 })),
                )
                .await?;
                Ok(format!(
                    "registered signed artifact {kind}@{version} ({} bytes)",
                    bytes.len()
                ))
            }
            UpgradeAction::GetVersion { kind } => {
                call(
                    &client,
                    Method::GET,
                    &format!("/auth/v1/upgrades/versions/{kind}"),
                    None,
                )
                .await
            }
            UpgradeAction::Check { kind, current } => {
                upgrade_check(&client, &cli, kind, current).await
            }
        },
        // Handled by the early return above (it must run without an admin client for a dry run).
        Command::Import { .. } => Err(Error::internal("import is handled before client setup")),
        // Handled by the early return above (offline; no admin client).
        Command::Release { .. } => Err(Error::internal("release is handled before client setup")),
    }
}

/// Exercise the agent decide-and-verify path: fetch the target version, classify the move via
/// `pw_upgrade::assess_upgrade` (only a same-MAJOR forward move proceeds; downgrade / major-boundary /
/// malformed are reported and stop), then fetch the artifact + CA JWT public keys and verify the
/// cluster signature (fail-closed). Prints a human-readable result.
async fn upgrade_check(client: &Client, cli: &Cli, kind: &str, current: &str) -> Result<String> {
    let tv_body = call(
        client,
        Method::GET,
        &format!("/auth/v1/upgrades/versions/{kind}"),
        None,
    )
    .await?;
    let version = match interpret_target(&tv_body, current)? {
        TargetDecision::None => return Ok(format!("no target version advertised for {kind}")),
        TargetDecision::UpToDate(v) => return Ok(format!("up to date ({current} == {v})")),
        TargetDecision::Upgrade(v) => v,
        // Non-upgrade decisions are reported and stop here: no artifact is fetched or applied.
        TargetDecision::Downgrade { current, target } => {
            return Ok(format!(
                "no upgrade: advertised target {target} is older than current {current}; the auto-upgrade path never downgrades"
            ))
        }
        TargetDecision::MajorBoundary { current, target } => {
            return Ok(format!(
                "no upgrade: {current} -> {target} crosses a MAJOR boundary; a major upgrade requires manual migration (see docs/reference/versioning-and-skew.md)"
            ))
        }
        TargetDecision::Malformed(target) => {
            return Err(Error::bad_parameter(format!(
                "advertised target version {target:?} is not valid semver (MAJOR.MINOR.PATCH)"
            )))
        }
    };
    let meta_body = call(
        client,
        Method::GET,
        &format!("/auth/v1/upgrades/artifacts/{kind}/{version}"),
        None,
    )
    .await?;
    let meta: Option<pw_upgrade::ArtifactMeta> = serde_json::from_str(&meta_body)
        .map_err(|e| Error::internal(format!("decode artifact meta: {e}")))?;
    let Some(meta) = meta else {
        return Err(Error::not_found(format!(
            "target {version} advertised but no artifact registered"
        )));
    };
    let bytes = decode_inline_artifact(&meta)?;
    let view = fetch_jwt_view(cli).await?;
    // Keep the finite authority alive through verification, not just key retrieval.
    view.check(std::time::SystemTime::now())?;
    pw_upgrade::verify_artifact(view.public_keys(), &bytes, &meta.signature)?;
    view.check(std::time::SystemTime::now())?;
    Ok(format!(
        "upgrade available: {current} -> {version} (signature VERIFIED, {} bytes)",
        bytes.len()
    ))
}

/// The upgrade decision derived purely from a fetched target-version response (unit-testable, no I/O).
/// The non-`Upgrade` variants each carry enough to report *why* no in-band upgrade happens, so the
/// agent never silently downgrades, crosses a MAJOR boundary, or acts on a malformed version.
enum TargetDecision {
    /// No target version is advertised for this kind.
    None,
    /// Already at the target version (`current == target`).
    UpToDate(String),
    /// Should upgrade to the given target version (same MAJOR, forward move).
    Upgrade(String),
    /// Target is strictly lower than current — refused (the auto-upgrade path never moves backward).
    Downgrade { current: String, target: String },
    /// Target's MAJOR differs from current's — gated to manual migration, not auto-applied.
    MajorBoundary { current: String, target: String },
    /// The advertised (or current) version is not valid semver — surfaced, never treated as upgrade.
    Malformed(String),
}

/// Interpret a fetched `/upgrades/versions/<kind>` body (a JSON `TargetVersion` or `null`) against the
/// agent's `current` version, without any network I/O. Classification is delegated to
/// `pw_upgrade::assess_upgrade` so the CLI report and the `should_upgrade` gate share one policy.
fn interpret_target(tv_json: &str, current: &str) -> Result<TargetDecision> {
    let tv: Option<pw_upgrade::TargetVersion> = serde_json::from_str(tv_json)
        .map_err(|e| Error::internal(format!("decode target version: {e}")))?;
    let Some(tv) = tv else {
        return Ok(TargetDecision::None);
    };
    Ok(match pw_upgrade::assess_upgrade(current, &tv.version) {
        Ok(pw_upgrade::UpgradeAssessment::UpToDate) => TargetDecision::UpToDate(tv.version),
        Ok(pw_upgrade::UpgradeAssessment::Upgrade) => TargetDecision::Upgrade(tv.version),
        Ok(pw_upgrade::UpgradeAssessment::Downgrade) => TargetDecision::Downgrade {
            current: current.to_string(),
            target: tv.version,
        },
        Ok(pw_upgrade::UpgradeAssessment::MajorBoundary) => TargetDecision::MajorBoundary {
            current: current.to_string(),
            target: tv.version,
        },
        Err(_) => TargetDecision::Malformed(tv.version),
    })
}

/// Decode an inline artifact's bytes from its metadata `location` (`inline:<base64>`); an external
/// reference is not retrievable here.
fn decode_inline_artifact(meta: &pw_upgrade::ArtifactMeta) -> Result<Vec<u8>> {
    let encoded = meta.location.strip_prefix("inline:").ok_or_else(|| {
        Error::internal("artifact is not inline; external retrieval not supported here")
    })?;
    base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|error| Error::internal(format!("decode inline artifact: {error}")))
}
fn parse_ca_type(value: &str) -> Result<CaType> {
    match value {
        "tls" => Ok(CaType::Tls),
        "ssh" => Ok(CaType::Ssh),
        "jwt" => Ok(CaType::Jwt),
        _ => Err(Error::bad_parameter(format!(
            "invalid --ca-type {value:?}; expected tls, ssh, or jwt"
        ))),
    }
}

fn ca_type_name(value: CaType) -> &'static str {
    match value {
        CaType::Tls => "tls",
        CaType::Ssh => "ssh",
        CaType::Jwt => "jwt",
    }
}

/// Fetch a finite, independently verified JWT trust view through the recovery enrollment.
async fn fetch_jwt_view(cli: &Cli) -> Result<pw_ca::TrustView> {
    let cert_path = cli
        .cert
        .as_ref()
        .ok_or_else(|| Error::bad_parameter("--cert is required for upgrade checks"))?;
    let trust_path = cli
        .trust
        .as_ref()
        .ok_or_else(|| Error::bad_parameter("--trust is required for upgrade checks"))?;
    let cert = std::fs::read_to_string(cert_path)
        .map_err(|e| Error::not_found(format!("read admin cert {}: {e}", cert_path.display())))?;
    let source = parse_cert_der(&pw_ca::pem_to_der(&cert)?)
        .map_err(|e| Error::bad_parameter(format!("parse admin certificate: {e}")))?;
    let enrollment: TrustEnrollment = serde_json::from_str(
        &std::fs::read_to_string(trust_path)
            .map_err(|e| Error::not_found(format!("read trust {}: {e}", trust_path.display())))?,
    )
    .map_err(|e| Error::bad_parameter(format!("decode trust enrollment: {e}")))?;
    let recovery = enrollment.recovery_client(&cli.proxy_addr, &source.cluster)?;
    let view = recovery.trust_view(CaType::Jwt).await?;
    view.check(std::time::SystemTime::now())?;
    Ok(view)
}

/// Handle `release sign` / `release verify` offline (specs/supply-chain-hardening; REQ-228..230).
fn run_release(action: &ReleaseAction) -> Result<String> {
    match action {
        ReleaseAction::Sign { artifact, key } => {
            let signature = release::sign(key, artifact)?;
            // The signature is the ONLY thing on stdout so `sig=$(pathwardctl release sign …)` captures
            // it cleanly; the human status note goes to stderr.
            eprintln!("signed {}", artifact.display());
            Ok(signature)
        }
        ReleaseAction::Verify {
            artifact,
            signature,
            pubkey,
        } => {
            release::verify(pubkey, artifact, signature)?;
            Ok(format!("verified {}", artifact.display()))
        }
    }
}

/// Handle `pathwardctl import`. The dry-run prints the translation plan and touches no cluster;
/// `--apply` then creates each mapped role via the admin API, continuing past a per-role failure and
/// reporting a non-zero result if any failed (specs/teleport-import; REQ-181/182/183).
async fn run_import(cli: &Cli, from_teleport: &std::path::Path, apply: bool) -> Result<String> {
    let input = if from_teleport == std::path::Path::new("-") {
        use std::io::Read;
        let mut buf = String::new();
        std::io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| Error::bad_parameter(format!("read stdin: {e}")))?;
        buf
    } else {
        std::fs::read_to_string(from_teleport)
            .map_err(|e| Error::not_found(format!("read {}: {e}", from_teleport.display())))?
    };

    let plan = teleport_import::build_plan(teleport_import::parse_resources(&input)?)?;
    print!("{}", teleport_import::render_report(&plan));
    let review_only = !plan.sso.is_empty() || !plan.login_rules.is_empty()
        || plan.role_reports.iter().any(|r| r.status == teleport_import::TranslationStatus::Unsupported);

    if !apply {
        if review_only {
            return Ok(format!(
                "offline review complete: {} role(s), {} SSO connector(s), {} login/routing rule(s); nothing was applied",
                plan.roles.len(), plan.sso.len(), plan.login_rules.len()
            ));
        }
        return Ok(format!(
            "dry run: {} role(s) would be created; re-run with --apply to create them",
            plan.roles.len()
        ));
    }
    if review_only {
        return Err(Error::bad_parameter(
            "--apply refuses exports containing review-only SSO, routing, or unsupported role predicates; resolve them offline",
        ));
    }

    let client = admin_client(cli).await?;
    let mut applied = 0usize;
    let mut failed = 0usize;
    for role in &plan.roles {
        let body = serde_json::to_value(role)
            .map_err(|e| Error::internal(format!("encode role {}: {e}", role.name)))?;
        match call(&client, Method::POST, "/auth/v1/roles", Some(body)).await {
            Ok(_) => {
                applied += 1;
                println!("  applied role {}", role.name);
            }
            Err(e) => {
                failed += 1;
                println!("  FAILED role {}: {e}", role.name);
            }
        }
    }
    if failed > 0 {
        return Err(Error::internal(format!(
            "applied {applied} role(s), {failed} failed"
        )));
    }
    Ok(format!("applied {applied} role(s)"))
}

/// Build the bounded admin mTLS client from a private trust enrollment. The enrollment is refreshed
/// through its independently pinned recovery identity before the normal client is constructed.
async fn admin_client(cli: &Cli) -> Result<Client> {
    let cert_path = cli
        .cert
        .as_ref()
        .ok_or_else(|| Error::bad_parameter("--cert is required for this command"))?;
    let key_path = cli
        .key
        .as_ref()
        .ok_or_else(|| Error::bad_parameter("--key is required for this command"))?;
    let trust_path = cli
        .trust
        .as_ref()
        .ok_or_else(|| Error::bad_parameter("--trust is required; use the bootstrap trust.json"))?;
    let cert = std::fs::read_to_string(cert_path)
        .map_err(|e| Error::not_found(format!("read admin cert {}: {e}", cert_path.display())))?;
    let key = std::fs::read_to_string(key_path)
        .map_err(|e| Error::not_found(format!("read admin key {}: {e}", key_path.display())))?;
    let source = parse_cert_der(&pw_ca::pem_to_der(&cert)?)
        .map_err(|e| Error::bad_parameter(format!("parse admin certificate: {e}")))?;
    if source.not_after <= std::time::SystemTime::now() {
        return Err(Error::unauthenticated("admin certificate is expired"));
    }
    let trust_json = std::fs::read_to_string(trust_path)
        .map_err(|e| Error::not_found(format!("read trust {}: {e}", trust_path.display())))?;
    let mut enrollment: TrustEnrollment = serde_json::from_str(&trust_json)
        .map_err(|e| Error::bad_parameter(format!("decode trust enrollment: {e}")))?;
    let recovery = enrollment.recovery_client(&cli.proxy_addr, &source.cluster)?;
    let view = recovery.trust_view(CaType::Tls).await?;
    enrollment.install_view(view.clone())?;
    persist_trust(trust_path, &enrollment)?;
    let client = Client::with_trust_identity(&cli.proxy_addr, &cert, &key, view.clone())?;
    recovery.acknowledge(&view).await?;
    Ok(client)
}

fn persist_trust(path: &std::path::Path, enrollment: &TrustEnrollment) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| std::path::Path::new("."));
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| Error::bad_parameter("trust path has no filename"))?;
    let tmp = parent.join(format!(".{name}.tmp-{}", std::process::id()));
    let bytes = serde_json::to_vec_pretty(enrollment)
        .map_err(|e| Error::internal(format!("encode trust enrollment: {e}")))?;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .truncate(true)
        .open(&tmp)
        .map_err(|e| Error::internal(format!("create trust temporary file: {e}")))?;
    #[cfg(unix)]
    file.set_permissions(std::fs::Permissions::from_mode(0o600))
        .map_err(|e| Error::internal(format!("protect trust temporary file: {e}")))?;
    file.write_all(&bytes)
        .and_then(|_| file.sync_all())
        .map_err(|e| Error::internal(format!("write trust enrollment: {e}")))?;
    std::fs::rename(&tmp, path)
        .map_err(|e| Error::internal(format!("install trust enrollment: {e}")))?;
    Ok(())
}

/// Call an admin endpoint over mTLS, returning the response body on 2xx or a status-mapped error.
async fn call(
    client: &Client,
    method: Method,
    path: &str,
    body: Option<serde_json::Value>,
) -> Result<String> {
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
    Ok(String::from_utf8_lossy(&out).to_string())
}

async fn call_operation(
    client: &Client,
    method: Method,
    path: &str,
    body: Option<serde_json::Value>,
    operation_id: &str,
) -> Result<String> {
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
    Ok(String::from_utf8_lossy(&out).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_test_support::TestResult;

    #[test]
    fn role_file_cannot_mix_policy_sources() {
        let parse = |args: &[&str]| {
            Cli::try_parse_from(
                ["pathwardctl", "role", "create"].into_iter().chain(args.iter().copied()),
            )
        };
        assert!(parse(&["--file", "policy.json"]).is_ok());
        assert!(parse(&["pilot", "--allow", "app:read"]).is_ok());
        for bad in [
            &["pilot", "--file", "policy.json"][..],
            &["--file", "policy.json", "--allow", "app:read"][..],
            &["pilot"][..],
            &["--allow", "app:read"][..],
        ] {
            assert!(parse(bad).is_err());
        }
    }

    #[test]
    fn migration_guide_references_only_real_cli_flags() {
        // The guide is compiled in, so it must exist; every pathwardctl invocation it documents must
        // actually parse, and the guide must name those flags — guarding against doc drift.
        let guide = include_str!("../../../docs/get-started/migrate-from-teleport.md");
        assert!(
            Cli::try_parse_from(["pathwardctl", "import", "--from-teleport", "export.yaml"])
                .is_ok(),
            "dry-run invocation must parse without --cert/--key"
        );
        assert!(Cli::try_parse_from([
            "pathwardctl",
            "import",
            "--from-teleport",
            "export.yaml",
            "--apply",
        ])
        .is_ok());
        for token in ["pathwardctl import", "--from-teleport", "--apply"] {
            assert!(
                guide.contains(token),
                "guide missing reference to `{token}`"
            );
        }
    }

    #[test]
    fn interpret_target_applies_the_semver_policy() -> TestResult {
        let tv = |v: &str| format!(r#"{{"kind":"relay","version":"{v}"}}"#);
        // A `null` body → no target advertised.
        assert!(matches!(
            interpret_target("null", "1.0.0")?,
            TargetDecision::None
        ));
        // Equal → up to date.
        assert!(matches!(
            interpret_target(&tv("1.0.0"), "1.0.0")?,
            TargetDecision::UpToDate(v) if v == "1.0.0"
        ));
        // Same-major forward bump → upgrade.
        assert!(matches!(
            interpret_target(&tv("1.1.0"), "1.0.0")?,
            TargetDecision::Upgrade(v) if v == "1.1.0"
        ));
        // Lower target → refused downgrade (never reported as an upgrade).
        assert!(matches!(
            interpret_target(&tv("1.0.0"), "1.2.0")?,
            TargetDecision::Downgrade { current, target } if current == "1.2.0" && target == "1.0.0"
        ));
        // Different major → gated major boundary.
        assert!(matches!(
            interpret_target(&tv("2.0.0"), "1.9.0")?,
            TargetDecision::MajorBoundary { current, target } if current == "1.9.0" && target == "2.0.0"
        ));
        // Malformed advertised target → surfaced, not treated as an upgrade.
        assert!(matches!(
            interpret_target(&tv("latest"), "1.0.0")?,
            TargetDecision::Malformed(v) if v == "latest"
        ));
        // Malformed current version → also malformed (fail-closed), never a silent upgrade.
        assert!(matches!(
            interpret_target(&tv("1.1.0"), "")?,
            TargetDecision::Malformed(_)
        ));
        Ok(())
    }

    #[test]
    fn decode_inline_artifact_roundtrips_and_rejects_external() -> TestResult {
        let b64 = base64::engine::general_purpose::STANDARD.encode(b"hello");
        let inline = pw_upgrade::ArtifactMeta {
            kind: "relay".into(),
            version: "1.0.0".into(),
            signature: "sig".into(),
            size: 5,
            location: format!("inline:{b64}"),
        };
        assert_eq!(decode_inline_artifact(&inline)?, b"hello");
        // An external reference is not retrievable by this command → error, not a silent empty.
        let external = pw_upgrade::ArtifactMeta {
            location: "url:https://example.com/relay".into(),
            ..inline
        };
        assert!(decode_inline_artifact(&external).is_err());
        Ok(())
    }

    #[test]
    fn parse_allow_rules_builds_expected_json() -> TestResult {
        let rules = parse_allow_rules(&["app:read".to_string()])?;
        assert_eq!(
            rules,
            serde_json::json!([{ "resources": ["app"], "actions": ["read"] }])
        );
        // Multiple resources/actions and multiple rules.
        let rules = parse_allow_rules(&["app,node:read,list".to_string(), "node:ssh".to_string()])?;
        assert_eq!(
            rules,
            serde_json::json!([
                { "resources": ["app", "node"], "actions": ["read", "list"] },
                { "resources": ["node"], "actions": ["ssh"] },
            ])
        );
        Ok(())
    }

    #[test]
    fn parse_allow_rules_rejects_bad_specs() {
        assert!(parse_allow_rules(&[]).is_err());
        assert!(parse_allow_rules(&["no-colon".to_string()]).is_err());
        assert!(parse_allow_rules(&["app:".to_string()]).is_err());
        assert!(parse_allow_rules(&[":read".to_string()]).is_err());
        // A second colon would otherwise pass a bogus action through to the server.
        assert!(parse_allow_rules(&["app:read:extra".to_string()]).is_err());
    }

    #[test]
    fn parse_app_builds_expected_json() -> TestResult {
        let v = parse_app(&["echo=tcp://127.0.0.1:9000".to_string()])?;
        assert_eq!(
            v,
            serde_json::json!([{ "name": "echo", "uri": "tcp://127.0.0.1:9000", "tcp_ports": [] }])
        );
        // Multiple apps.
        let v = parse_app(&[
            "echo=tcp://h:1".to_string(),
            "web=http://h:8080".to_string(),
        ])?;
        assert_eq!(v.as_array().map(|a| a.len()), Some(2));
        Ok(())
    }

    #[test]
    fn parse_app_rejects_bad_specs() {
        assert!(parse_app(&[]).is_err());
        assert!(parse_app(&["no-equals".to_string()]).is_err());
        assert!(parse_app(&["=uri".to_string()]).is_err());
        assert!(parse_app(&["name=".to_string()]).is_err());
    }

    #[test]
    fn relay_create_accepts_config_or_explicit_definition_but_not_both() {
        assert!(Cli::try_parse_from([
            "pathwardctl",
            "relay",
            "create",
            "--config",
            "/etc/pathwarden/relay.yaml",
            "--role",
            "app",
        ])
        .is_ok());
        assert!(Cli::try_parse_from([
            "pathwardctl",
            "relay",
            "create",
            "--node-name",
            "relay-1",
            "--app",
            "echo=tcp://127.0.0.1:9000",
        ])
        .is_ok());
        assert!(Cli::try_parse_from([
            "pathwardctl",
            "relay",
            "create",
            "--config",
            "/etc/pathwarden/relay.yaml",
            "--node-name",
            "relay-1",
        ])
        .is_err());
        assert!(Cli::try_parse_from(["pathwardctl", "relay", "create"]).is_err());
    }
}

/// Generated command reference and the documented-command check (REQ-386, REQ-387, REQ-405).
#[cfg(test)]
mod docs {
    use super::Cli;
    use clap::{CommandFactory, Parser};
    use std::path::PathBuf;

    const BIN: &str = "pathwardctl";
    const PACKAGE: &str = "pathwardctl";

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
