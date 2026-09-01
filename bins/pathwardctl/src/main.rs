//! `pathwardctl` — admin CLI for pathwarden (Requirement 22.1-2).
//!
//! Reaches the cluster through the proxy's single-port ingress over **mTLS**, presenting an admin
//! certificate + key as the TLS client credential (Requirement 1.3, 10.4). The proxy CA-verifies the
//! cert and injects the verified identity, so no bearer token is sent. The cluster CA is TOFU-fetched
//! and all active certs are pinned. Supports lock/CA/audit/pathway/federation/role/relay admin.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use base64::Engine;
use clap::{Parser, Subcommand};
use http::Method;
use pw_authclient::Client;
use pw_errs::{Error, Result};
use std::path::PathBuf;
use std::process::ExitCode;

mod release;
mod teleport_import;

#[derive(Parser)]
#[command(name = "pathwardctl", about = "pathwarden admin CLI")]
struct Cli {
    /// Proxy address (host:port) — the mTLS ingress the admin CLI reaches the cluster through.
    #[arg(long, default_value = "127.0.0.1:443", env = "PATHWARDCTL_PROXY_ADDR")]
    proxy_addr: String,
    /// Path to the admin certificate PEM. Required for every command except a dry-run `import`.
    #[arg(long, env = "PATHWARDCTL_CERT")]
    cert: Option<PathBuf>,
    /// Path to the admin private key PEM (presented with the cert for mTLS). Required for every
    /// command except a dry-run `import`.
    #[arg(long, env = "PATHWARDCTL_KEY")]
    key: Option<PathBuf>,
    /// Optional pinned cluster CA PEM. When set, the admin CLI trusts exactly this CA and skips the
    /// trust-on-first-use CA fetch — recommended for admin use to remove the first-contact MITM window.
    #[arg(long, env = "PATHWARDCTL_CA")]
    ca: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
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
        /// Relay node name.
        #[arg(long)]
        node_name: String,
        /// Roles to grant the relay; repeatable and/or comma-separated (e.g. `--role node,app`).
        #[arg(long = "role")]
        roles: Vec<String>,
        /// Advertised app as `name=uri` (e.g. `--app echo=tcp://127.0.0.1:9000`), repeatable.
        #[arg(long = "app")]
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
    for a in apps {
        let (name, uri) = a
            .split_once('=')
            .ok_or_else(|| Error::bad_parameter(format!("invalid --app '{a}' (want name=uri)")))?;
        let (name, uri) = (name.trim(), uri.trim());
        if name.is_empty() || uri.is_empty() {
            return Err(Error::bad_parameter(format!(
                "invalid --app '{a}' (need a non-empty name and uri)"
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
    /// Create an editable role. Each `--allow` is `resource[,resource]:action[,action]`
    /// (e.g. `--allow app:read`), repeatable.
    Create {
        /// Role name.
        name: String,
        #[arg(long = "allow")]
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
    let mut entries = Vec::new();
    for m in maps {
        let (remote, locals) = m.split_once('=').ok_or_else(|| {
            Error::bad_parameter(format!("invalid --map '{m}' (want remote=local1,local2)"))
        })?;
        let local: Vec<String> = locals
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        entries.push(serde_json::json!({ "remote": remote, "local": local }));
    }
    Ok(serde_json::Value::Array(entries))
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
    /// Rotate a CA (tls | ssh | jwt).
    Rotate {
        #[arg(long, default_value = "tls")]
        ca_type: String,
    },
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

    // Import's dry-run is a pure offline translation and must not require a cluster connection; only
    // `--apply` needs the admin client. Handle it before building one (specs/teleport-import; REQ-181).
    if let Command::Import {
        from_teleport,
        apply,
    } = &cli.command
    {
        return run_import(&cli, from_teleport, *apply).await;
    }

    // Release signing/verification is a pure offline operation on local files — no cluster.
    if let Command::Release { action } = &cli.command {
        return run_release(action);
    }

    let client = admin_client(&cli).await?;

    match cli.command {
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
            CaAction::Rotate { ca_type } => {
                call(
                    &client,
                    Method::POST,
                    "/auth/v1/ca/rotate",
                    Some(serde_json::json!({"ca_type": ca_type})),
                )
                .await?;
                Ok(format!("rotated {ca_type} CA"))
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
                call(
                    &client,
                    Method::DELETE,
                    &format!("/auth/v1/pathways/{id}"),
                    None,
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
                token,
                maps,
            } => {
                let role_map = parse_role_map(&maps)?;
                call(
                    &client,
                    Method::POST,
                    "/auth/v1/federation/trusted",
                    Some(serde_json::json!({
                        "name": name,
                        "root_proxy_addr": root_addr,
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
            RoleAction::Create { name, allow } => {
                let rules = parse_allow_rules(&allow)?;
                call(
                    &client,
                    Method::POST,
                    "/auth/v1/roles",
                    Some(serde_json::json!({ "name": name, "allow": rules })),
                )
                .await?;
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
                let apps = parse_app(&apps)?;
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
        Command::Upgrade { action } => match action {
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
                let bytes = std::fs::read(&file)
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
            UpgradeAction::Check { kind, current } => upgrade_check(&client, &kind, &current).await,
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
async fn upgrade_check(client: &Client, kind: &str, current: &str) -> Result<String> {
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
                "no upgrade: {current} -> {target} crosses a MAJOR boundary; a major upgrade requires manual migration (see docs/versioning.md)"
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
    let jwt_pems = fetch_jwt_certs(client).await?;
    // Fail-closed: an unverifiable signature aborts with an error, never "upgrade available".
    pw_upgrade::verify_artifact(&jwt_pems, &bytes, &meta.signature)?;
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
    let encoded = meta
        .location
        .strip_prefix("inline:")
        .ok_or_else(|| {
            Error::internal("artifact is not inline; external retrieval not supported here")
        })?;
    base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|error| Error::internal(format!("decode inline artifact: {error}")))
}

/// Fetch the cluster's active CA JWT public keys (for verifying artifact signatures).
async fn fetch_jwt_certs(client: &Client) -> Result<Vec<String>> {
    let out = client
        .do_with_headers(
            Method::GET,
            "/auth/v1/ca/certs",
            &[],
            &[("x-ca-type", "jwt")],
        )
        .await?
        .into_result()?;
    let v: serde_json::Value = serde_json::from_slice(&out)
        .map_err(|e| Error::internal(format!("decode jwt certs: {e}")))?;
    let certs = v
        .get("certs")
        .and_then(|c| c.as_array())
        .ok_or_else(|| Error::internal("jwt cert response missing certs array"))?;
    certs
        .iter()
        .map(|cert| {
            cert.as_str()
                .map(String::from)
                .ok_or_else(|| Error::internal("jwt cert response contains a non-string cert"))
        })
        .collect()
}

/// Build an admin API client that presents the admin certificate via mTLS through the proxy. When
/// `--ca` is given the CA is pinned to exactly that file; otherwise it is trust-on-first-use fetched
/// (like the agents), pinning all active CA certs.
/// Handle `pathwardctl import`. The dry-run prints the translation plan and touches no cluster;
/// `--apply` then creates each mapped role via the admin API, continuing past a per-role failure and
/// reporting a non-zero result if any failed (specs/teleport-import; REQ-181/182/183).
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

    if !apply {
        return Ok(format!(
            "dry run: {} role(s) would be created; re-run with --apply to create them",
            plan.roles.len()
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

async fn admin_client(cli: &Cli) -> Result<Client> {
    let cert_path = cli
        .cert
        .as_ref()
        .ok_or_else(|| Error::bad_parameter("--cert is required for this command"))?;
    let key_path = cli
        .key
        .as_ref()
        .ok_or_else(|| Error::bad_parameter("--key is required for this command"))?;
    let cert = std::fs::read_to_string(cert_path)
        .map_err(|e| Error::not_found(format!("read admin cert {}: {e}", cert_path.display())))?;
    let key = std::fs::read_to_string(key_path)
        .map_err(|e| Error::not_found(format!("read admin key {}: {e}", key_path.display())))?;
    let ca_pem = match &cli.ca {
        // Pinned CA: trust exactly this file, no TOFU fetch.
        Some(path) => std::fs::read_to_string(path)
            .map_err(|e| Error::not_found(format!("read ca {}: {e}", path.display())))?,
        // Trust-on-first-use: fetch the cluster CA over an unauthenticated bootstrap connection.
        None => {
            let boot = Client::new(&cli.proxy_addr, None, None)?;
            let ca_resp = boot
                .do_req(Method::GET, "/auth/v1/ca/certs", &[])
                .await?
                .into_result()?;
            let ca_json: serde_json::Value = serde_json::from_slice(&ca_resp)
                .map_err(|e| Error::internal(format!("ca certs decode: {e}")))?;
            ca_json
                .get("certs")
                .and_then(|c| c.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str())
                        .collect::<Vec<_>>()
                        .join("\n")
                })
                .unwrap_or_default()
        }
    };
    if ca_pem.trim().is_empty() {
        return Err(Error::unavailable("no cluster CA certificates available"));
    }
    Client::with_identity(&cli.proxy_addr, &cert, &key, ca_pem.as_bytes())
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

#[cfg(test)]
mod tests {
    use super::*;
    use pw_test_support::TestResult;

    #[test]
    fn migration_guide_references_only_real_cli_flags() {
        // The guide is compiled in, so it must exist; every pathwardctl invocation it documents must
        // actually parse, and the guide must name those flags — guarding against doc drift.
        let guide = include_str!("../../../docs/migrating-from-teleport.md");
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
        let rules =
            parse_allow_rules(&["app,node:read,list".to_string(), "node:ssh".to_string()])?;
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
        ])
        ?;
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
}

/// Documentation drift-check harness (design OKF-7HSSHFN9RMD5, tasks 1–6).
///
/// The v1.0 documentation set makes concrete claims about the software — CLI flags/commands,
/// `PATHWARD_*` configuration keys, and `/auth/v1/*` routes. These tests derive the *real* surface
/// from the code that defines it (clap introspection + `include_str!` source scans) and assert that
/// every claim a document makes is backed by that surface, so a renamed flag or removed route breaks
/// the docs test instead of silently misleading a reader.
///
/// This is a `#[cfg(test)]` module placed after the first `#[cfg(test)]` in the file so the no-panic
/// gate's scan boundary (which stops at the first such marker) is preserved; it must not move above
/// production code.
#[cfg(test)]
mod doc_drift {
    use super::Cli;
    use clap::CommandFactory;
    use std::collections::BTreeSet;

    /// Return candidate tokens found *only* inside fenced code blocks (```` ``` ````) and inline-code
    /// spans (`` ` ``) of a Markdown document. Prose outside code formatting is ignored, so a document
    /// may describe an absent capability in plain text without tripping a drift check.
    fn code_tokens(md: &str) -> Vec<String> {
        let mut code = String::new();
        let mut in_fence = false;
        for segment in md.split("```") {
            if in_fence {
                code.push('\n');
                code.push_str(segment);
            } else {
                // Outside fences, the odd-indexed backtick-delimited spans are inline code.
                let mut in_span = false;
                for span in segment.split('`') {
                    if in_span {
                        code.push('\n');
                        code.push_str(span);
                    }
                    in_span = !in_span;
                }
            }
            in_fence = !in_fence;
        }
        code.split(|c: char| {
            !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '/' | ':' | '.'))
        })
        .map(|t| t.trim_matches(|c| matches!(c, '.' | ':')))
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .collect()
    }

    /// Tokens a document references that look like CLI flags (`--foo`) or route paths.
    fn referenced(tokens: &[String], pred: impl Fn(&str) -> bool) -> BTreeSet<String> {
        tokens
            .iter()
            .filter(|t| pred(t))
            .cloned()
            .collect::<BTreeSet<_>>()
    }

    /// The real `PATHWARD…` environment-variable identifiers that appear as literals in the given
    /// source text(s). Matches `PATHWARD` followed by `[A-Za-z0-9_]*` (server vars are uppercase).
    fn env_vars_in(sources: &[&str]) -> BTreeSet<String> {
        let mut set = BTreeSet::new();
        for src in sources {
            let bytes = src.as_bytes();
            let mut i = 0;
            while let Some(pos) = src[i..].find("PATHWARD") {
                let start = i + pos;
                let mut end = start + "PATHWARD".len();
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                {
                    end += 1;
                }
                set.insert(src[start..end].to_string());
                i = end.max(start + 1);
            }
        }
        set
    }

    /// The real route paths registered via `.route("…", …)` in an axum router source (handles the
    /// multi-line `.route(\n  "…"` form).
    fn auth_routes_in(src: &str) -> BTreeSet<String> {
        let mut set = BTreeSet::new();
        let mut i = 0;
        while let Some(pos) = src[i..].find(".route(") {
            let after = i + pos + ".route(".len();
            if let Some(qrel) = src[after..].find('"') {
                let qstart = after + qrel + 1;
                if let Some(qend) = src[qstart..].find('"') {
                    set.insert(src[qstart..qstart + qend].to_string());
                    i = qstart + qend + 1;
                    continue;
                }
            }
            i = after;
        }
        set
    }

    /// The `--long` flags that appear as string literals (`"--foo"`) in a source file. Used to derive
    /// `pathward-server`'s flag surface, which is matched against `std::env::args()` rather than parsed
    /// by clap (its only flag is `--dev`).
    fn quoted_long_flags_in(src: &str) -> BTreeSet<String> {
        let mut set = BTreeSet::new();
        let mut i = 0;
        while let Some(p) = src[i..].find("\"--") {
            let start = i + p + 1;
            match src[start..].find('"') {
                Some(qend) => {
                    set.insert(src[start..start + qend].to_string());
                    i = start + qend + 1;
                }
                None => break,
            }
        }
        set
    }

    /// Walk the `pathwardctl` clap command tree, returning (subcommand names + `--long` flags, env
    /// variable names declared via `env = "…"`).
    fn cli_command_set() -> (BTreeSet<String>, BTreeSet<String>) {
        fn walk(cmd: &clap::Command, names: &mut BTreeSet<String>, envs: &mut BTreeSet<String>) {
            for arg in cmd.get_arguments() {
                if let Some(long) = arg.get_long() {
                    names.insert(format!("--{long}"));
                }
                if let Some(env) = arg.get_env() {
                    envs.insert(env.to_string_lossy().into_owned());
                }
            }
            for sub in cmd.get_subcommands() {
                names.insert(sub.get_name().to_string());
                walk(sub, names, envs);
            }
        }
        let (mut names, mut envs) = (BTreeSet::new(), BTreeSet::new());
        walk(&Cli::command(), &mut names, &mut envs);
        (names, envs)
    }

    // ----- helper unit tests (task 1.2) -----

    #[test]
    fn code_tokens_scans_only_code_formatted_text() {
        let md = "Prose names --ghost and PATHWARD_GHOST but not in code.\n\n\
                  Here is `--real-flag` and `PATHWARD_REAL`.\n\n\
                  ```\npathward-server --dev PATHWARD_DEV=true\n```\n";
        let tokens = code_tokens(md);
        assert!(tokens.contains(&"--real-flag".to_string()));
        assert!(tokens.contains(&"PATHWARD_REAL".to_string()));
        assert!(tokens.contains(&"--dev".to_string()));
        assert!(tokens.contains(&"PATHWARD_DEV".to_string()));
        // Prose (outside backticks/fences) is never scanned.
        assert!(!tokens.contains(&"--ghost".to_string()));
        assert!(!tokens.contains(&"PATHWARD_GHOST".to_string()));
    }

    #[test]
    fn env_vars_in_finds_real_and_not_fabricated() {
        let src = r#"let a = env_or("PATHWARD_AUTH_LISTEN_ADDR", "x"); let b = "PATHWARD_JOIN_K8S_JWKS";"#;
        let set = env_vars_in(&[src]);
        assert!(set.contains("PATHWARD_AUTH_LISTEN_ADDR"));
        assert!(set.contains("PATHWARD_JOIN_K8S_JWKS"));
        assert!(!set.contains("PATHWARD_NOPE"));
    }

    #[test]
    fn auth_routes_in_handles_inline_and_multiline() {
        let src = "r.route(\"/auth/v1/roles\", post(h))\n .route(\n    \"/auth/v1/issue/mfa\",\n post(m))";
        let set = auth_routes_in(src);
        assert!(set.contains("/auth/v1/roles"));
        assert!(set.contains("/auth/v1/issue/mfa"));
        assert!(!set.contains("/auth/v1/nope"));
    }

    #[test]
    fn cli_command_set_reflects_real_parser() {
        let (names, envs) = cli_command_set();
        assert!(names.contains("import"), "import subcommand missing");
        assert!(names.contains("--from-teleport"), "--from-teleport missing");
        assert!(names.contains("--apply"));
        assert!(envs.contains("PATHWARDCTL_CERT"), "clap env not collected");
        assert!(!names.contains("--nonexistent"));
    }

    // ----- per-document drift checks (tasks 2–6) -----

    /// Every `pathwardctl` flag the comparison page names in code must be a real flag/command
    /// (REQ-191). Foreign CLI tokens shown for contrast are kept in prose, not code spans.
    #[test]
    fn vs_teleport_references_only_real_cli() {
        let doc = include_str!("../../../docs/pathwarden-vs-teleport.md");
        let (real, _) = cli_command_set();
        let claimed = referenced(&code_tokens(doc), |t| t.starts_with("--"));
        let unknown: Vec<_> = claimed.difference(&real).cloned().collect();
        assert!(
            unknown.is_empty(),
            "vs-teleport names unknown flags: {unknown:?}"
        );
    }

    const SERVER_SRC: &str = include_str!("../../pathward-server/src/main.rs");
    const AUTH_ROUTER_SRC: &str = include_str!("../../../services/auth/src/lib.rs");

    /// Every `PATHWARD_*` variable the quickstart names in code must be read by the server or declared
    /// by the CLI (REQ-195).
    #[test]
    fn quickstart_env_vars_all_read() {
        let doc = include_str!("../../../docs/quickstart.md");
        let (_, cli_env) = cli_command_set();
        let mut real = env_vars_in(&[SERVER_SRC]);
        real.extend(cli_env);
        let claimed = referenced(&code_tokens(doc), |t| t.starts_with("PATHWARD"));
        let unknown: Vec<_> = claimed.difference(&real).cloned().collect();
        assert!(
            unknown.is_empty(),
            "quickstart names unread env vars: {unknown:?}"
        );
    }

    /// Every flag the quickstart names in code must be a real `pathwardctl` flag/command or the
    /// server's `--dev` flag (REQ-192, REQ-194).
    #[test]
    fn quickstart_commands_all_parse() {
        let doc = include_str!("../../../docs/quickstart.md");
        let (mut real, _) = cli_command_set();
        real.extend(quoted_long_flags_in(SERVER_SRC));
        let claimed = referenced(&code_tokens(doc), |t| t.starts_with("--"));
        let unknown: Vec<_> = claimed.difference(&real).cloned().collect();
        assert!(
            unknown.is_empty(),
            "quickstart names unknown flags: {unknown:?}"
        );
    }

    /// Every `PATHWARD_*` variable the admin guide names in code must be a real direct-read server
    /// variable or a CLI-declared one (REQ-196, REQ-200). Section-override config (e.g. recording) is
    /// documented via TOML section blocks, which are not `PATHWARD`-prefixed and so not checked here.
    #[test]
    fn admin_guide_env_vars_all_read() {
        let doc = include_str!("../../../docs/admin-guide.md");
        let (_, cli_env) = cli_command_set();
        let mut real = env_vars_in(&[SERVER_SRC]);
        real.extend(cli_env);
        let claimed = referenced(&code_tokens(doc), |t| t.starts_with("PATHWARD"));
        let unknown: Vec<_> = claimed.difference(&real).cloned().collect();
        assert!(
            unknown.is_empty(),
            "admin guide names unread env vars: {unknown:?}"
        );
    }

    /// Every `/auth/v1/*` route the admin guide names in code must be registered by the auth router
    /// (REQ-197, REQ-198, REQ-199, REQ-200).
    #[test]
    fn admin_guide_routes_all_exist() {
        let doc = include_str!("../../../docs/admin-guide.md");
        let real = auth_routes_in(AUTH_ROUTER_SRC);
        let claimed = referenced(&code_tokens(doc), |t| t.starts_with("/auth/"));
        let unknown: Vec<_> = claimed.difference(&real).cloned().collect();
        assert!(
            unknown.is_empty(),
            "admin guide names unknown routes: {unknown:?}"
        );
    }

    /// Markdown link targets (`](target)`) found in a document.
    fn md_link_targets(md: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut rest = md;
        while let Some(open) = rest.find("](") {
            let after = &rest[open + 2..];
            match after.find(')') {
                Some(close) => {
                    out.push(after[..close].to_string());
                    rest = &after[close + 1..];
                }
                None => break,
            }
        }
        out
    }

    /// Every in-`docs/` Markdown link the index names must resolve to a file that exists. Existence is
    /// proven at compile time by `include_str!`; links leaving `docs/` (`../…`) are validated as real
    /// repo files elsewhere and skipped here (REQ-208).
    #[test]
    fn docs_index_links_resolve() {
        let index = include_str!("../../../docs/README.md");
        let existing: BTreeSet<&str> = [
            ("quickstart.md", include_str!("../../../docs/quickstart.md")),
            (
                "admin-guide.md",
                include_str!("../../../docs/admin-guide.md"),
            ),
            (
                "threat-model.md",
                include_str!("../../../docs/threat-model.md"),
            ),
            (
                "pathwarden-vs-teleport.md",
                include_str!("../../../docs/pathwarden-vs-teleport.md"),
            ),
            (
                "migrating-from-teleport.md",
                include_str!("../../../docs/migrating-from-teleport.md"),
            ),
            ("saml.md", include_str!("../../../docs/saml.md")),
            ("load-soak.md", include_str!("../../../docs/load-soak.md")),
            ("versioning.md", include_str!("../../../docs/versioning.md")),
        ]
        .iter()
        .map(|(n, _)| *n)
        .collect();
        for target in md_link_targets(index) {
            let name = target.trim_start_matches("./");
            if name.ends_with(".md") && !name.contains('/') {
                assert!(existing.contains(name), "index links missing doc: {name}");
            }
        }
    }
}
