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

#[derive(Parser)]
#[command(name = "pathwardctl", about = "pathwarden admin CLI")]
struct Cli {
    /// Proxy address (host:port) — the mTLS ingress the admin CLI reaches the cluster through.
    #[arg(long, default_value = "127.0.0.1:443", env = "PATHWARDCTL_PROXY_ADDR")]
    proxy_addr: String,
    /// Path to the admin certificate PEM.
    #[arg(long, env = "PATHWARDCTL_CERT")]
    cert: PathBuf,
    /// Path to the admin private key PEM (presented with the cert for mTLS).
    #[arg(long, env = "PATHWARDCTL_KEY")]
    key: PathBuf,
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
    /// Manage agent/service auto-upgrades (advertise versions, register signed artifacts).
    Upgrade {
        #[command(subcommand)]
        action: UpgradeAction,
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

/// Parse `--app name=uri` entries into the relay-provisioning `apps` JSON array.
fn parse_app(apps: &[String]) -> Result<serde_json::Value> {
    let mut out = Vec::new();
    for a in apps {
        let (name, uri) = a.split_once('=').ok_or_else(|| {
            Error::bad_parameter(format!("invalid --app '{a}' (want name=uri)"))
        })?;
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
        let resources: Vec<&str> = res.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
        let actions: Vec<&str> = acts.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
        if resources.is_empty() || actions.is_empty() {
            return Err(Error::bad_parameter(format!(
                "invalid --allow '{spec}' (need at least one resource and action)"
            )));
        }
        rules.push(serde_json::json!({ "resources": resources, "actions": actions }));
    }
    if rules.is_empty() {
        return Err(Error::bad_parameter("role create needs at least one --allow rule"));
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
                call(&client, Method::DELETE, &format!("/auth/v1/locks/{user}"), None).await?;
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
                call(&client, Method::DELETE, &format!("/auth/v1/pathways/{id}"), None).await?;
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
                call(&client, Method::GET, "/auth/v1/federation/remote_clusters", None).await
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
                call(&client, Method::DELETE, &format!("/auth/v1/roles/{name}"), None).await?;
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
                call(&client, Method::GET, &format!("/auth/v1/upgrades/versions/{kind}"), None).await
            }
            UpgradeAction::Check { kind, current } => upgrade_check(&client, &kind, &current).await,
        },
    }
}

/// Exercise the agent decide-and-verify path: fetch the target version, decide via
/// `pw_upgrade::should_upgrade`, then fetch the artifact + CA JWT public keys and verify the cluster
/// signature (fail-closed). Prints a human-readable result.
async fn upgrade_check(client: &Client, kind: &str, current: &str) -> Result<String> {
    let tv_body = call(client, Method::GET, &format!("/auth/v1/upgrades/versions/{kind}"), None).await?;
    let version = match interpret_target(&tv_body, current)? {
        TargetDecision::None => return Ok(format!("no target version advertised for {kind}")),
        TargetDecision::UpToDate(v) => return Ok(format!("up to date ({current} == {v})")),
        TargetDecision::Upgrade(v) => v,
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
enum TargetDecision {
    /// No target version is advertised for this kind.
    None,
    /// Already at the target version (`current == target`).
    UpToDate(String),
    /// Should upgrade to the given target version.
    Upgrade(String),
}

/// Interpret a fetched `/upgrades/versions/<kind>` body (a JSON `TargetVersion` or `null`) against the
/// agent's `current` version, without any network I/O.
fn interpret_target(tv_json: &str, current: &str) -> Result<TargetDecision> {
    let tv: Option<pw_upgrade::TargetVersion> = serde_json::from_str(tv_json)
        .map_err(|e| Error::internal(format!("decode target version: {e}")))?;
    let Some(tv) = tv else {
        return Ok(TargetDecision::None);
    };
    if pw_upgrade::should_upgrade(true, current, &tv.version) {
        Ok(TargetDecision::Upgrade(tv.version))
    } else {
        Ok(TargetDecision::UpToDate(tv.version))
    }
}

/// Decode an inline artifact's bytes from its metadata `location` (`inline:<base64>`); an external
/// reference is not retrievable here.
fn decode_inline_artifact(meta: &pw_upgrade::ArtifactMeta) -> Result<Vec<u8>> {
    meta.location
        .strip_prefix("inline:")
        .and_then(|b| base64::engine::general_purpose::STANDARD.decode(b).ok())
        .ok_or_else(|| Error::internal("artifact is not inline; external retrieval not supported here"))
}

/// Fetch the cluster's active CA JWT public keys (for verifying artifact signatures).
async fn fetch_jwt_certs(client: &Client) -> Result<Vec<String>> {
    let out = client
        .do_with_headers(Method::GET, "/auth/v1/ca/certs", &[], &[("x-ca-type", "jwt")])
        .await?
        .into_result()?;
    let v: serde_json::Value =
        serde_json::from_slice(&out).map_err(|e| Error::internal(format!("decode jwt certs: {e}")))?;
    Ok(v
        .get("certs")
        .and_then(|c| c.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default())
}

/// Build an admin API client that presents the admin certificate via mTLS through the proxy. When
/// `--ca` is given the CA is pinned to exactly that file; otherwise it is trust-on-first-use fetched
/// (like the agents), pinning all active CA certs.
async fn admin_client(cli: &Cli) -> Result<Client> {
    let cert = std::fs::read_to_string(&cli.cert)
        .map_err(|e| Error::not_found(format!("read admin cert {}: {e}", cli.cert.display())))?;
    let key = std::fs::read_to_string(&cli.key)
        .map_err(|e| Error::not_found(format!("read admin key {}: {e}", cli.key.display())))?;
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
                .map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join("\n"))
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
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn interpret_target_covers_none_uptodate_and_upgrade() {
        // A `null` body → no target advertised.
        assert!(matches!(
            interpret_target("null", "1.0.0").unwrap(),
            TargetDecision::None
        ));
        // Same version → up to date.
        let same = r#"{"kind":"relay","version":"1.0.0"}"#;
        assert!(matches!(
            interpret_target(same, "1.0.0").unwrap(),
            TargetDecision::UpToDate(v) if v == "1.0.0"
        ));
        // Different version → upgrade.
        let diff = r#"{"kind":"relay","version":"1.1.0"}"#;
        assert!(matches!(
            interpret_target(diff, "1.0.0").unwrap(),
            TargetDecision::Upgrade(v) if v == "1.1.0"
        ));
        // Unknown current version never upgrades (treated as up to date), matching `should_upgrade`.
        assert!(matches!(
            interpret_target(diff, "").unwrap(),
            TargetDecision::UpToDate(_)
        ));
    }

    #[test]
    fn decode_inline_artifact_roundtrips_and_rejects_external() {
        let b64 = base64::engine::general_purpose::STANDARD.encode(b"hello");
        let inline = pw_upgrade::ArtifactMeta {
            kind: "relay".into(),
            version: "1.0.0".into(),
            signature: "sig".into(),
            size: 5,
            location: format!("inline:{b64}"),
        };
        assert_eq!(decode_inline_artifact(&inline).unwrap(), b"hello");
        // An external reference is not retrievable by this command → error, not a silent empty.
        let external = pw_upgrade::ArtifactMeta {
            location: "url:https://example.com/relay".into(),
            ..inline
        };
        assert!(decode_inline_artifact(&external).is_err());
    }

    #[test]
    fn parse_allow_rules_builds_expected_json() {
        let rules = parse_allow_rules(&["app:read".to_string()]).unwrap();
        assert_eq!(
            rules,
            serde_json::json!([{ "resources": ["app"], "actions": ["read"] }])
        );
        // Multiple resources/actions and multiple rules.
        let rules =
            parse_allow_rules(&["app,node:read,list".to_string(), "node:ssh".to_string()]).unwrap();
        assert_eq!(
            rules,
            serde_json::json!([
                { "resources": ["app", "node"], "actions": ["read", "list"] },
                { "resources": ["node"], "actions": ["ssh"] },
            ])
        );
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
    fn parse_app_builds_expected_json() {
        let v = parse_app(&["echo=tcp://127.0.0.1:9000".to_string()]).unwrap();
        assert_eq!(
            v,
            serde_json::json!([{ "name": "echo", "uri": "tcp://127.0.0.1:9000", "tcp_ports": [] }])
        );
        // Multiple apps.
        let v = parse_app(&[
            "echo=tcp://h:1".to_string(),
            "web=http://h:8080".to_string(),
        ])
        .unwrap();
        assert_eq!(v.as_array().map(|a| a.len()), Some(2));
    }

    #[test]
    fn parse_app_rejects_bad_specs() {
        assert!(parse_app(&[]).is_err());
        assert!(parse_app(&["no-equals".to_string()]).is_err());
        assert!(parse_app(&["=uri".to_string()]).is_err());
        assert!(parse_app(&["name=".to_string()]).is_err());
    }
}
