//! `pathwardctl` — admin CLI for pathwarden (Requirement 22.1-2).
//!
//! Talks to the Auth Service (plain HTTP; on a trusted network or via the proxy's `pathward-auth`
//! tunnel in production) using an admin certificate read from a PEM file, presented as
//! `Authorization: Bearer <base64(DER)>`. Supports lock management, CA rotation, and audit search.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use base64::Engine;
use clap::{Parser, Subcommand};
use pw_errs::{Error, Result};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(name = "pathwardctl", about = "pathwarden admin CLI")]
struct Cli {
    /// Auth service address (host:port).
    #[arg(long, default_value = "127.0.0.1:3025")]
    auth_addr: String,
    /// Path to the admin certificate PEM.
    #[arg(long, env = "PATHWARDCTL_CERT")]
    cert: PathBuf,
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
    let bearer = read_bearer(&cli.cert)?;
    let base = format!("http://{}/auth/v1", cli.auth_addr);
    let client = reqwest::Client::new();

    match cli.command {
        Command::Lock { action } => match action {
            LockAction::Create { user, reason } => {
                let body = serde_json::json!({"target": user, "reason": reason});
                send(
                    client
                        .post(format!("{base}/locks"))
                        .header("authorization", &bearer)
                        .json(&body),
                )
                .await?;
                Ok(format!("locked {user}"))
            }
            LockAction::Delete { user } => {
                send(
                    client
                        .delete(format!("{base}/locks/{user}"))
                        .header("authorization", &bearer),
                )
                .await?;
                Ok(format!("unlocked {user}"))
            }
        },
        Command::Ca { action } => match action {
            CaAction::Rotate { ca_type } => {
                let body = serde_json::json!({"ca_type": ca_type});
                send(
                    client
                        .post(format!("{base}/ca/rotate"))
                        .header("authorization", &bearer)
                        .json(&body),
                )
                .await?;
                Ok(format!("rotated {ca_type} CA"))
            }
        },
        Command::Audit { kind, limit } => {
            let mut req = client
                .get(format!("{base}/audit"))
                .header("authorization", &bearer)
                .query(&[("limit", limit.to_string())]);
            if let Some(k) = kind {
                req = req.query(&[("kind", k)]);
            }
            let body = send(req).await?;
            Ok(body)
        }
        Command::Pathway { action } => match action {
            PathwayAction::List => {
                let body = send(
                    client
                        .get(format!("{base}/pathways"))
                        .header("authorization", &bearer),
                )
                .await?;
                Ok(body)
            }
            PathwayAction::Delete { id } => {
                send(
                    client
                        .delete(format!("{base}/pathways/{id}"))
                        .header("authorization", &bearer),
                )
                .await?;
                Ok(format!("deleted pathway {id}"))
            }
        },
        Command::Federation { action } => match action {
            FederationAction::Token { ttl_secs } => {
                let body = serde_json::json!({ "ttl_secs": ttl_secs });
                let resp = send(
                    client
                        .post(format!("{base}/federation/tokens"))
                        .header("authorization", &bearer)
                        .json(&body),
                )
                .await?;
                Ok(resp)
            }
            FederationAction::Ls => {
                let body = send(
                    client
                        .get(format!("{base}/federation/remote_clusters"))
                        .header("authorization", &bearer),
                )
                .await?;
                Ok(body)
            }
            FederationAction::Rm { name } => {
                send(
                    client
                        .delete(format!("{base}/federation/remote_clusters/{name}"))
                        .header("authorization", &bearer),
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
                let body = serde_json::json!({
                    "name": name,
                    "root_proxy_addr": root_addr,
                    "tunnel_addr": tunnel_addr,
                    "token": token,
                    "role_map": role_map,
                });
                send(
                    client
                        .post(format!("{base}/federation/trusted"))
                        .header("authorization", &bearer)
                        .json(&body),
                )
                .await?;
                Ok(format!("established trust with root {name}"))
            }
            FederationAction::Trusted => {
                let body = send(
                    client
                        .get(format!("{base}/federation/trusted"))
                        .header("authorization", &bearer),
                )
                .await?;
                Ok(body)
            }
            FederationAction::Untrust { name } => {
                send(
                    client
                        .delete(format!("{base}/federation/trusted/{name}"))
                        .header("authorization", &bearer),
                )
                .await?;
                Ok(format!("removed trust in root {name}"))
            }
        },
        Command::Role { action } => match action {
            RoleAction::Create { name, allow } => {
                let rules = parse_allow_rules(&allow)?;
                let body = serde_json::json!({ "name": name, "allow": rules });
                send(
                    client
                        .post(format!("{base}/roles"))
                        .header("authorization", &bearer)
                        .json(&body),
                )
                .await?;
                Ok(format!("created role {name}"))
            }
            RoleAction::Ls => {
                let body = send(
                    client.get(format!("{base}/roles")).header("authorization", &bearer),
                )
                .await?;
                Ok(body)
            }
            RoleAction::Rm { name } => {
                send(
                    client.delete(format!("{base}/roles/{name}")).header("authorization", &bearer),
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
                // Flatten repeatable + comma-separated roles.
                let roles: Vec<String> = roles
                    .iter()
                    .flat_map(|r| r.split(','))
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                let apps = parse_app(&apps)?;
                let body = serde_json::json!({
                    "node_name": node_name,
                    "roles": roles,
                    "apps": apps,
                    "ttl_secs": ttl_secs,
                });
                let resp = send(
                    client
                        .post(format!("{base}/relays"))
                        .header("authorization", &bearer)
                        .json(&body),
                )
                .await?;
                Ok(resp)
            }
            RelayAction::Ls => {
                let body = send(
                    client
                        .get(format!("{base}/relays/defs"))
                        .header("authorization", &bearer),
                )
                .await?;
                Ok(body)
            }
        },
    }
}

/// Read a PEM certificate and format it as an `Authorization: Bearer <base64(DER)>` value.
fn read_bearer(cert_path: &PathBuf) -> Result<String> {
    let pem = std::fs::read_to_string(cert_path)
        .map_err(|e| Error::not_found(format!("read cert {}: {e}", cert_path.display())))?;
    let der = pw_ca::pem_to_der(&pem)?;
    Ok(format!(
        "Bearer {}",
        base64::engine::general_purpose::STANDARD.encode(der)
    ))
}

/// Send a request, returning the body on 2xx or a status-specific error otherwise.
async fn send(req: reqwest::RequestBuilder) -> Result<String> {
    let resp = req
        .send()
        .await
        .map_err(|e| Error::unavailable(format!("request failed: {e}")))?;
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    if status.is_success() {
        Ok(body)
    } else if status.as_u16() == 403 {
        Err(Error::access_denied(body))
    } else if status.as_u16() == 401 {
        Err(Error::unauthenticated(body))
    } else {
        Err(Error::internal(format!("status {status}: {body}")))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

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
