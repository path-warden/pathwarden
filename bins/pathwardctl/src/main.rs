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
