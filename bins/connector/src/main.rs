//! `connector` — the pathwarden machine/workload identity agent (Requirement 7).
//!
//! Joins once (or restores persisted credentials), then renews the existing bot identity and
//! publishes scoped application credentials. Signed finite trust is refreshed through independently
//! enrolled recovery transport; expired authority never falls back to static roots or token rejoin.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use clap::Parser;
use pw_authclient::workload_enrollment::{WorkloadEnrollmentRequest, WorkloadRenewalRequest};
use pw_connector::applications::ApplicationTarget;
use pw_connector::identity::IdentityClient;
use pw_connector::supervisor::{
    validate_initial_bot_credentials, CredentialPublisher, CredentialSupervisor,
    CredentialSupervisorConfig, ForwardBinding, HealthPublisher, RenewalPolicy, SupervisorExit,
};
use pw_connector::workload_enrollment::WorkloadEnrollmentStore;
use pw_connector::{CredentialStore, StartupAction};
use pw_errs::{Error, Result};
use pw_lifecycle::{ConnectionState, CredentialState, LifecycleStatus, ReadinessReason};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, SystemTime};
use tokio_util::sync::CancellationToken;

mod config;
mod workload;
use config::{load_connector_config, resolve_connector, ConnectorConfig, ConnectorOverrides};

#[derive(Parser)]
#[command(name = "connector", about = "pathwarden machine identity agent")]
struct Cli {
    /// Path to a YAML config file (the source of truth; CLI flags below override individual fields).
    #[arg(long)]
    config: Option<String>,
    /// Proxy address (host:port). Overrides config `proxy_addr`.
    #[arg(long)]
    proxy_addr: Option<String>,
    /// Root CA PEM file used to verify the proxy before enrollment.
    #[arg(long, env = "PATHWARD_ROOT_CA")]
    ca: Option<String>,
    /// Join token (secret — never read from the config file).
    #[arg(long, env = "PATHWARD_JOIN_TOKEN")]
    token: Option<String>,
    /// Bot identity to join as. Overrides config `bot_name`.
    #[arg(long)]
    bot_name: Option<String>,
    /// Directory to write credentials into. Overrides config `destination_dir`.
    #[arg(long)]
    dest_dir: Option<String>,
    /// App to serve, as `name:role1,role2` (repeatable). Any given replace config `apps`.
    #[arg(long = "app")]
    apps: Vec<String>,
    /// Renewal interval in seconds. Overrides config `renew_secs`.
    #[arg(long)]
    renew_secs: Option<u64>,
    /// Keep unaffected application sessions available while another application retries.
    #[arg(long, action = clap::ArgAction::Set)]
    resilient_sessions: Option<bool>,
    /// Local forward as `app=host:port` (repeatable). Binds a local plain-TCP listener and bridges
    /// each connection through the cluster (proxy-app) using that app's issued certificate, so a
    /// service in front of the connector reaches the relay-hosted resource with no TLS awareness.
    /// Any given replace config `forwards`.
    #[arg(long = "forward")]
    forwards: Vec<String>,
    /// SNI to present to the proxy on the forward path. Overrides config `proxy_sni`.
    #[arg(long)]
    proxy_sni: Option<String>,
    /// Run a single join+save then exit (for testing).
    #[arg(long, default_value_t = false)]
    once: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(clap::Subcommand)]
enum Command {
    /// Opt-in Kubernetes workload bot enrollment; leaves the legacy TCP join untouched.
    Workload {
        #[arg(long)]
        config: Option<String>,
        #[arg(long)]
        proxy_addr: Option<String>,
        #[arg(long)]
        ca: Option<String>,
        #[arg(long)]
        dest_dir: Option<String>,
        #[arg(long)]
        binding: Option<String>,
        #[arg(long)]
        join_token_file: Option<String>,
        #[arg(long)]
        issue_token_file: Option<String>,
        #[arg(long, default_value_t = false)]
        once: bool,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    if let Err(error) = pw_tls::install_crypto_provider() {
        eprintln!("error: {error}");
        return ExitCode::FAILURE;
    }
    if let Err(error) = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .try_init()
    {
        eprintln!("connector logging initialization failed: {error}");
        return ExitCode::FAILURE;
    }
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!("connector failed: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<()> {
    let cli = Cli::parse();
    if let Some(Command::Workload {
        config,
        proxy_addr,
        ca,
        dest_dir,
        binding,
        join_token_file,
        issue_token_file,
        once,
    }) = cli.command
    {
        let file = config.as_deref().map(load_connector_config).transpose()?;
        let workload = file
            .as_ref()
            .and_then(|value| value.workload_enrollment.as_ref());
        let proxy_addr = proxy_addr
            .or_else(|| file.as_ref().and_then(|value| value.proxy_addr.clone()))
            .ok_or_else(|| Error::bad_parameter("workload proxy_addr is required"))?;
        let ca = ca
            .or_else(|| file.as_ref().and_then(|value| value.ca_pem.clone()))
            .ok_or_else(|| Error::bad_parameter("workload ca is required"))?;
        let dest_dir = dest_dir
            .or_else(|| {
                file.as_ref()
                    .and_then(|value| value.destination_dir.clone())
            })
            .ok_or_else(|| Error::bad_parameter("workload destination_dir is required"))?;
        let binding = binding
            .or_else(|| workload.map(|value| value.binding.clone()))
            .ok_or_else(|| Error::bad_parameter("workload binding is required"))?;
        let join_token_file = join_token_file
            .or_else(|| workload.map(|value| value.join_token_file.clone()))
            .ok_or_else(|| Error::bad_parameter("workload join_token_file is required"))?;
        let issue_token_file = issue_token_file
            .or_else(|| workload.map(|value| value.issue_token_file.clone()))
            .ok_or_else(|| Error::bad_parameter("workload issue_token_file is required"))?;
        let enrollment = config::WorkloadEnrollmentConfig {
            binding,
            join_token_file,
            issue_token_file,
            api: workload.and_then(|w| w.api.clone()),
        };
        return run_workload(proxy_addr, ca, dest_dir, enrollment, once).await;
    }
    let file = match &cli.config {
        Some(path) => load_connector_config(path)?,
        None => ConnectorConfig::default(),
    };
    if file
        .workload_enrollment
        .as_ref()
        .is_some_and(|w| w.api.is_some())
    {
        return Err(Error::bad_parameter(
            "workload_enrollment.api requires the workload subcommand",
        ));
    }
    let cfg = resolve_connector(
        file,
        ConnectorOverrides {
            proxy_addr: cli.proxy_addr,
            proxy_sni: cli.proxy_sni,
            ca_pem: cli.ca,
            bot_name: cli.bot_name,
            dest_dir: cli.dest_dir,
            renew_secs: cli.renew_secs,
            resilient_sessions: cli.resilient_sessions,
            apps: cli.apps,
            forwards: cli.forwards,
        },
    )?;

    let ca_pem = std::fs::read_to_string(&cfg.ca_pem)
        .map_err(|e| Error::not_found(format!("read CA {}: {e}", cfg.ca_pem)))?;
    let identity = IdentityClient::new(&cfg.proxy_addr, ca_pem);
    let store = CredentialStore::new(&cfg.dest_dir);
    let token = cli.token.ok_or_else(|| {
        Error::bad_parameter("--token or PATHWARD_JOIN_TOKEN is required for TCP mode")
    })?;
    let token_hash = hex_sha256(&token);
    let credentials = match store.startup_action(&token_hash, SystemTime::now())? {
        StartupAction::Join => {
            tracing::info!(bot = %cfg.bot_name, "joining");
            let joined = identity.join(&token, &cfg.bot_name).await?;
            validate_initial_bot_credentials(&joined, &cfg.bot_name, SystemTime::now())?;
            store.save(&joined)?;
            joined
        }
        StartupAction::Renew(existing) => {
            tracing::info!(bot = %cfg.bot_name, "loaded existing credentials");
            *existing
        }
    };

    let applications = cfg
        .apps
        .iter()
        .map(|(name, roles)| ApplicationTarget {
            name: name.clone(),
            roles: roles.clone(),
            output_dir: PathBuf::from(&cfg.dest_dir).join(name),
        })
        .collect();
    let forwards = cfg
        .forwards
        .iter()
        .map(|(application, listen_addr)| ForwardBinding {
            application: application.clone(),
            listen_addr: listen_addr.clone(),
            proxy_addr: cfg.proxy_addr.clone(),
            proxy_sni: cfg.proxy_sni.clone(),
        })
        .collect();
    let supervisor_config = CredentialSupervisorConfig {
        bot_name: cfg.bot_name,
        applications,
        forwards,
        renewal: RenewalPolicy::new(
            Duration::from_secs(cfg.renew_secs),
            Duration::from_secs(300),
        )?,
        resilient_sessions: cfg.resilient_sessions,
        exit_after_initialization: cli.once,
    };
    let initial_status = LifecycleStatus::new(
        ConnectionState::Starting,
        CredentialState::Valid,
        ReadinessReason::Starting,
    );
    let (health, mut status) = HealthPublisher::channel(initial_status);

    let shutdown = CancellationToken::new();
    let signal_shutdown = shutdown.clone();
    let signal = async move {
        #[cfg(unix)]
        {
            let mut term =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).map_err(
                    |error| Error::internal(format!("failed to install SIGTERM handler: {error}")),
                )?;
            tokio::select! {
                result = tokio::signal::ctrl_c() => {
                    result.map_err(|error| Error::internal(format!("failed to monitor shutdown signal: {error}")))?;
                }
                result = term.recv() => {
                    result.ok_or_else(|| Error::internal("SIGTERM handler stopped unexpectedly"))?;
                }
                _ = signal_shutdown.cancelled() => return Ok(()),
            }
            signal_shutdown.cancel();
            Ok(())
        }
        #[cfg(not(unix))]
        {
            tokio::select! {
                result = tokio::signal::ctrl_c() => {
                    result.map_err(|error| Error::internal(format!("failed to monitor shutdown signal: {error}")))?;
                    signal_shutdown.cancel();
                    Ok(())
                }
                _ = signal_shutdown.cancelled() => Ok(()),
            }
        }
    };

    let supervisor = CredentialSupervisor::new(
        supervisor_config,
        store,
        CredentialPublisher::new(credentials),
        health,
    );
    let running = supervisor.run(identity, shutdown.clone());
    tokio::pin!(running, signal);
    let mut status_open = true;
    let mut signal_result = Ok(());
    let supervisor_result = loop {
        tokio::select! {
            biased;
            result = &mut running => break result,
            result = &mut signal => {
                signal_result = result;
                shutdown.cancel();
                break (&mut running).await;
            }
            changed = status.changed(), if status_open => {
                status_open = changed.is_ok();
                if status_open {
                    let snapshot = *status.borrow_and_update();
                    tracing::info!(
                        connection = snapshot.connection_state().as_label(),
                        credential = snapshot.credential_state().as_label(),
                        readiness = snapshot.readiness_reason().as_label(),
                        "connector lifecycle changed"
                    );
                }
            }
        }
    };
    shutdown.cancel();
    signal_result?;
    match supervisor_result? {
        SupervisorExit::Shutdown => Ok(()),
        SupervisorExit::RetryExhausted {
            operation,
            attempts,
        } => Err(Error::unavailable(format!(
            "{operation:?} exhausted after {attempts} attempts"
        ))),
        SupervisorExit::PermanentFailure { operation, failure } => Err(Error::access_denied(
            format!("{operation:?} terminated: {failure:?}"),
        )),
    }
}

async fn run_workload(
    proxy_addr: String,
    ca_path: String,
    dest_dir: String,
    enrollment: config::WorkloadEnrollmentConfig,
    once: bool,
) -> Result<()> {
    let ca_pem = std::fs::read(&ca_path)
        .map_err(|error| Error::not_found(format!("read CA {ca_path}: {error}")))?;
    let store = WorkloadEnrollmentStore::new(&dest_dir);
    if let Some(api) = &enrollment.api {
        if once {
            return Err(Error::bad_parameter(
                "--once cannot supervise a Workload API",
            ));
        }
        workload::validate_config(api)?;
    }
    let mut state = store.load_or_generate(
        &enrollment.binding,
        &enrollment.join_token_file,
        &enrollment.issue_token_file,
    )?;
    loop {
        let client = match &state.cert_pem {
            Some(cert) => pw_authclient::Client::new_with_identity_pem(
                &proxy_addr,
                cert,
                &state.private_key_pem,
                &ca_pem,
            )?,
            None => pw_authclient::Client::new(&proxy_addr, None, &ca_pem)?,
        };
        let generation = state.generation.unwrap_or_default().to_be_bytes();
        let operation_id = pw_authclient::operation_key(
            "pathwarden.workload.enrollment",
            &[
                state.binding.as_bytes(),
                state.csr_pem.as_bytes(),
                &generation,
            ],
        );
        let response = match (&state.instance_id, state.generation) {
            (Some(instance_id), Some(generation)) => {
                let assertion_jwt = WorkloadEnrollmentStore::read_token(&state, false)?;
                client
                    .renew_workload(&WorkloadRenewalRequest {
                        binding: state.binding.clone(),
                        operation_id: operation_id.clone(),
                        assertion_jwt,
                        csr_pem: state.csr_pem.clone(),
                        instance_id: instance_id.clone(),
                        generation,
                        pod_uid: state.pod_uid.clone().ok_or_else(|| {
                            Error::bad_parameter("workload state missing pod UID")
                        })?,
                    })
                    .await
                    .map_err(|failure| {
                        Error::unavailable(format!("workload renewal: {failure:?}"))
                    })?
            }
            (None, None) => {
                let assertion_jwt = WorkloadEnrollmentStore::read_token(&state, false)?;
                client
                    .enroll_workload(&WorkloadEnrollmentRequest {
                        binding: state.binding.clone(),
                        operation_id: operation_id.clone(),
                        assertion_jwt,
                        csr_pem: state.csr_pem.clone(),
                    })
                    .await
                    .map_err(|failure| {
                        Error::unavailable(format!("workload enrollment: {failure:?}"))
                    })?
            }
            _ => return Err(Error::bad_parameter("incomplete workload enrollment state")),
        };
        validate_workload_response(&response, &state, &operation_id)?;
        state.instance_id = Some(response.instance_id);
        state.generation = Some(response.generation);
        state.pod_uid = Some(response.pod_uid);
        state.cert_pem = Some(response.cert_pem);
        state.expires_at = Some(response.expires_at);
        store.save(&state)?;
        if once {
            return Ok(());
        }
        let wait = state
            .expires_at
            .and_then(|expires| expires.duration_since(SystemTime::now()).ok())
            .unwrap_or_default()
            / 2;
        if let Some(api) = &enrollment.api {
            workload::serve_generation(
                &proxy_addr,
                &ca_pem,
                &state,
                api,
                wait,
                std::path::Path::new(&dest_dir),
            )
            .await?;
        } else {
            tokio::time::sleep(wait.max(Duration::from_secs(1))).await;
        }
    }
}

fn validate_workload_response(
    response: &pw_authclient::workload_enrollment::WorkloadEnrollmentResponse,
    state: &pw_connector::workload_enrollment::WorkloadEnrollmentState,
    operation_id: &str,
) -> Result<()> {
    if response.accepted_operation != operation_id
        || response.binding != state.binding
        || response.instance_id.trim().is_empty()
        || response.pod_uid.trim().is_empty()
        || response.cert_pem.trim().is_empty()
        || response.expires_at <= SystemTime::now()
        || state
            .instance_id
            .as_ref()
            .is_some_and(|current| current != &response.instance_id)
        || state
            .pod_uid
            .as_ref()
            .is_some_and(|current| current != &response.pod_uid)
        || state.generation.unwrap_or_default().checked_add(1) != Some(response.generation)
    {
        return Err(Error::access_denied("invalid workload enrollment response"));
    }
    let cert_der = pw_ca::pem_to_der(&response.cert_pem)?;
    let identity = pw_identity::parse_cert_der(&cert_der)?;
    if !identity.is_workload_parent()
        || !identity.renewable
        || identity.identity.roles != ["bot"]
        || identity.bot_instance.as_deref() != Some(response.instance_id.as_str())
        || identity.generation != Some(response.generation)
        || identity.not_after <= SystemTime::now()
    {
        return Err(Error::unauthenticated(
            "workload certificate does not match enrollment",
        ));
    }
    Ok(())
}

fn hex_sha256(s: &str) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, s.as_bytes());
    hex::encode(digest.as_ref())
}

/// Generated command reference and the documented-command check (REQ-386, REQ-387, REQ-405).
#[cfg(test)]
mod docs {
    use super::Cli;
    use clap::{CommandFactory, Parser};
    use std::path::PathBuf;

    const BIN: &str = "connector";
    const PACKAGE: &str = "pw-connector-bin";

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
