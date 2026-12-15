use http::Method;
use pw_authclient::Client;
use pw_errs::{Error, Result};
use serde_json::Value;
use std::path::PathBuf;

#[derive(clap::Subcommand)]
pub enum Action {
    /// Apply a workload identity definition from JSON or YAML. Updates require the current revision.
    Identity {
        #[command(subcommand)]
        action: IdentityAction,
    },
    /// Manage issuer bot enrollment records.
    Bot {
        #[command(subcommand)]
        action: BotAction,
    },
    /// Export the public SPIFFE workload trust bundle (never private signer material).
    Bundle {
        #[arg(long)]
        domain: String,
    },
    /// Inspect issuer signer, expiry and freshness state.
    Diagnostics {
        #[command(subcommand)]
        action: DiagnosticAction,
    },
    /// Run migration preflight without contacting Auth.
    Preflight {
        #[arg(long)]
        file: PathBuf,
    },
}

#[derive(clap::Subcommand)]
pub enum IdentityAction {
    Apply {
        #[arg(long)]
        file: PathBuf,
        /// Revision returned by inspect/list. Required for replacement and prevents stale writes.
        #[arg(long)]
        revision: Option<String>,
    },
    Inspect {
        #[arg(long)]
        name: String,
    },
    Ls,
    Rm {
        #[arg(long)]
        name: String,
        #[arg(long)]
        revision: String,
    },
}

#[derive(clap::Subcommand)]
pub enum BotAction {
    Provision {
        #[arg(long)]
        name: String,
        #[arg(long = "role")]
        roles: Vec<String>,
        #[arg(long)]
        binding: String,
    },
    Inspect {
        #[arg(long)]
        name: String,
    },
    Lock {
        #[arg(long)]
        name: String,
        #[arg(long)]
        reason: Option<String>,
    },
    /// Revoke one enrolled instance permanently; replacement requires a fresh pod.
    Revoke {
        #[arg(long)]
        name: String,
        #[arg(long)]
        binding: String,
        #[arg(long)]
        instance_id: String,
    },
    Reenroll {
        #[arg(long)]
        name: String,
        #[arg(long)]
        binding: String,
        #[arg(long)]
        instance_id: String,
    },
}

#[derive(clap::Subcommand)]
pub enum DiagnosticAction {
    Signer {
        #[arg(long)]
        domain: String,
    },
    Expiry {
        #[arg(long)]
        domain: String,
    },
    Freshness,
    /// Match an exact ID or revision in the newest 256 events of one indexed workload event kind.
    Audit {
        #[arg(long)]
        correlation: String,
        #[arg(long, default_value = "workload.bot.claim")]
        kind: String,
    },
}

pub fn preflight_offline(file: &std::path::Path) -> Result<String> {
    let input = std::fs::read_to_string(file)
        .map_err(|e| Error::not_found(format!("read migration file {}: {e}", file.display())))?;
    let report = crate::workload_preflight::parse_preflight(&input)?;
    crate::workload_preflight::render_report(&report)
}
pub async fn execute(client: &Client, action: Action) -> Result<String> {
    match action {
        Action::Identity { action } => identity(client, action).await,
        Action::Bot { action } => bot(client, action).await,
        Action::Bundle { domain } => {
            pw_rbac::workload::validate_trust_domain(&domain)
                .map_err(|_| Error::bad_parameter("invalid workload trust domain"))?;
            let bundle = client
                .workload_bundle(&domain)
                .await
                .map_err(|e| Error::unavailable(format!("workload bundle: {e:?}")))?;
            serde_json::to_string(&bundle)
                .map_err(|e| Error::internal(format!("encode bundle: {e}")))
        }
        Action::Diagnostics { action } => diagnostics(client, action).await,
        Action::Preflight { file } => preflight_offline(&file),
    }
}

async fn identity(client: &Client, action: IdentityAction) -> Result<String> {
    match action {
        IdentityAction::Apply { file, revision } => {
            let text = std::fs::read_to_string(&file).map_err(|e| {
                Error::not_found(format!("read definition {}: {e}", file.display()))
            })?;
            let definition: pw_rbac::workload::WorkloadIdentityDefinition =
                serde_yaml::from_str(&text)
                    .or_else(|_| serde_json::from_str(&text))
                    .map_err(|e| Error::bad_parameter(format!("parse workload definition: {e}")))?;
            let name = definition.metadata.name.clone();
            let value = if let Some(expected_revision) = revision {
                client
                    .replace_workload_definition(
                        &name,
                        &pw_authclient::workload::ReplaceDefinition {
                            expected_revision,
                            definition,
                        },
                    )
                    .await?
            } else {
                client.create_workload_definition(&definition).await?
            };
            serde_json::to_string(&value)
                .map_err(|e| Error::internal(format!("encode response: {e}")))
        }
        IdentityAction::Inspect { name } => {
            serde_json::to_string(&client.get_workload_definition(&name).await?)
                .map_err(|e| Error::internal(format!("encode response: {e}")))
        }
        IdentityAction::Ls => serde_json::to_string(&client.list_workload_definitions().await?)
            .map_err(|e| Error::internal(format!("encode response: {e}"))),
        IdentityAction::Rm { name, revision } => {
            client
                .delete_workload_definition(
                    &name,
                    &pw_authclient::workload::DeleteDefinition {
                        expected_revision: revision,
                    },
                )
                .await?;
            Ok(format!("deleted workload identity {name}"))
        }
    }
}

async fn bot(client: &Client, action: BotAction) -> Result<String> {
    fn segment(value: &str, label: &str) -> Result<()> {
        if value.is_empty()
            || value.len() > 128
            || !value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            || matches!(value, "." | "..")
        {
            return Err(Error::bad_parameter(format!("invalid {label}")));
        }
        Ok(())
    }
    match action {
        BotAction::Provision {
            name,
            roles,
            binding,
        } => {
            segment(&name, "bot name")?;
            segment(&binding, "binding")?;
            post(
                client,
                "/auth/v1/bots",
                serde_json::json!({"name": name, "roles": roles, "binding": binding}),
            )
            .await
        }
        BotAction::Inspect { name } => {
            segment(&name, "bot name")?;
            get(client, &format!("/auth/v1/admin/bots/{name}")).await
        }
        BotAction::Lock { name, reason } => {
            segment(&name, "bot name")?;
            // The general subject-lock endpoint accepts human usernames too. Never
            // apply it here unless Auth identifies this as the configured workload bot.
            get(client, &format!("/auth/v1/admin/bots/{name}")).await?;
            let mut body = serde_json::json!({"target": name});
            if let Some(reason) = reason {
                body["reason"] = Value::String(reason);
            }
            post(client, "/auth/v1/locks", body).await
        }
        BotAction::Revoke {
            name,
            binding,
            instance_id,
        }
        | BotAction::Reenroll {
            name,
            binding,
            instance_id,
        } => {
            segment(&name, "bot name")?;
            segment(&binding, "binding")?;
            segment(&instance_id, "instance id")?;
            post(
                client,
                &format!("/auth/v1/admin/bots/{name}/reenroll"),
                serde_json::json!({"binding": binding, "instance_id": instance_id}),
            )
            .await
        }
    }
}

async fn diagnostics(client: &Client, action: DiagnosticAction) -> Result<String> {
    match action {
        DiagnosticAction::Signer { domain } => {
            let report = workload_report(client, &domain).await?;
            serde_json::to_string(&serde_json::json!({
                "domain": report.domain,
                "revision": report.revision,
                "ready": report.ready,
                "signer_not_after": report.signer_not_after,
                "public_signers": report.bundle["keys"].as_array().ok_or_else(|| Error::unavailable("invalid public workload bundle"))?.iter().map(|jwk| {
                    Ok(serde_json::json!({"use":jwk["use"], "alg":jwk["alg"], "kid":jwk["kid"], "jwk_sha256":pw_ca::canonical_digest(jwk)?}))
                }).collect::<Result<Vec<_>>>()?,
            }))
            .map_err(|e| Error::internal(format!("encode signer diagnostics: {e}")))
        }
        DiagnosticAction::Expiry { domain } => {
            let report = workload_report(client, &domain).await?;
            serde_json::to_string(&serde_json::json!({
                "domain": report.domain,
                "revision": report.revision,
                "valid_until": report.valid_until,
                "signer_not_after": report.signer_not_after,
                "ready": report.ready,
                "reason": report.reason,
            }))
            .map_err(|e| Error::internal(format!("encode expiry diagnostics: {e}")))
        }
        DiagnosticAction::Freshness => {
            let readiness = client
                .workload_readiness()
                .await
                .map_err(|e| Error::unavailable(format!("workload readiness: {e:?}")))?;
            serde_json::to_string(&readiness)
                .map_err(|e| Error::internal(format!("encode readiness: {e}")))
        }
        DiagnosticAction::Audit { correlation, kind } => {
            audit_correlation(client, &correlation, &kind).await
        }
    }
}

struct WorkloadReport {
    domain: String,
    revision: Option<String>,
    ready: bool,
    signer_not_after: Option<std::time::SystemTime>,
    valid_until: Option<std::time::SystemTime>,
    reason: Option<String>,
    bundle: Value,
}

async fn workload_report(client: &Client, domain: &str) -> Result<WorkloadReport> {
    pw_rbac::workload::validate_trust_domain(domain)
        .map_err(|_| Error::bad_parameter("invalid workload trust domain"))?;
    let bundle = client
        .workload_bundle(domain)
        .await
        .map_err(|e| Error::unavailable(format!("workload bundle: {e:?}")))?;
    let readiness = client
        .workload_readiness()
        .await
        .map_err(|e| Error::unavailable(format!("workload readiness: {e:?}")))?;
    Ok(WorkloadReport {
        domain: domain.to_owned(),
        revision: readiness.revision,
        ready: readiness.ready,
        signer_not_after: readiness.signer_not_after,
        valid_until: readiness.valid_until,
        reason: readiness.reason,
        bundle,
    })
}

async fn audit_correlation(client: &Client, correlation: &str, kind: &str) -> Result<String> {
    if correlation.is_empty() {
        return Err(Error::bad_parameter("audit correlation must not be empty"));
    }
    if !kind.starts_with("workload.")
        || kind.len() > 128
        || !kind
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(Error::bad_parameter(
            "expected an exact workload event kind",
        ));
    }
    let body = get(client, &format!("/auth/v1/audit?kind={kind}&limit=256")).await?;
    let value: Value = serde_json::from_str(&body)
        .map_err(|e| Error::unavailable(format!("invalid audit response: {e}")))?;
    let events = value
        .as_array()
        .ok_or_else(|| Error::unavailable("invalid audit response: expected event array"))?;
    let matches = events
        .iter()
        .filter(|event| audit_matches(event, correlation))
        .map(allowlisted_audit)
        .collect::<Vec<_>>();
    serde_json::to_string(&matches)
        .map_err(|e| Error::internal(format!("encode audit results: {e}")))
}

fn audit_matches(event: &Value, correlation: &str) -> bool {
    ["event_id", "operation_id", "committed_revision"]
        .iter()
        .any(|key| event.get(key).and_then(Value::as_str) == Some(correlation))
}

fn allowlisted_audit(event: &Value) -> Value {
    let mut output = serde_json::Map::new();
    for key in [
        "event_id",
        "operation_id",
        "phase",
        "type",
        "time",
        "committed_revision",
    ] {
        if let Some(value) = event.get(key) {
            output.insert((*key).to_owned(), value.clone());
        }
    }
    if let Some(Value::Object(fields)) = event.get("fields") {
        const ALLOWED_FIELDS: &[&str] = &["bot", "instance", "instance_id", "domain", "revision"];
        let fields = fields
            .iter()
            .filter(|(key, _)| ALLOWED_FIELDS.contains(&key.as_str()))
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
        output.insert("fields".to_owned(), Value::Object(fields));
    }
    Value::Object(output)
}

async fn get(client: &Client, path: &str) -> Result<String> {
    super::call(client, Method::GET, path, None).await
}
async fn post(client: &Client, path: &str, body: Value) -> Result<String> {
    super::call_operation(
        client,
        Method::POST,
        path,
        Some(body),
        &uuid::Uuid::new_v4().to_string(),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::{allowlisted_audit, audit_matches};
    use serde_json::json;

    #[test]
    fn audit_correlation_is_exact() {
        let event = json!({
            "event_id": "evt-1",
            "operation_id": "op-1",
            "committed_revision": "rev-1",
            "fields": {"bot": "worker"}
        });
        assert!(audit_matches(&event, "op-1"));
        assert!(audit_matches(&event, "rev-1"));
        assert!(!audit_matches(&event, "op-"));
        assert!(!audit_matches(&event, "worker"));
    }

    #[test]
    fn audit_output_is_allowlisted() {
        let event = json!({
            "event_id": "evt-1",
            "operation_id": "op-1",
            "type": "workload.bot.claim",
            "fields": {
                "bot": "worker",
                "domain": "prod.example",
                "token": "must-not-leak",
                "unrelated": "must-not-leak"
            },
            "private_key": "must-not-leak"
        });
        let output = allowlisted_audit(&event);
        assert_eq!(output["fields"]["bot"], "worker");
        assert!(output["fields"].get("token").is_none());
        assert!(output["fields"].get("unrelated").is_none());
        assert!(output.get("private_key").is_none());
    }
}
