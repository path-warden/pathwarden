use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use http::Method;
use pw_adminops::okta::Projection;
use pw_authclient::Client;
use pw_errs::{Error, Result};
use pw_sso::resource::{SsoConnectorResource, SsoConnectorSpec};
use serde_json::json;
use uuid::Uuid;

#[derive(Args)]
pub(super) struct Target {
    #[arg(long, value_parser = segment)]
    tenant: String,
    #[arg(long, value_parser = integration_id)]
    integration: String,
}

fn segment(value: &str) -> std::result::Result<String, String> {
    if (1..=128).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        Ok(value.to_owned())
    } else {
        Err("use 1–128 ASCII letters, digits, hyphens or underscores".into())
    }
}

fn integration_id(value: &str) -> std::result::Result<String, String> {
    if value == "local" {
        return Err("local is reserved for password login".into());
    }
    segment(value)
}

#[derive(Subcommand)]
pub(super) enum Action {
    /// Create a new disabled, login-only integration. Cannot retarget an existing one.
    Enroll {
        #[command(flatten)]
        target: Target,
        #[arg(long)]
        org_id: String,
        #[arg(long)]
        org_origin: String,
        #[arg(long)]
        workforce_app_id: String,
        /// Separate trusted connector required for candidate publication.
        #[arg(long)]
        publish_step_up_connector: Option<String>,
        /// Optional UUID to reuse for this exact request.
        #[arg(long)]
        operation_id: Option<Uuid>,
    },
    /// Get the accepted integration, candidate and active revisions (no credential references).
    Status {
        #[command(flatten)]
        target: Target,
    },
    Lifecycle {
        #[command(flatten)]
        target: Target,
        #[command(subcommand)]
        command: LifecycleAction,
    },
    /// Arm immutable workforce login before first publication, or add private pull.
    Workforce {
        #[command(flatten)]
        target: Target,
        #[arg(long)]
        expected_revision: u64,
        /// Enable the deployment-registered, read-only org reader.
        #[arg(long)]
        pull: bool,
    },
    /// Reconcile assigned users and their current org status.
    Scan {
        #[command(flatten)]
        target: Target,
        #[arg(long)]
        expected_revision: u64,
    },
    /// Authorize fresh access for one exact denial; never restore old credentials.
    Reactivate {
        #[command(flatten)]
        target: Target,
        #[arg(long)]
        expected_revision: u64,
        #[arg(long, value_parser = segment)]
        upstream_id: String,
        #[arg(long)]
        denial_generation: u64,
    },
    /// Save an inactive candidate; does not test or publish it.
    Draft {
        #[command(flatten)]
        target: Target,
        #[arg(long)]
        expected_revision: u64,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        operation_id: Option<Uuid>,
    },
    /// Start a real browser candidate test. The server binds the transaction to this actor/revision.
    Test {
        #[command(flatten)]
        target: Target,
        /// HTTPS web proxy base URL used for the browser handoff.
        #[arg(long)]
        web_url: String,
        #[arg(long)]
        expected_revision: u64,
        #[arg(long)]
        candidate_revision: u64,
    },
    /// Publish a tested candidate as the active connector revision.
    Publish {
        #[command(flatten)]
        target: Target,
        #[arg(long)]
        expected_revision: u64,
        #[arg(long)]
        candidate_revision: u64,
        #[arg(long)]
        operation_id: Option<Uuid>,
    },
    /// Roll back to a previously tested active revision.
    Rollback {
        #[command(flatten)]
        target: Target,
        #[arg(long)]
        expected_revision: u64,
        #[arg(long)]
        candidate_revision: u64,
        #[arg(long)]
        operation_id: Option<Uuid>,
    },
    /// Make the currently active revision the cluster default.
    Default {
        #[command(flatten)]
        target: Target,
        /// Clear the cluster default instead of selecting this integration.
        #[arg(long)]
        clear: bool,
        #[arg(long)]
        expected_revision: u64,
        #[arg(long)]
        expected_pointer_revision: Option<String>,
        #[arg(long)]
        operation_id: Option<Uuid>,
    },
    /// Refresh the secret-free Okta catalog from the enrolled organization.
    Refresh {
        #[command(flatten)]
        target: Target,
        #[arg(long)]
        expected_revision: u64,
    },
    /// List or mutate governance rules.
    Policy {
        #[command(flatten)]
        target: Target,
        #[arg(long)]
        expected_revision: u64,
        #[arg(value_enum)]
        op: PolicyOp,
        /// Complete ruleset or individual rule JSON input.
        #[arg(long)]
        file: Option<PathBuf>,
        #[arg(long)]
        kind: Option<String>,
        #[arg(long)]
        id: Option<String>,
        /// Stable priority key for an individual update or delete.
        #[arg(long)]
        priority: Option<u32>,
        #[arg(long)]
        expected_version: Option<u64>,
        #[arg(long)]
        catalog_version: Option<u64>,
        /// Preview an individual rule operation without persisting it.
        #[arg(long)]
        dry_run: bool,
    },
    /// Inspect or decide pending access reviews.
    Review {
        #[command(flatten)]
        target: Target,
        #[arg(value_enum)]
        op: ReviewOp,
        #[arg(long)]
        kind: Option<String>,
        #[arg(long)]
        id: Option<String>,
        #[arg(long)]
        upstream_id: Option<String>,
        #[arg(long)]
        approve: Option<bool>,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        expected_version: Option<u64>,
        #[arg(long)]
        expected_revision: u64,
    },
    /// Discover eligible apps, request access, or launch an assigned app.
    Portal {
        #[command(flatten)]
        target: Target,
        #[arg(value_enum)]
        op: PortalOp,
        #[arg(long)]
        expected_revision: u64,
        #[arg(long)]
        upstream_id: String,
        #[arg(long)]
        kind: Option<String>,
        #[arg(long)]
        id: Option<String>,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        expected_version: Option<u64>,
        #[arg(long)]
        expires_at: Option<u64>,
    },
    /// Preview, confirm, or reconcile one exact governed app/group edge.
    Writes {
        #[command(flatten)]
        target: Target,
        #[arg(value_enum)]
        op: WritesOp,
        #[arg(long)]
        expected_revision: u64,
        #[arg(long, value_parser = ["app", "group"])]
        kind: String,
        #[arg(long)]
        id: String,
        #[arg(long)]
        upstream_id: String,
        /// Required for confirm; must be copied from the immediately preceding preview.
        #[arg(long)]
        preview_id: Option<String>,
    },
}
#[derive(Subcommand)]
pub(super) enum LifecycleAction {
    /// Read lifecycle state using a revision-fenced governance request.
    Status { #[arg(long)] expected_revision: u64, #[arg(long)] details: bool },
    /// Pause Okta lifecycle processing.
    Pause { #[arg(long)] expected_revision: u64 },
    /// Drain one exact assignment edge before disabling.
    Drain {
        #[arg(long)] expected_revision: u64,
        #[arg(long, value_parser = ["app", "group"])] kind: String,
        #[arg(long)] id: String,
        #[arg(long)] upstream_id: String,
    },
    /// Explicitly detach retained nested governance references while paused; never implicit.
    ResolveReferences {
        #[arg(long)] expected_revision: u64,
        /// Policy version from the redacted lifecycle status.
        #[arg(long)] expected_policy_version: u64,
    },
    /// Explicitly disable the integration.
    Disable { #[arg(long)] expected_revision: u64 },
    /// Re-enroll using immutable organization identity and workforce app inputs.
    Reenroll {
        #[arg(long)] expected_revision: u64,
        #[arg(long)] org_id: String,
        #[arg(long)] org_origin: String,
        #[arg(long)] workforce_app_id: String,
    },
}


#[derive(Clone, clap::ValueEnum)]
pub(super) enum WritesOp {
    Preview,
    Confirm,
    Reconcile,
}

impl WritesOp {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Preview => "preview",
            Self::Confirm => "confirm",
            Self::Reconcile => "reconcile",
        }
    }
}


#[derive(Clone, clap::ValueEnum)]
pub(super) enum PolicyOp {
    Read,
    Preview,
    Apply,
    Import,
    Owners,
    Hierarchy,
    #[value(name = "set-children", alias = "set_children")]
    SetChildren,
    #[value(name = "create-rule", alias = "create_rule")]
    CreateRule,
    #[value(name = "update-rule", alias = "update_rule")]
    UpdateRule,
    #[value(name = "delete-rule", alias = "delete_rule")]
    DeleteRule,
}

#[derive(Clone, clap::ValueEnum)]
pub(super) enum ReviewOp {
    Pending,
    Approved,
    Members,
    Decide,
    Certify,
    Remove,
}

#[derive(Clone, clap::ValueEnum)]
pub(super) enum PortalOp {
    Discover,
    Request,
    Launch,
    Withdraw,
}
impl PolicyOp {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Preview => "preview",
            Self::Apply => "apply",
            Self::Import => "import",
            Self::Owners => "owners",
            Self::Hierarchy => "hierarchy",
            Self::SetChildren => "set_children",
            Self::CreateRule => "create_rule",
            Self::UpdateRule => "update_rule",
            Self::DeleteRule => "delete_rule",
        }
    }
}

impl ReviewOp {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Members => "members",
            Self::Decide => "decide",
            Self::Certify => "certify",
            Self::Remove => "remove",
        }
    }
}

impl PortalOp {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Discover => "discover",
            Self::Request => "request",
            Self::Launch => "launch",
            Self::Withdraw => "withdraw",
        }
    }
}

fn candidate(path: &Path, integration: &str) -> Result<SsoConnectorResource> {
    let file =
        std::fs::File::open(path).map_err(|_| Error::not_found("cannot open candidate file"))?;
    let resource: SsoConnectorResource = serde_json::from_reader(std::io::BufReader::new(file))
        .map_err(|_| Error::bad_parameter("invalid connector resource JSON"))?;
    if resource.name != integration {
        return Err(Error::bad_parameter(
            "candidate name must equal the integration ID",
        ));
    }
    match &resource.spec {
        SsoConnectorSpec::OktaOidc(spec) => spec.oidc.client_secret.validate_env()?,
        SsoConnectorSpec::Saml(spec) => {
            for reference in spec
                .signing_certificates
                .iter()
                .chain(&spec.signing_key)
                .chain(&spec.signing_certificate)
                .chain(&spec.signing_key_next)
                .chain(&spec.signing_certificate_next)
                .chain(&spec.decryption_key)
            {
                reference.validate_env()?;
            }
        }
        _ => {
            return Err(Error::bad_parameter(
                "expected an Okta OIDC or SAML resource",
            ))
        }
    }
    Ok(resource)
}
fn required_policy_number(value: Option<u64>, flag: &str) -> Result<u64> {
    value.ok_or_else(|| Error::bad_parameter(format!("individual rule operations require {flag}")))
}

fn rule_file(path: PathBuf) -> Result<serde_json::Value> {
    let raw = std::fs::read(path).map_err(|_| Error::not_found("cannot open rule JSON"))?;
    let value: serde_json::Value =
        serde_json::from_slice(&raw).map_err(|_| Error::bad_parameter("invalid rule JSON"))?;
    if !value.is_object() {
        return Err(Error::bad_parameter("rule JSON must be an object"));
    }
    Ok(value)
}

impl Action {
    pub(super) async fn execute(self, client: &Client) -> Result<String> {
        let mut handoff_origin = None;
        let (target, method, suffix, body, key) = match self {
            Self::Status { target } => (target, Method::GET, "", Vec::new(), None),
            Self::Lifecycle { target, command } => {
                let (body, key) = match command {
                    LifecycleAction::Status { expected_revision, details } => (
                        json!({"expected_revision": expected_revision, "command": {"op": "status", "details": details}})
                            .to_string()
                            .into_bytes(),
                        None,
                    ),
                    LifecycleAction::Pause { expected_revision } => (
                        json!({"expected_revision": expected_revision, "command": {"op": "pause"}})
                            .to_string()
                            .into_bytes(),
                        Some(Uuid::new_v4()),
                    ),
                    LifecycleAction::Drain { expected_revision, kind, id, upstream_id } => (
                        json!({"expected_revision": expected_revision, "command": {
                            "op": "drain", "kind": kind, "id": id, "upstream_id": upstream_id
                        }}).to_string().into_bytes(),
                        Some(Uuid::new_v4()),
                    ),
                    LifecycleAction::ResolveReferences { expected_revision, expected_policy_version } => (
                        json!({"expected_revision": expected_revision, "command": {"op": "resolve_references", "expected_policy_version": expected_policy_version}})
                            .to_string()
                            .into_bytes(),
                        Some(Uuid::new_v4()),
                    ),
                    LifecycleAction::Disable { expected_revision } => (
                        json!({"expected_revision": expected_revision, "command": {"op": "disable"}})
                            .to_string()
                            .into_bytes(),
                        Some(Uuid::new_v4()),
                    ),
                    LifecycleAction::Reenroll { expected_revision, org_id, org_origin, workforce_app_id } => (
                        json!({"expected_revision": expected_revision, "command": {
                            "op": "reenroll", "org_id": org_id, "org_origin": org_origin,
                            "workforce_app_id": workforce_app_id
                        }}).to_string().into_bytes(),
                        Some(Uuid::new_v4()),
                    ),
                };
                (target, Method::POST, "/lifecycle", body, key)
            }
            Self::Workforce { target, expected_revision, pull } => (
                target, Method::PUT, "/workforce", json!({ "expected_revision": expected_revision, "pull": pull }).to_string().into_bytes(), Some(Uuid::new_v4()),
            ),
            Self::Scan { target, expected_revision } => (
                target, Method::POST, "/scan", json!({ "expected_revision": expected_revision }).to_string().into_bytes(), None,
            ),
            Self::Reactivate { target, expected_revision, upstream_id, denial_generation } => (
                target, Method::POST, "/reactivate", json!({ "expected_revision": expected_revision, "upstream_id": upstream_id, "denial_generation": denial_generation }).to_string().into_bytes(), Some(Uuid::new_v4()),
            ),
            Self::Enroll {
                target,
                org_id,
                org_origin,
                workforce_app_id,
                publish_step_up_connector,
                operation_id,
            } => {
                let body = json!({"org_id":org_id, "org_origin":org_origin, "workforce_app_id":workforce_app_id,
                    "publish_step_up_connector": publish_step_up_connector});
                (
                    target,
                    Method::POST,
                    "",
                    body.to_string().into_bytes(),
                    Some(operation_id.unwrap_or_else(Uuid::new_v4)),
                )
            }
            Self::Draft {
                target,
                expected_revision,
                file,
                operation_id,
            } => {
                #[derive(serde::Serialize)]
                struct Update {
                    expected_revision: u64,
                    resource: SsoConnectorResource,
                }
                let body = serde_json::to_vec(&Update {
                    expected_revision,
                    resource: candidate(&file, &target.integration)?,
                })
                .map_err(|_| Error::internal("could not encode candidate"))?;
                (
                    target,
                    Method::PUT,
                    "/candidate",
                    body,
                    Some(operation_id.unwrap_or_else(Uuid::new_v4)),
                )
            }
            Self::Test { target, web_url, expected_revision, candidate_revision } => {
                let origin: http::Uri = web_url.parse().map_err(|_| Error::bad_parameter("invalid HTTPS console origin"))?;
                if origin.scheme_str() != Some("https") || origin.authority().is_none_or(|a| a.as_str().contains('@'))
                    || origin.path() != "/" || origin.query().is_some() || web_url.contains('#') {
                    return Err(Error::bad_parameter("use the HTTPS console origin without credentials, path, query or fragment"));
                }
                handoff_origin = Some(web_url.trim_end_matches('/').to_owned());
                let body = json!({"expected_revision": expected_revision, "candidate_revision": candidate_revision});
                (target, Method::POST, "/candidate/test/handoff", body.to_string().into_bytes(), None)
            }
            Self::Publish { target, expected_revision, candidate_revision, operation_id } => {
                let id = operation_id.unwrap_or_else(Uuid::new_v4);
                let body = json!({"expected_revision": expected_revision, "candidate_revision": candidate_revision});
                (target, Method::POST, "/publish", body.to_string().into_bytes(), Some(id))
            }
            Self::Rollback { target, expected_revision, candidate_revision, operation_id } => {
                let id = operation_id.unwrap_or_else(Uuid::new_v4);
                let body = json!({"expected_revision": expected_revision, "candidate_revision": candidate_revision});
                (target, Method::POST, "/rollback", body.to_string().into_bytes(), Some(id))
            }
            Self::Default { target, clear, expected_revision, expected_pointer_revision, operation_id } => {
                let id = operation_id.unwrap_or_else(Uuid::new_v4);
                let body = json!({"clear": clear, "expected_revision": expected_revision, "expected_pointer_revision": expected_pointer_revision});
                (target, Method::POST, "/default", body.to_string().into_bytes(), Some(id))
            }
            Self::Refresh { target, expected_revision } => (
                target, Method::POST, "/governance/refresh",
                json!({"expected_revision": expected_revision}).to_string().into_bytes(),
                Some(Uuid::new_v4()),
            ),
            Self::Policy {
                target,
                expected_revision,
                op,
                file,
                kind,
                id,
                priority,
                expected_version,
                catalog_version,
                dry_run,
            } => {
                let individual = matches!(
                    &op,
                    PolicyOp::CreateRule | PolicyOp::UpdateRule | PolicyOp::DeleteRule
                );
                let mut command = json!({"op": op.as_str()});
                if let Some(id) = id.as_ref() {
                    command["id"] = json!(id);
                }
                if matches!(&op, PolicyOp::Hierarchy | PolicyOp::SetChildren) {
                    let kind = kind.ok_or_else(|| Error::bad_parameter("hierarchy operations require --kind"))?;
                    let id = id.ok_or_else(|| Error::bad_parameter("hierarchy operations require --id"))?;
                    command["kind"] = json!(kind);
                    command["id"] = json!(id);
                    if matches!(op, PolicyOp::SetChildren) {
                        command["expected_version"] = json!(required_policy_number(expected_version, "--expected-version")?);
                        let file = file.ok_or_else(|| Error::bad_parameter("set-children requires --file"))?;
                        let extra = rule_file(file)?;
                        let serde_json::Value::Object(fields) = extra else {
                            return Err(Error::bad_parameter("set-children JSON must be an object"));
                        };
                        let children = fields.get("children").cloned().ok_or_else(|| Error::bad_parameter("set-children JSON requires children"))?;
                        command["children"] = children;
                    }
                } else if individual {
                    let expected_version =
                        required_policy_number(expected_version, "--expected-version")?;
                    let catalog_version =
                        required_policy_number(catalog_version, "--catalog-version")?;
                    command["expected_version"] = json!(expected_version);
                    command["catalog_version"] = json!(catalog_version);
                    command["dry_run"] = json!(dry_run);
                    match op {
                        PolicyOp::CreateRule => {
                            let file = file.ok_or_else(|| {
                                Error::bad_parameter("create-rule requires --file")
                            })?;
                            command["rule"] = rule_file(file)?;
                        }
                        PolicyOp::UpdateRule => {
                            let priority = priority.ok_or_else(|| {
                                Error::bad_parameter("update-rule requires --priority")
                            })?;
                            let file = file.ok_or_else(|| {
                                Error::bad_parameter("update-rule requires --file")
                            })?;
                            command["priority"] = json!(priority);
                            command["rule"] = rule_file(file)?;
                        }
                        PolicyOp::DeleteRule => {
                            let priority = priority.ok_or_else(|| {
                                Error::bad_parameter("delete-rule requires --priority")
                            })?;
                            command["priority"] = json!(priority);
                        }
                        _ => {}
                    }
                } else if let Some(file) = file {
                    let extra = rule_file(file)?;
                    let serde_json::Value::Object(fields) = extra else {
                        return Err(Error::bad_parameter("governance JSON must be an object"));
                    };
                    let Some(commands) = command.as_object_mut() else {
                        return Err(Error::internal("invalid governance command"));
                    };
                    for (key, value) in fields {
                        if commands.insert(key, value).is_some() {
                            return Err(Error::bad_parameter(
                                "policy file cannot override selected operation or target",
                            ));
                        }
                    }
                }
                (
                    target,
                    Method::POST,
                    "/governance/policy",
                    json!({"expected_revision": expected_revision, "command": command})
                        .to_string()
                        .into_bytes(),
                    None,
                )
            }
            Self::Review { target, op, kind, id, upstream_id, approve, reason, expected_version, expected_revision } => {
                let mut command = json!({"op": op.as_str()});
                for (key, value) in [
                    ("kind", kind.map(serde_json::Value::from)),
                    ("id", id.map(serde_json::Value::from)),
                    ("upstream_id", upstream_id.map(serde_json::Value::from)),
                    ("approve", approve.map(serde_json::Value::from)),
                    ("reason", reason.map(serde_json::Value::from)),
                    ("expected_version", expected_version.map(serde_json::Value::from)),
                ] {
                    if let Some(value) = value { command[key] = value; }
                }
                (
                    target, Method::POST, "/governance/review",
                    json!({"expected_revision": expected_revision, "command": command}).to_string().into_bytes(),
                    Some(Uuid::new_v4()),
                )
            }
            Self::Portal { target, op, expected_revision, upstream_id, kind, id, reason, expires_at, expected_version } => {
                let mut command = json!({"op": op.as_str(), "upstream_id": upstream_id});
                for (key, value) in [
                    ("kind", kind.map(serde_json::Value::from)),
                    ("id", id.map(serde_json::Value::from)),
                    ("reason", reason.map(serde_json::Value::from)),
                    ("expires_at", expires_at.map(serde_json::Value::from)),
                    ("expected_version", expected_version.map(serde_json::Value::from)),
                ] {
                    if let Some(value) = value { command[key] = value; }
                }
                (
                    target, Method::POST, "/governance/portal",
                    json!({"expected_revision": expected_revision, "command": command}).to_string().into_bytes(),
                    Some(Uuid::new_v4()),
                )
            }
            Self::Writes { target, op, expected_revision, kind, id, upstream_id, preview_id } => {
                if matches!(op, WritesOp::Confirm) && preview_id.is_none() {
                    return Err(Error::bad_parameter("confirm requires --preview-id from an exact prior preview"));
                }
                let mut command = json!({
                    "op": op.as_str(),
                    "kind": kind,
                    "id": id,
                    "upstream_id": upstream_id,
                });
                if let Some(preview_id) = preview_id {
                    command["preview_id"] = json!(preview_id);
                }
                (
                    target,
                    Method::POST,
                    "/governance/writes",
                    json!({"expected_revision": expected_revision, "command": command}).to_string().into_bytes(),
                    Some(Uuid::new_v4()),
                )
            }
        };
        let path = format!(
            "/auth/v1/okta/{}/{}{suffix}",
            target.tenant, target.integration
        );
        let id = key.map(|id| id.to_string());
        let headers;
        let headers = match id.as_deref() {
            Some(id) => {
                headers = [
                    ("content-type", "application/json"),
                    ("idempotency-key", id),
                ];
                &headers[..]
            }
            None => &[("content-type", "application/json")][..],
        };
        let mut response = client
            .do_with_headers(method, &path, &body, headers)
            .await?;
        if !(200..300).contains(&response.status) {
            // Never reproduce an upstream response body (including malformed responses) in terminal logs.
            response.body = format!("Okta request failed: HTTP {}", response.status).into_bytes();
        }
        if let Some(origin) = handoff_origin {
            let value: serde_json::Value = serde_json::from_slice(&response.into_result()?)
                .map_err(|_| Error::internal("invalid candidate test response"))?;
            let ticket = value.get("ticket").and_then(|t| t.as_str())
                .filter(|t| t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit()))
                .ok_or_else(|| Error::internal("invalid test handoff"))?;
            return Ok(json!({"url":format!("{origin}/web/admin/okta#handoff={ticket}")}).to_string());
        }
        if suffix.starts_with("/governance/") {
            let bytes = response.into_result()?;
            let value: serde_json::Value = serde_json::from_slice(&bytes)
                .map_err(|_| Error::internal("invalid governance response"))?;
            return serde_json::to_string_pretty(&value)
                .map_err(|_| Error::internal("could not encode governance response"));
        }
        if suffix == "/lifecycle" {
            let value: serde_json::Value = serde_json::from_slice(&response.into_result()?)
                .map_err(|_| Error::internal("invalid lifecycle response"))?;
            return serde_json::to_string_pretty(&value)
                .map_err(|_| Error::internal("could not encode lifecycle response"));
        }
        if suffix == "/scan" {
            #[derive(serde::Deserialize, serde::Serialize)]
            struct Scanned { inventory_version: u64 }
            let result: Scanned = serde_json::from_slice(&response.into_result()?)
                .map_err(|_| Error::internal("invalid scan response"))?;
            return serde_json::to_string(&result).map_err(|_| Error::internal("could not encode scan result"));
        }
        if suffix == "/reactivate" {
            response.into_result()?;
            return Ok("Subject reactivated; fresh authentication required.".into());
        }
        let status: Projection = serde_json::from_slice(&response.into_result()?)
            .map_err(|_| Error::internal("invalid Okta status response"))?;
        if status.tenant != target.tenant || status.integration_id != target.integration {
            return Err(Error::internal(
                "Okta status did not match the requested integration",
            ));
        }
        serde_json::to_string_pretty(&status)
            .map_err(|_| Error::internal("could not encode Okta status"))
    }
}
