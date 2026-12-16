//! Strict YAML configuration loader for pathwarden.
//!
//! Behavior (design.md §4; Requirement 20.3-4):
//! - **Strict parsing**: every config struct is `#[serde(deny_unknown_fields)]`, so a typo or a
//!   field placed on the wrong service (e.g. `auth_addr` under `ssh`) is a hard error.
//! - **Env overrides**: `PATHWARD_<SECTION>_<KEY>=value` overrides `section.key`. The value is
//!   parsed as a YAML scalar, so numeric/bool overrides work.
//! - **Structural rule**: v1 uses [`ProxyConfig`] for proxy networking fields; v2 uses a strict
//!   private service wire schema and is normalized into the same effective model. Auth policy
//!   remains in [`AuthConfig`].
//! - **Validation**: required scalar fields are non-`Option`, so serde rejects their absence;
//!   [`Root::validate`] adds cross-field checks.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use pw_errs::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_yaml::Value;
use std::collections::BTreeSet;
use std::path::Path;
use std::time::Duration;

mod handle;
pub use handle::{
    is_runtime_mutable, ApplyOutcome, ConfigHandle, ConfigPatch, RUNTIME_MUTABLE_PATHS,
};

pub mod relay;

/// Read and deserialize a strict YAML configuration document with consistent path-aware errors.
///
/// Strictness comes from the destination schema's `serde(deny_unknown_fields)` declaration.
pub fn load_yaml_file<T: serde::de::DeserializeOwned>(path: impl AsRef<Path>) -> Result<T> {
    let path = path.as_ref();
    let raw = std::fs::read_to_string(path).map_err(|error| {
        Error::bad_parameter(format!("read config {}: {error}", path.display()))
    })?;
    serde_yaml::from_str(&raw)
        .map_err(|error| Error::bad_parameter(format!("parse config {}: {error}", path.display())))
}

/// Top-level configuration document.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Root {
    pub version: String,
    /// Legacy v1 cluster name. In v2 this is supplied by `auth_service.cluster_name`.
    pub cluster_name: String,
    #[serde(default)]
    pub auth: Option<AuthConfig>,
    #[serde(default)]
    pub proxy: Option<ProxyConfig>,
    #[serde(default)]
    pub ssh: Option<SshConfig>,
    #[serde(default)]
    pub kube: Option<KubeConfig>,
    #[serde(default)]
    pub app: Option<AppConfig>,
    #[serde(default)]
    pub connector: Option<ConnectorConfig>,
    #[serde(default)]
    pub debug: Option<DebugConfig>,
    #[serde(default)]
    pub pathways: Option<PathwaysConfig>,
    #[serde(default)]
    pub sso: Option<SsoConfig>,
    #[serde(default)]
    pub recording: Option<RecordingConfig>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct V2Document {
    #[serde(rename = "version")]
    _version: serde::de::IgnoredAny,
    auth_service: V2AuthService,
    proxy_service: V2ProxyService,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct V2AuthService {
    cluster_name: String,
    #[serde(default)]
    workload_trust_domain: Option<String>,
    #[serde(default)]
    workload_issuer_enabled: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct V2ProxyService {
    web_listen_addr: String,
    public_addr: String,
    #[serde(default)]
    data_dir: Option<String>,
    #[serde(default)]
    admin_ui_enabled: bool,
}

/// What happens when a session recording write fails mid-session
/// (specs/session-recording; REQ-020, REQ-021).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum FailurePolicy {
    /// The session continues; the recording is marked interrupted. The default.
    #[default]
    BestEffort,
    /// The affected session is terminated when recording cannot continue.
    Strict,
}

fn default_max_recording_bytes() -> u64 {
    64 * 1024 * 1024
}

/// Durable session-recording configuration (specs/session-recording; Requirement 10). Absent → no
/// recording, identical to prior behavior (REQ-037).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RecordingConfig {
    /// Master switch. A single flag activates SSH and Pathway recording together (REQ-038).
    #[serde(default)]
    pub enabled: bool,
    /// Behavior on a mid-session recording failure (REQ-020).
    #[serde(default)]
    pub failure_policy: FailurePolicy,
    /// How long to retain recordings, as a humantime-style duration (`90d`, `12h`, `3600s`).
    /// Absent → keep recordings indefinitely (REQ-035).
    #[serde(default)]
    pub retention: Option<String>,
    /// Cap on a single recording's transcript size before it is truncated (REQ-004).
    #[serde(default = "default_max_recording_bytes")]
    pub max_recording_bytes: u64,
}

impl Default for RecordingConfig {
    fn default() -> Self {
        RecordingConfig {
            enabled: false,
            failure_policy: FailurePolicy::default(),
            retention: None,
            max_recording_bytes: default_max_recording_bytes(),
        }
    }
}

impl RecordingConfig {
    /// The parsed retention period, or `None` for keep-forever. Errors name the `recording.retention`
    /// field (REQ-035, REQ-039).
    pub fn retention_duration(&self) -> Result<Option<Duration>> {
        match &self.retention {
            Some(s) => Ok(Some(parse_retention(s)?)),
            None => Ok(None),
        }
    }

    /// Validate the section, naming any offending field (REQ-039).
    pub fn validate(&self) -> Result<()> {
        // Parse retention so a malformed period fails startup rather than at first sweep.
        self.retention_duration()?;
        if self.max_recording_bytes == 0 {
            return Err(Error::bad_parameter(
                "recording.max_recording_bytes must be greater than 0",
            ));
        }
        Ok(())
    }
}

/// Parse a humantime-style duration with a single unit suffix: `s`, `m`, `h`, `d`, or `w`.
fn parse_retention(s: &str) -> Result<Duration> {
    let t = s.trim();
    let split = t.find(|c: char| !c.is_ascii_digit()).ok_or_else(|| {
        Error::bad_parameter(format!(
            "recording.retention '{s}': missing time unit (use s/m/h/d/w, e.g. 90d)"
        ))
    })?;
    let (num, unit) = t.split_at(split);
    let n: u64 = num.parse().map_err(|_| {
        Error::bad_parameter(format!(
            "recording.retention '{s}': '{num}' is not a valid number"
        ))
    })?;
    let secs = match unit {
        "s" => n,
        "m" => n.saturating_mul(60),
        "h" => n.saturating_mul(3600),
        "d" => n.saturating_mul(86_400),
        "w" => n.saturating_mul(604_800),
        other => {
            return Err(Error::bad_parameter(format!(
                "recording.retention '{s}': unknown unit '{other}' (use s/m/h/d/w)"
            )))
        }
    };
    Ok(Duration::from_secs(secs))
}

/// Optional OIDC SSO federation (specs/admin-console-completion; Requirement 14). Absent → no SSO.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct SsoConfig {
    #[serde(default)]
    pub connectors: Vec<SsoConnectorConfig>,
    #[serde(default)]
    pub resources: Vec<pw_sso::resource::SsoConnectorResource>,
    #[serde(default)]
    pub routing: SsoRoutingConfig,
}
impl SsoConfig {
    pub fn to_resources(
        &self,
        existing_roles: &BTreeSet<String>,
    ) -> Result<Vec<pw_sso::resource::SsoConnectorResource>> {
        let mut resources = self
            .connectors
            .iter()
            .map(|connector| connector.to_resource(0, existing_roles))
            .collect::<Result<Vec<_>>>()?;
        for resource in &self.resources {
            validate_static_source(resource)?;
        }
        resources.extend(self.resources.iter().cloned());
        pw_sso::resource::validate_resources(&resources, existing_roles)?;
        Ok(resources)
    }
}

fn validate_static_source(resource: &pw_sso::resource::SsoConnectorResource) -> Result<()> {
    if resource.revision != 0 {
        return Err(Error::bad_parameter(format!(
            "typed connector '{}' must start at revision zero",
            resource.name
        )));
    }
    let test_mode = match &resource.spec {
        pw_sso::resource::SsoConnectorSpec::Oidc(spec) => {
            spec.client_secret.validate_env()?;
            spec.test_mode
        }
        pw_sso::resource::SsoConnectorSpec::OktaOidc(spec) => {
            spec.oidc.client_secret.validate_env()?;
            spec.oidc.test_mode
        }
        pw_sso::resource::SsoConnectorSpec::Github(spec) => {
            spec.client_secret.validate_env()?;
            spec.test_mode
        }
        pw_sso::resource::SsoConnectorSpec::Saml(spec) => {
            for certificate in &spec.signing_certificates {
                certificate.validate_env()?;
            }
            if let Some(key) = &spec.signing_key {
                key.validate_env()?;
            }
            if let Some(certificate) = &spec.signing_certificate {
                certificate.validate_env()?;
            }
            if let Some(key) = &spec.signing_key_next {
                key.validate_env()?;
            }
            if let Some(certificate) = &spec.signing_certificate_next {
                certificate.validate_env()?;
            }
            if let Some(key) = &spec.decryption_key {
                key.validate_env()?;
            }
            spec.test_mode
        }
    };
    if test_mode {
        return Err(Error::bad_parameter(format!(
            "typed connector '{}' cannot enable test mode",
            resource.name
        )));
    }
    Ok(())
}

/// Cluster-wide SSO selection and identifier routing. Absent configuration preserves the
/// local-first recovery path and never implicitly chooses an unavailable connector.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SsoRoutingConfig {
    #[serde(default)]
    pub preference: SsoPreference,
    #[serde(default)]
    pub rules: Vec<SsoRouteRule>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum SsoPreference {
    Local,
    Chooser,
    #[default]
    NamedDefault,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SsoRouteRule {
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub identifier: Option<String>,
    pub connector: String,
    #[serde(default)]
    pub label: Option<String>,
}

impl SsoRoutingConfig {
    pub fn validate(&self, connector_names: &BTreeSet<String>) -> Result<()> {
        for rule in &self.rules {
            if rule.domain.is_none() == rule.identifier.is_none() {
                return Err(Error::bad_parameter(
                    "sso.routing rules require exactly one domain or identifier",
                ));
            }
            if rule.connector.trim().is_empty() || !connector_names.contains(&rule.connector) {
                return Err(Error::bad_parameter(format!(
                    "sso.routing rule references unavailable connector '{}'",
                    rule.connector
                )));
            }
            if let Some(domain) = &rule.domain {
                if domain.trim() != domain
                    || !domain.contains('.')
                    || domain.len() > 253
                    || domain.split('.').any(|part| {
                        part.is_empty()
                            || part.len() > 63
                            || part.starts_with('-')
                            || part.ends_with('-')
                            || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    })
                {
                    return Err(Error::bad_parameter(
                        "sso.routing domain must be a qualified name",
                    ));
                }
            }
            if let Some(identifier) = &rule.identifier {
                if identifier.trim().is_empty()
                    || identifier.trim() != identifier
                    || identifier.len() > 254
                    || identifier.chars().any(char::is_control)
                {
                    return Err(Error::bad_parameter(
                        "sso.routing identifier must not be empty",
                    ));
                }
            }
        }
        for (index, left) in self.rules.iter().enumerate() {
            for right in self.rules.iter().skip(index + 1) {
                if left
                    .domain
                    .as_deref()
                    .zip(right.domain.as_deref())
                    .is_some_and(|(l, r)| l.eq_ignore_ascii_case(r))
                    || left
                        .identifier
                        .as_deref()
                        .zip(right.identifier.as_deref())
                        .is_some_and(|(l, r)| l.eq_ignore_ascii_case(r))
                {
                    return Err(Error::bad_parameter(
                        "sso.routing rules overlap; precedence must be unambiguous",
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn route(&self, hint: &str) -> Option<&SsoRouteRule> {
        let hint = hint.trim();
        if hint.is_empty() || hint.len() > 254 || hint.chars().any(char::is_control) {
            return None;
        }
        self.rules
            .iter()
            .find(|rule| {
                rule.identifier
                    .as_deref()
                    .is_some_and(|id| id.eq_ignore_ascii_case(hint))
            })
            .or_else(|| {
                let domain = match hint.split_once('@') {
                    Some((local, domain)) if !local.is_empty() && !domain.contains('@') => domain,
                    Some(_) => return None,
                    None => hint,
                };
                self.rules.iter().find(|r| {
                    r.domain
                        .as_deref()
                        .is_some_and(|d| d.eq_ignore_ascii_case(domain))
                })
            })
    }
}

fn default_scopes() -> String {
    "openid email profile groups".to_string()
}
fn default_username_claim() -> String {
    "sub".to_string()
}
fn is_default_username_claim(value: &str) -> bool {
    value == "sub"
}
fn default_claim_key() -> String {
    "groups".to_string()
}

/// One configured OIDC connector. Endpoints are discovered from `issuer` when not given explicitly.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SsoConnectorConfig {
    pub name: String,
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    pub redirect_uri: String,
    #[serde(default = "default_scopes")]
    pub scopes: String,
    #[serde(default = "default_username_claim")]
    pub username_claim: String,
    #[serde(default = "default_claim_key")]
    pub claim_key: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trait_allowlist: Vec<String>,
    #[serde(
        default = "default_username_claim",
        skip_serializing_if = "is_default_username_claim"
    )]
    pub stable_subject_claim: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_email_claim: Option<String>,
    #[serde(default)]
    pub claim_mappings: Vec<ClaimMappingConfig>,
    #[serde(default)]
    pub authorization_endpoint: Option<String>,
    #[serde(default)]
    pub token_endpoint: Option<String>,
    #[serde(default)]
    pub jwks_uri: Option<String>,
    /// Explicit reviewed credential lifetime; absent keeps legacy transaction bounds.
    #[serde(default)]
    pub credential_ttl_secs: Option<u64>,
    /// Whether verified protocol evidence expiry caps local credentials.
    #[serde(default = "default_true")]
    pub cap_by_evidence_expiry: bool,
}

fn default_true() -> bool {
    true
}
impl SsoConnectorConfig {
    /// Convert legacy-shaped static YAML through the same typed validator used by backend resources.
    pub fn to_resource(
        &self,
        revision: u64,
        existing_roles: &BTreeSet<String>,
    ) -> Result<pw_sso::resource::SsoConnectorResource> {
        use pw_sso::resource::{
            ClaimMapping, ExplicitOidcEndpoints, OidcSpec, SecretRef, SsoConnectorResource,
            SsoConnectorSpec, SSO_CONNECTOR_SCHEMA_VERSION,
        };

        let endpoints = match (
            self.authorization_endpoint.as_ref(),
            self.token_endpoint.as_ref(),
            self.jwks_uri.as_ref(),
        ) {
            (None, None, None) => None,
            (Some(authorization), Some(token), Some(jwks)) => Some(ExplicitOidcEndpoints {
                authorization: authorization.clone(),
                token: token.clone(),
                jwks: jwks.clone(),
                userinfo: None,
            }),
            _ => {
                return Err(Error::bad_parameter(format!(
                    "connector '{}' has partial explicit OIDC endpoints",
                    self.name
                )))
            }
        };
        if !self.cap_by_evidence_expiry && self.credential_ttl_secs.is_none() {
            return Err(Error::bad_parameter(
                "disabling evidence expiry requires credential_ttl_secs",
            ));
        }
        let resource = SsoConnectorResource {
            schema_version: SSO_CONNECTOR_SCHEMA_VERSION,
            name: self.name.clone(),
            revision,
            enabled: true,
            credential_ttl_secs: self.credential_ttl_secs,
            cap_by_evidence_expiry: self.cap_by_evidence_expiry,
            logout_policy: pw_sso::resource::LogoutPolicy::LocalOnly,
            login_rules: None,
            spec: SsoConnectorSpec::Oidc(OidcSpec {
                directory: None,
                token_endpoint_auth_method: None,
                issuer: self.issuer.clone(),
                client_id: self.client_id.clone(),
                client_secret: SecretRef::new(self.client_secret.clone())?,
                redirect_uri: self.redirect_uri.clone(),
                scopes: self.scopes.split_whitespace().map(str::to_string).collect(),
                username_claim: self.username_claim.clone(),
                groups_claim: self.claim_key.clone(),
                trait_allowlist: self.trait_allowlist.clone(),
                stable_subject_claim: self.stable_subject_claim.clone(),
                verified_email_claim: self.verified_email_claim.clone(),
                mappings: self
                    .claim_mappings
                    .iter()
                    .map(|mapping| ClaimMapping {
                        claim: mapping.claim.clone(),
                        value: mapping.value.clone(),
                        roles: mapping.roles.clone(),
                    })
                    .collect(),
                endpoints,
                allowed_signing_algorithms: Vec::new(),
                required_acr: Vec::new(),
                callback_uris: Vec::new(),
                cli_return_uris: Vec::new(),
                post_logout_redirect_uris: Vec::new(),
                prompt: None,
                max_age_secs: None,
                request_object: None,
                userinfo: None,
                mfa: None,
                test_mode: false,
            }),
        };
        resource.validate(existing_roles)?;
        Ok(resource)
    }
}

/// Maps an IdP claim value to cluster roles.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ClaimMappingConfig {
    pub claim: String,
    pub value: String,
    #[serde(default)]
    pub roles: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AuthConfig {
    #[serde(default)]
    pub max_join_attempts_per_ip: Option<u32>,
    #[serde(default)]
    pub cert_ttl: Option<String>,
    /// Explicit workload issuer choice. Omitted on a fresh cluster defaults to enabled,
    /// but still requires an explicit canonical trust domain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload_issuer_enabled: Option<bool>,
    /// Immutable workload trust domain, required when the issuer is enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload_trust_domain: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ProxyConfig {
    pub listen_addr: String,
    pub public_addr: String,
    #[serde(default)]
    pub join_token: Option<String>,
    #[serde(default)]
    pub data_dir: Option<String>,
    /// Serve the admin web console on the proxy public ingress. Off by default so the console (and
    /// the backend surface that supports it) is inert until an operator opts in.
    #[serde(default)]
    pub admin_ui_enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SshConfig {
    pub proxy_addr: String,
    #[serde(default)]
    pub labels: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct KubeConfig {
    pub proxy_addr: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AppConfig {
    pub proxy_addr: String,
    #[serde(default)]
    pub join_token: Option<String>,
    #[serde(default)]
    pub data_dir: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ConnectorConfig {
    pub proxy_addr: String,
    #[serde(default)]
    pub destination_dir: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DebugConfig {
    pub listen_addr: String,
}

/// The Pathways orchestrator configuration (specs/pathways; Requirements 10, 11).
///
/// Scalar fields are `PATHWARD_PATHWAYS_<KEY>`-overridable; the nested maps (`role_limits`,
/// `host_select_labels`) come from YAML only. The orchestrator converts `role_limits` into its
/// effective per-role `PathwayLimits` (most-permissive union across the caller's roles).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct PathwaysConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Default backend name when a create request does not specify one.
    #[serde(default)]
    pub default_backend: Option<String>,
    /// How long `create` waits for the runtime to become reachable before failing.
    #[serde(default)]
    pub readiness_timeout_secs: Option<u64>,
    /// Whether `create` waits for the in-VM agent to register a reverse tunnel before reporting
    /// ready (`PoolReadiness`); `false` uses `ImmediateReadiness` (mock/e2e). Read by the server from
    /// `PATHWARD_PATHWAYS_REQUIRE_TUNNEL`; present here so that override is a recognized `Root` field.
    #[serde(default)]
    pub require_tunnel: Option<bool>,
    /// Cluster-wide cap on concurrently-live Pathways (`0`/absent = uncapped).
    #[serde(default)]
    pub max_total: Option<u32>,
    /// Labels a host agent must carry to be eligible for selection.
    #[serde(default)]
    pub host_select_labels: std::collections::BTreeMap<String, String>,
    /// Per-role resource limits, keyed by role name.
    #[serde(default)]
    pub role_limits: std::collections::BTreeMap<String, PathwayLimitsConfig>,
}

/// Per-role Pathway resource ceilings (specs/pathways; Requirement 11.3). A `0`/empty field means
/// "no restriction from this role".
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct PathwayLimitsConfig {
    /// Backends this role may target (empty = any registered backend).
    #[serde(default)]
    pub backends: Vec<String>,
    #[serde(default)]
    pub max_vcpus: u32,
    #[serde(default)]
    pub max_mem_mib: u32,
    #[serde(default)]
    pub max_disk_mib: u32,
    /// Max concurrently-live Pathways for an owner holding this role (`0` = unset).
    #[serde(default)]
    pub max_per_owner: u32,
    /// Egress modes this role may request (`restricted`/`unrestricted`; empty = any).
    #[serde(default)]
    pub egress_modes: Vec<String>,
    /// Roles this role may delegate into a Pathway (empty = none delegatable).
    #[serde(default)]
    pub delegatable_roles: Vec<String>,
}

impl Root {
    /// Parse a YAML document with strict (`deny_unknown_fields`) semantics. No env overrides applied.
    pub fn from_yaml_str(s: &str) -> Result<Root> {
        Self::load_str_with_env(s, std::iter::empty())
    }

    /// Cross-field validation beyond what serde enforces structurally.
    pub fn validate(&self) -> Result<()> {
        if self.version.trim().is_empty() {
            return Err(Error::bad_parameter("config: version must not be empty"));
        }
        if self.cluster_name.trim().is_empty() {
            return Err(Error::bad_parameter(
                "config: cluster_name must not be empty",
            ));
        }
        if let Some(domain) = self
            .auth
            .as_ref()
            .and_then(|a| a.workload_trust_domain.as_deref())
        {
            pw_rbac::workload::validate_trust_domain(domain)?;
        }
        if let Some(recording) = &self.recording {
            recording.validate()?;
        }
        Ok(())
    }

    /// Establish the cluster's immutable workload issuer choice and namespace before serving
    /// requests. The choice is a durable first-write fence: replicas with conflicting choices
    /// cannot race into different signer sets.
    pub async fn pin_workload_trust_domain(
        &self,
        backend: &dyn pw_backend::Backend,
    ) -> Result<Option<String>> {
        use pw_backend::{Batch, Condition, Item, Mutation};
        const CHOICE: &str = "/workload_identity/enabled";
        const PIN: &str = "/workload_identity/trust_domain";
        let auth = self.auth.as_ref();
        let configured = auth.and_then(|a| a.workload_issuer_enabled);
        let domain = auth.and_then(|a| a.workload_trust_domain.as_deref());
        if let Some(domain) = domain {
            pw_rbac::workload::validate_trust_domain(domain)?;
        }
        let required_domain = || {
            domain.ok_or_else(|| {
                Error::bad_parameter("workload issuer requires an explicit trust domain")
            })
        };
        let row = match backend.get(CHOICE).await {
            Ok(row) => row,
            Err(Error::NotFound(_)) => {
                if backend.watermark(&[]).await?.cursor.has_history()
                    || !backend.get_range("", "\u{10ffff}", 1).await?.is_empty()
                {
                    // Another first-start replica may have committed after our initial read.
                    backend.get(CHOICE).await.map_err(|error| match error {
                        Error::NotFound(_) => Error::access_denied(
                            "workload issuer bootstrap record missing on retained backend",
                        ),
                        other => other,
                    })?
                } else {
                    let (value, mut writes) = if configured == Some(false) {
                        (br#""disabled""#.as_slice(), Vec::new())
                    } else {
                        (
                            br#""pending""#.as_slice(),
                            vec![Mutation::Put(Item::new(PIN, required_domain()?.as_bytes()))],
                        )
                    };
                    writes.push(Mutation::Put(Item::new(CHOICE, value)));
                    match backend
                        .conditional_batch(Batch {
                            operation_id: uuid::Uuid::new_v4().to_string(),
                            checks: vec![
                                Condition::Absent { key: CHOICE.into() },
                                Condition::Absent { key: PIN.into() },
                            ],
                            writes,
                        })
                        .await
                    {
                        Ok(_) | Err(Error::AlreadyExists(_)) => backend.get(CHOICE).await?,
                        Err(error) => return Err(error),
                    }
                }
            }
            Err(error) => return Err(error),
        };
        match row.value.as_slice() {
            br#""disabled""#
                if configured == Some(true) || (configured.is_none() && domain.is_some()) =>
            {
                return Err(Error::bad_parameter(
                    "retained opt-out requires reviewed issuer activation",
                ))
            }
            br#""disabled""# => return Ok(None),
            br#""pending""# if configured == Some(false) => {
                return Err(Error::bad_parameter(
                    "conflicting workload issuer bootstrap choices",
                ))
            }
            br#""pending""# | br#""active""# | br#""suspended""# => {}
            _ => {
                return Err(Error::access_denied(
                    "invalid workload issuer bootstrap record",
                ))
            }
        }
        let domain = required_domain()?;
        let pin = backend.get(PIN).await?;
        if pin.value != domain.as_bytes() {
            return Err(Error::bad_parameter(
                "configured workload trust domain differs from cluster pin",
            ));
        }
        if configured == Some(false) && row.value == br#""active""# {
            match backend
                .conditional_batch(Batch {
                    operation_id: uuid::Uuid::new_v4().to_string(),
                    checks: vec![
                        Condition::Revision {
                            key: row.key.clone(),
                            revision: row.revision,
                        },
                        Condition::Revision {
                            key: pin.key,
                            revision: pin.revision,
                        },
                    ],
                    writes: vec![Mutation::Put(Item::new(CHOICE, br#""suspended""#))],
                })
                .await
            {
                Ok(_) => {}
                Err(Error::AlreadyExists(_))
                    if backend.get(CHOICE).await?.value == br#""suspended""# => {}
                Err(error) => return Err(error),
            }
        }
        Ok(Some(domain.to_owned()))
    }

    /// One-shot operator decision, never called by normal startup or restore.
    pub async fn activate_workload_issuer(&self, backend: &dyn pw_backend::Backend) -> Result<()> {
        use pw_backend::{Batch, Condition, Item, Mutation};
        const CHOICE: &str = "/workload_identity/enabled";
        const PIN: &str = "/workload_identity/trust_domain";
        let domain = self
            .auth
            .as_ref()
            .filter(|a| a.workload_issuer_enabled == Some(true))
            .and_then(|a| a.workload_trust_domain.as_deref())
            .ok_or_else(|| {
                Error::bad_parameter("activation requires explicit enabled=true and a trust domain")
            })?;
        pw_rbac::workload::validate_trust_domain(domain)?;
        let row = backend.get(CHOICE).await?;
        let mut checks = vec![
            Condition::Revision {
                key: row.key,
                revision: row.revision,
            },
            Condition::Absent {
                key: format!("/workload/control/{domain}/drain"),
            },
        ];
        let mut writes = Vec::new();
        let next = match row.value.as_slice() {
            br#""disabled""# => {
                checks.push(Condition::Absent { key: PIN.into() });
                writes.push(Mutation::Put(Item::new(PIN, domain.as_bytes())));
                br#""pending""#.as_slice()
            }
            br#""suspended""# => {
                let pin = backend.get(PIN).await?;
                if pin.value != domain.as_bytes() {
                    return Err(Error::bad_parameter(
                        "configured workload trust domain differs from cluster pin",
                    ));
                }
                checks.push(Condition::Revision {
                    key: pin.key,
                    revision: pin.revision,
                });
                br#""active""#.as_slice()
            }
            _ => {
                return Err(Error::bad_parameter(
                    "activation requires a retained opt-out or suspended issuer",
                ))
            }
        };
        writes.push(Mutation::Put(Item::new(CHOICE, next)));
        backend
            .conditional_batch(Batch {
                operation_id: uuid::Uuid::new_v4().to_string(),
                checks,
                writes,
            })
            .await?;
        Ok(())
    }

    /// Load from a file, apply `PATHWARD_*` overrides from the process environment, then validate.
    pub fn load(path: &Path) -> Result<Root> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| Error::not_found(format!("config read {}: {e}", path.display())))?;
        Self::load_str_with_env(&raw, std::env::vars())
            .map_err(|error| Error::bad_parameter(format!("{}: {error}", path.display())))
    }

    /// Testable core: parse `raw`, apply overrides from `env`, deserialize strictly, validate.
    pub fn load_str_with_env<I>(raw: &str, env: I) -> Result<Root>
    where
        I: IntoIterator<Item = (String, String)>,
    {
        let mut doc: Value = serde_yaml::from_str(raw)
            .map_err(|e| Error::bad_parameter(format!("config parse: {e}")))?;
        let v2 = match doc.get("version").and_then(Value::as_str) {
            Some("v2") => true,
            Some("v1") => false,
            _ => return Err(Error::bad_parameter("config: version must be v1 or v2")),
        };
        if v2 {
            // Validate the file's hierarchy before applying any overrides; an env var must
            // never make a mixed or unrecognized file valid.
            check_v2_resource_sections(&doc, "config")?;
            let wire: V2Document = decode_yaml_value(doc, "config")?;
            if wire.auth_service.cluster_name.trim().is_empty() {
                return Err(Error::bad_parameter(
                    "auth_service.cluster_name must not be empty",
                ));
            }
            let proxy = ProxyConfig {
                listen_addr: wire.proxy_service.web_listen_addr,
                public_addr: wire.proxy_service.public_addr,
                admin_ui_enabled: wire.proxy_service.admin_ui_enabled,
                data_dir: wire.proxy_service.data_dir,
                join_token: None,
            };
            check_proxy_endpoints(&proxy)?;
            let mut canonical = serde_yaml::Mapping::new();
            canonical.insert("version".into(), "v1".into());
            canonical.insert("cluster_name".into(), wire.auth_service.cluster_name.into());
            if wire.auth_service.workload_trust_domain.is_some()
                || wire.auth_service.workload_issuer_enabled.is_some()
            {
                let mut auth = serde_yaml::Mapping::new();
                if let Some(enabled) = wire.auth_service.workload_issuer_enabled {
                    auth.insert("workload_issuer_enabled".into(), enabled.into());
                }
                if let Some(domain) = wire.auth_service.workload_trust_domain {
                    auth.insert("workload_trust_domain".into(), domain.into());
                }
                canonical.insert("auth".into(), Value::Mapping(auth));
            }
            canonical.insert(
                "proxy".into(),
                serde_yaml::to_value(proxy)
                    .map_err(|_| Error::internal("encode proxy configuration"))?,
            );
            doc = Value::Mapping(canonical);
        }
        apply_env_overrides(&mut doc, env)?;
        let root: Root = decode_yaml_value(doc, "config")?;
        if let (true, Some(proxy)) = (v2, &root.proxy) {
            check_proxy_endpoints(proxy)?;
        }
        root.validate()?;
        Ok(root)
    }
}

fn check_proxy_endpoints(proxy: &ProxyConfig) -> Result<()> {
    for (field, value) in [
        ("web_listen_addr", &proxy.listen_addr),
        ("public_addr", &proxy.public_addr),
    ] {
        if !value.parse::<http::uri::Authority>().is_ok_and(|addr| {
            !addr.host().is_empty()
                && !addr.as_str().contains('@')
                && addr.port_u16().is_some_and(|port| port != 0)
        }) {
            return Err(Error::bad_parameter(format!(
                "proxy_service.{field}: expected host:port"
            )));
        }
    }
    Ok(())
}

// These are service declarations, not aliases for a static HTTP/TCP application. Reject even
// disabled sections instead of silently dropping their selectors or implying a supported mode.
fn check_v2_resource_sections(doc: &Value, source: &str) -> Result<()> {
    for (key, reason) in [
        (
            "kubernetes_service",
            "no qualified Kubernetes API-server profile",
        ),
        (
            "db_service",
            "native database access requires a database coordinator",
        ),
        (
            "discovery_service",
            "dynamic resource reconciliation is not implemented",
        ),
        (
            "ssh_service",
            "no v2 SSH service profile; the native SSH service does not serve SFTP",
        ),
    ] {
        if doc.get(key).is_some() {
            return Err(Error::bad_parameter(format!("{source}: {key}: {reason}")));
        }
    }
    if doc
        .get("app_service")
        .and_then(|app| app.get("resources"))
        .is_some()
    {
        return Err(Error::bad_parameter(format!(
            "{source}: app_service.resources: dynamic selectors are unsupported; use app_service.apps only for explicitly named applications"
        )));
    }
    Ok(())
}

/// Preserve the nested field path without echoing accidentally supplied secret values.
fn decode_yaml_value<T: serde::de::DeserializeOwned>(doc: Value, source: &str) -> Result<T> {
    serde_path_to_error::deserialize(doc).map_err(|error| {
        let path = error.path();
        let detail = error.inner().to_string();
        let reason = if detail.starts_with("unknown field") || detail.starts_with("missing field") {
            detail.as_str()
        } else {
            "invalid value for field"
        };
        Error::bad_parameter(format!("{source}: {path}: {reason}"))
    })
}

/// Top-level `Root` sections that a `PATHWARD_<SECTION>_<KEY>` variable may override. Any other
/// prefix is **ignored** here: components read those variables directly from the environment (e.g.
/// the server's secret `PATHWARD_JOIN_TOKEN` / `PATHWARD_ENCRYPTION_KEY` and toggles like
/// `PATHWARD_JOIN_ROLES` / `PATHWARD_BOOTSTRAP_ADMIN_DIR` / `PATHWARD_QUALIFICATION_*` /
/// `PATHWARD_FEDERATION_*` / `PATHWARD_WEB_ADMIN_*`), and they are not part of `Root`. Skipping them
/// lets a strict `--config` load succeed even when those variables are present in the environment.
/// (Keep this in sync with the optional section fields on [`Root`].)
const OVERRIDABLE_SECTIONS: &[&str] = &[
    "auth",
    "proxy",
    "ssh",
    "kube",
    "app",
    "connector",
    "debug",
    "pathways",
    "sso",
    "recording",
];

/// A `Root` with every optional section present and every scalar field set, so serializing it
/// exposes every key a `PATHWARD_<SECTION>_<KEY>` override can address.
fn fully_populated_root() -> Root {
    Root {
        version: "v1".into(),
        cluster_name: "c".into(),
        auth: Some(AuthConfig {
            max_join_attempts_per_ip: Some(5),
            cert_ttl: Some("1h".into()),
            workload_issuer_enabled: Some(false),
            workload_trust_domain: Some("example.org".into()),
        }),
        proxy: Some(ProxyConfig {
            listen_addr: "0.0.0.0:443".into(),
            public_addr: "p.example.com:443".into(),
            join_token: Some("t".into()),
            data_dir: Some("/d".into()),
            admin_ui_enabled: true,
        }),
        ssh: Some(SshConfig {
            proxy_addr: "p:443".into(),
            labels: Default::default(),
        }),
        kube: Some(KubeConfig {
            proxy_addr: "p:443".into(),
        }),
        app: Some(AppConfig {
            proxy_addr: "p:443".into(),
            join_token: Some("t".into()),
            data_dir: Some("/d".into()),
        }),
        connector: Some(ConnectorConfig {
            proxy_addr: "p:443".into(),
            destination_dir: Some("/d".into()),
        }),
        debug: Some(DebugConfig {
            listen_addr: "127.0.0.1:1".into(),
        }),
        pathways: Some(PathwaysConfig {
            enabled: true,
            default_backend: Some("b".into()),
            readiness_timeout_secs: Some(3),
            require_tunnel: Some(true),
            max_total: Some(4),
            ..Default::default()
        }),
        sso: Some(SsoConfig::default()),
        recording: Some(RecordingConfig {
            retention: Some("90d".into()),
            ..Default::default()
        }),
    }
}

/// Every `PATHWARD_<SECTION>_<KEY>` name that [`apply_env_overrides`] accepts, sorted and
/// deduplicated. Derived from a fully populated [`Root`]: each scalar key of each
/// [`OVERRIDABLE_SECTIONS`] entry yields one name. Structured keys (lists and maps such as
/// `sso.connectors` or `pathways.role_limits`) are YAML-only and are not listed, so `sso`
/// contributes nothing. A section that cannot be enumerated is listed as `PATHWARD_<SECTION>_*`;
/// none is in that state today.
pub fn override_variables() -> Vec<String> {
    let doc = serde_yaml::to_value(fully_populated_root()).unwrap_or(Value::Null);
    let mut names = BTreeSet::new();
    for section in OVERRIDABLE_SECTIONS {
        let upper = section.to_ascii_uppercase();
        let Some(Value::Mapping(map)) = doc.get(*section) else {
            names.insert(format!("PATHWARD_{upper}_*"));
            continue;
        };
        for (key, value) in map {
            let scalar = matches!(value, Value::Bool(_) | Value::Number(_) | Value::String(_));
            if let (true, Some(key)) = (scalar, key.as_str()) {
                names.insert(format!("PATHWARD_{upper}_{}", key.to_ascii_uppercase()));
            }
        }
    }
    names.into_iter().collect()
}

/// Legacy override names that `apply_env_overrides` rejects with an error instead of applying.
/// The documentation generator labels these as rejected so they are never presented as usable.
pub const REJECTED_LEGACY_VARIABLES: &[&str] =
    &["PATHWARD_AUTH_LISTEN_ADDR", "PATHWARD_PROXY_AUTH_ADDR"];

/// Apply canonical `PATHWARD_<SECTION>_<KEY>` overrides after file-version dispatch.
fn apply_env_overrides<I>(doc: &mut Value, env: I) -> Result<()>
where
    I: IntoIterator<Item = (String, String)>,
{
    const PREFIX: &str = "PATHWARD_";
    for (name, value) in env {
        if REJECTED_LEGACY_VARIABLES.contains(&name.as_str()) {
            return Err(Error::bad_parameter(format!(
                "config: legacy environment override {name} is no longer supported"
            )));
        }
        let Some(rest) = name.strip_prefix(PREFIX) else {
            continue;
        };
        let Some((section, key)) = rest.split_once('_') else {
            continue;
        };
        let section = section.to_ascii_lowercase();
        if !OVERRIDABLE_SECTIONS.contains(&section.as_str()) {
            continue;
        }
        let key = key.to_ascii_lowercase();

        let scalar: Value =
            serde_yaml::from_str(&value).unwrap_or_else(|_| Value::String(value.clone()));

        let map = doc
            .as_mapping_mut()
            .ok_or_else(|| Error::bad_parameter("config: root is not a mapping"))?;
        let section_val = map
            .entry(Value::String(section))
            .or_insert_with(|| Value::Mapping(serde_yaml::Mapping::new()));
        let section_map = section_val
            .as_mapping_mut()
            .ok_or_else(|| Error::bad_parameter("config: section is not a mapping"))?;
        section_map.insert(Value::String(key), scalar);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_test_support::{required, TestResult};

    const MINIMAL: &str = r#"
version: v1
cluster_name: test-cluster
auth:
  max_join_attempts_per_ip: 10
  cert_ttl: 1h
proxy:
  listen_addr: "0.0.0.0:443"
  public_addr: "cluster.example.com:443"
ssh:
  proxy_addr: "proxy:443"
"#;

    fn no_env() -> Vec<(String, String)> {
        Vec::new()
    }

    fn rejected(yaml: &str, env: Vec<(String, String)>) -> TestResult<Error> {
        match Root::load_str_with_env(yaml, env) {
            Err(error) => Ok(error),
            Ok(_) => Err("configuration was unexpectedly accepted".into()),
        }
    }

    #[tokio::test]
    async fn workload_fresh_default_pins_one_domain_and_never_reassigns() -> TestResult {
        use pw_backend::{Backend, MemoryBackend};
        let backend = MemoryBackend::new();
        let disabled = Root::from_yaml_str(MINIMAL)?;
        assert!(disabled.pin_workload_trust_domain(&*backend).await.is_err());
        assert!(backend
            .get_range("/workload_identity/", "/workload_identity0", 0)
            .await?
            .is_empty());
        let yaml = |domain: &str| {
            format!("version: v2\nauth_service: {{cluster_name: c, workload_trust_domain: '{domain}'}}\nproxy_service: {{web_listen_addr: 'localhost:443', public_addr: 'public:443'}}")
        };
        assert!(Root::from_yaml_str(&yaml("spiffe://wrong/path")).is_err());
        let first = Root::from_yaml_str(&yaml("prod.example.org"))?;
        let other = Root::from_yaml_str(&yaml("test.example.org"))?;
        let (a, b) = tokio::join!(
            first.pin_workload_trust_domain(&*backend),
            other.pin_workload_trust_domain(&*backend)
        );
        let winner = match (a, b) {
            (Ok(Some(name)), Err(Error::BadParameter(_))) if name == "prod.example.org" => &first,
            (Err(Error::BadParameter(_)), Ok(Some(name))) if name == "test.example.org" => &other,
            _ => return Err("competing trust domains did not produce exactly one owner".into()),
        };
        assert!(disabled.pin_workload_trust_domain(&*backend).await.is_err());
        assert!(winner.pin_workload_trust_domain(&*backend).await?.is_some());
        Ok(())
    }

    #[tokio::test]
    async fn workload_retained_opt_out_requires_reviewed_activation() -> TestResult {
        use pw_backend::{Backend, Item, MemoryBackend};
        let backend = MemoryBackend::new();
        let config = |section: &str| {
            Root::from_yaml_str(&format!(
                "version: v1\ncluster_name: test\nauth: {{{section}}}"
            ))
        };
        let off = config("workload_issuer_enabled: false")?;
        let on = config("workload_issuer_enabled: true, workload_trust_domain: fresh.test")?;
        assert_eq!(off.pin_workload_trust_domain(&*backend).await?, None);
        assert_eq!(
            config("")?.pin_workload_trust_domain(&*backend).await?,
            None
        );
        assert!(matches!(
            backend.get("/workload_identity/trust_domain").await,
            Err(Error::NotFound(_))
        ));
        assert!(on.pin_workload_trust_domain(&*backend).await.is_err());
        on.activate_workload_issuer(&*backend).await?;
        assert_eq!(
            on.pin_workload_trust_domain(&*backend).await?.as_deref(),
            Some("fresh.test")
        );
        let retained = MemoryBackend::new();
        retained.create(Item::new("retained", b"data")).await?;
        assert!(on.pin_workload_trust_domain(&*retained).await.is_err());
        assert!(on.activate_workload_issuer(&*retained).await.is_err());
        Ok(())
    }

    #[test]
    fn valid_config_loads() -> TestResult {
        let root = Root::load_str_with_env(MINIMAL, no_env())?;
        assert_eq!(root.version, "v1");
        assert_eq!(root.cluster_name, "test-cluster");
        assert_eq!(
            required(root.auth.as_ref(), "auth section missing")?.max_join_attempts_per_ip,
            Some(10)
        );
        assert_eq!(
            required(root.ssh.as_ref(), "SSH section missing")?.proxy_addr,
            "proxy:443"
        );
        Ok(())
    }

    #[test]
    fn v2_service_config_maps_to_effective_runtime_model() -> TestResult {
        let yaml = r#"
version: v2
auth_service:
  cluster_name: destination
proxy_service:
  web_listen_addr: "127.0.0.1:8443"
  public_addr: "public.example:443"
  data_dir: /var/lib/pathwarden
"#;
        let root = Root::load_str_with_env(yaml, no_env())?;
        assert_eq!(root.cluster_name, "destination");
        assert_eq!(
            required(root.proxy.as_ref(), "proxy missing")?.listen_addr,
            "127.0.0.1:8443"
        );
        assert_eq!(
            required(root.proxy.as_ref(), "proxy missing")?.public_addr,
            "public.example:443"
        );
        assert_eq!(
            required(root.proxy.as_ref(), "proxy missing")?
                .data_dir
                .as_deref(),
            Some("/var/lib/pathwarden")
        );
        Ok(())
    }

    #[test]
    fn v2_service_environment_overrides_have_field_paths() -> TestResult {
        let yaml = r#"
version: v2
auth_service: { cluster_name: file-cluster }
proxy_service:
  web_listen_addr: "127.0.0.1:8443"
  public_addr: "file.example:443"
"#;
        let root = Root::load_str_with_env(
            yaml,
            vec![
                (
                    "PATHWARD_PROXY_PUBLIC_ADDR".into(),
                    "env.example:443".into(),
                ),
                ("PATHWARD_PROXY_LISTEN_ADDR".into(), "0.0.0.0:9443".into()),
            ],
        )?;
        assert_eq!(
            required(root.proxy.as_ref(), "proxy missing")?.public_addr,
            "env.example:443"
        );
        assert_eq!(
            required(root.proxy.as_ref(), "proxy missing")?.listen_addr,
            "0.0.0.0:9443"
        );
        Ok(())
    }

    #[test]
    fn v2_rejections_name_the_ambiguous_or_unsupported_field() -> TestResult {
        let file = include_str!("../../../examples/config/pathwarden.yaml");
        for (invalid, field) in [
            (format!("{file}\ncluster_name: ''"), "cluster_name"),
            (format!("{file}\nkube: null"), "kube"),
            (format!("{file}\nauth_service: {{}}"), "auth_service"),
            (
                file.replace("cluster_name:", "enabled: false\n  cluster_name:"),
                "enabled",
            ),
            (
                file.replace("localhost:18443", "https://example.org"),
                "proxy_service.public_addr",
            ),
        ] {
            assert!(
                rejected(&invalid, no_env())?.to_string().contains(field),
                "{field}"
            );
        }
        Ok(())
    }
    #[test]
    fn policy_only_auth_config_loads() -> TestResult {
        let yaml =
            "version: v1\ncluster_name: c\nauth:\n  max_join_attempts_per_ip: 3\n  cert_ttl: 1h\n";
        let root = Root::load_str_with_env(yaml, no_env())?;
        let auth = required(root.auth.as_ref(), "auth section missing")?;
        assert_eq!(auth.max_join_attempts_per_ip, Some(3));
        assert_eq!(auth.cert_ttl.as_deref(), Some("1h"));
        assert!(root.proxy.is_none());
        Ok(())
    }

    #[test]
    fn unknown_top_level_field_is_rejected() -> TestResult {
        let yaml = format!("{MINIMAL}\nbogus_field: 1\n");
        let err = rejected(&yaml, no_env())?;
        assert!(matches!(err, Error::BadParameter(_)));
        Ok(())
    }

    #[test]
    fn admin_ui_enabled_defaults_to_false() -> TestResult {
        // The flag is absent in MINIMAL, so it must default off.
        let root = Root::load_str_with_env(MINIMAL, no_env())?;
        assert!(!required(root.proxy.as_ref(), "proxy section missing")?.admin_ui_enabled);
        Ok(())
    }

    #[test]
    fn admin_ui_enabled_parses_true() -> TestResult {
        let yaml = r#"
version: v1
cluster_name: c
proxy:
  listen_addr: "0.0.0.0:443"
  public_addr: "cluster.example.com:443"
  admin_ui_enabled: true
"#;
        let root = Root::load_str_with_env(yaml, no_env())?;
        assert!(required(root.proxy.as_ref(), "proxy section missing")?.admin_ui_enabled);
        Ok(())
    }

    #[test]
    fn admin_ui_enabled_env_override() -> TestResult {
        // PATHWARD_PROXY_ADMIN_UI_ENABLED=true flips the default-off flag, type preserved as bool.
        let env = vec![(
            "PATHWARD_PROXY_ADMIN_UI_ENABLED".to_string(),
            "true".to_string(),
        )];
        let root = Root::load_str_with_env(MINIMAL, env)?;
        assert!(required(root.proxy.as_ref(), "proxy section missing")?.admin_ui_enabled);
        Ok(())
    }

    #[test]
    fn auth_addr_on_non_proxy_service_is_rejected() -> TestResult {
        // The structural rule: ssh has no auth_addr field, so deny_unknown_fields rejects it.
        let yaml = r#"
version: v1
cluster_name: c
ssh:
  proxy_addr: "proxy:443"
  auth_addr: "localhost:3025"
"#;
        let err = rejected(yaml, no_env())?;
        assert!(matches!(err, Error::BadParameter(_)));
        Ok(())
    }

    #[test]
    fn legacy_auth_fields_are_rejected() -> TestResult {
        let yaml = "version: v1\ncluster_name: c\nauth:\n  listen_addr: '0.0.0.0:3025'\n";
        let err = rejected(yaml, no_env())?;
        assert!(matches!(err, Error::BadParameter(_)));
        let yaml = "version: v1\ncluster_name: c\nproxy:\n  listen_addr: '0.0.0.0:443'\n  public_addr: c\n  auth_addr: '127.0.0.1:3025'\n";
        let err = rejected(yaml, no_env())?;
        assert!(matches!(err, Error::BadParameter(_)));
        Ok(())
    }

    #[test]
    fn empty_cluster_name_fails_validation() -> TestResult {
        let yaml = "version: v1\ncluster_name: \"\"\n";
        let err = rejected(yaml, no_env())?;
        assert!(matches!(err, Error::BadParameter(_)));
        Ok(())
    }

    #[test]
    fn legacy_env_overrides_are_rejected() -> TestResult {
        assert_eq!(REJECTED_LEGACY_VARIABLES.len(), 2);
        for &name in REJECTED_LEGACY_VARIABLES {
            let err = rejected(
                MINIMAL,
                vec![(name.to_string(), "127.0.0.1:3025".to_string())],
            )?;
            assert!(matches!(err, Error::BadParameter(_)));
        }
        Ok(())
    }

    #[test]
    fn env_override_preserves_numeric_type() -> TestResult {
        let env = vec![(
            "PATHWARD_AUTH_MAX_JOIN_ATTEMPTS_PER_IP".to_string(),
            "25".to_string(),
        )];
        let root = Root::load_str_with_env(MINIMAL, env)?;
        assert_eq!(
            required(root.auth.as_ref(), "auth section missing")?.max_join_attempts_per_ip,
            Some(25)
        );
        Ok(())
    }

    #[test]
    fn unrelated_env_vars_are_ignored() -> TestResult {
        let env = vec![("HOME".to_string(), "/root".to_string())];
        let root = Root::load_str_with_env(MINIMAL, env)?;
        assert_eq!(root.cluster_name, "test-cluster");
        Ok(())
    }

    const WITH_PATHWAYS: &str = r#"
version: v1
cluster_name: test-cluster
pathways:
  enabled: true
  default_backend: mock
  readiness_timeout_secs: 45
  max_total: 100
  host_select_labels:
    zone: us-east-1
  role_limits:
    pathway-user:
      backends: [mock, firecracker]
      max_vcpus: 4
      max_mem_mib: 4096
      max_per_owner: 3
      egress_modes: [restricted]
      delegatable_roles: [viewer]
"#;

    #[test]
    fn pathways_section_parses() -> TestResult {
        let root = Root::load_str_with_env(WITH_PATHWAYS, no_env())?;
        let pw = required(root.pathways.as_ref(), "pathways section missing")?;
        assert!(pw.enabled);
        assert_eq!(pw.default_backend.as_deref(), Some("mock"));
        assert_eq!(pw.readiness_timeout_secs, Some(45));
        assert_eq!(pw.max_total, Some(100));
        assert_eq!(
            pw.host_select_labels.get("zone").map(String::as_str),
            Some("us-east-1")
        );
        let limits = required(
            pw.role_limits.get("pathway-user"),
            "pathway-user limits missing",
        )?;
        assert_eq!(
            limits.backends,
            vec!["mock".to_string(), "firecracker".to_string()]
        );
        assert_eq!(limits.max_vcpus, 4);
        assert_eq!(limits.max_per_owner, 3);
        assert_eq!(limits.egress_modes, vec!["restricted".to_string()]);
        assert_eq!(limits.delegatable_roles, vec!["viewer".to_string()]);
        Ok(())
    }

    #[test]
    fn pathways_env_overrides_scalar_fields() -> TestResult {
        let env = vec![
            (
                "PATHWARD_PATHWAYS_DEFAULT_BACKEND".to_string(),
                "firecracker".to_string(),
            ),
            ("PATHWARD_PATHWAYS_ENABLED".to_string(), "true".to_string()),
            ("PATHWARD_PATHWAYS_MAX_TOTAL".to_string(), "7".to_string()),
        ];
        let root = Root::load_str_with_env(WITH_PATHWAYS, env)?;
        let pw = required(root.pathways.as_ref(), "pathways section missing")?;
        assert_eq!(pw.default_backend.as_deref(), Some("firecracker"));
        assert!(pw.enabled);
        assert_eq!(pw.max_total, Some(7)); // numeric type preserved through YAML scalar reparse
        Ok(())
    }

    #[test]
    fn pathways_unknown_field_is_rejected() -> TestResult {
        let yaml = "version: v1\ncluster_name: c\npathways:\n  bogus: 1\n";
        let err = rejected(yaml, no_env())?;
        assert!(matches!(err, Error::BadParameter(_)));
        Ok(())
    }

    #[test]
    fn foreign_env_vars_are_ignored_not_fatal() -> TestResult {
        // Variables whose section is not a Root section (secrets/toggles the server reads directly
        // from the environment) must not break a strict --config load, while a real-section override
        // applied alongside them still takes effect.
        let env = vec![
            (
                "PATHWARD_ENCRYPTION_KEY".to_string(),
                "deadbeef".to_string(),
            ),
            ("PATHWARD_JOIN_TOKEN".to_string(), "secret".to_string()),
            ("PATHWARD_JOIN_ROLES".to_string(), "node,app".to_string()),
            ("PATHWARD_RBAC_ENFORCE_APP".to_string(), "true".to_string()),
            (
                "PATHWARD_BOOTSTRAP_ADMIN_DIR".to_string(),
                "/admin".to_string(),
            ),
            ("PATHWARD_FEDERATION_NAME".to_string(), "root".to_string()),
            ("PATHWARD_WEB_ADMIN_PASSWORD".to_string(), "pw".to_string()),
        ];
        let root = Root::load_str_with_env(MINIMAL, env)?;
        assert_eq!(root.cluster_name, "test-cluster");
        Ok(())
    }

    #[test]
    fn known_section_unknown_key_override_still_rejected() -> TestResult {
        // A typo'd key under a real section is applied and then caught by deny_unknown_fields, so
        // override typos are not silently swallowed.
        let env = vec![(
            "PATHWARD_PROXY_LISTEN_ADDRX".to_string(),
            "0.0.0.0:1".to_string(),
        )];
        let err = rejected(MINIMAL, env)?;
        assert!(matches!(err, Error::BadParameter(_)));
        Ok(())
    }

    #[test]
    fn recording_absent_yields_no_section() -> TestResult {
        // The absent section means recording is off — behavior identical to today (REQ-037).
        let root = Root::load_str_with_env(MINIMAL, no_env())?;
        assert!(root.recording.is_none());
        Ok(())
    }

    #[test]
    fn recording_defaults_when_present_but_sparse() -> TestResult {
        let yaml = "version: v1\ncluster_name: c\nrecording:\n  enabled: true\n";
        let root = Root::load_str_with_env(yaml, no_env())?;
        let rec = required(root.recording.as_ref(), "recording section missing")?;
        assert!(rec.enabled);
        assert_eq!(rec.failure_policy, FailurePolicy::BestEffort);
        assert_eq!(rec.retention, None);
        assert_eq!(rec.retention_duration()?, None); // keep forever (REQ-035)
        assert_eq!(rec.max_recording_bytes, 64 * 1024 * 1024);
        Ok(())
    }

    #[test]
    fn recording_parses_full_section() -> TestResult {
        let yaml = r#"
version: v1
cluster_name: c
recording:
  enabled: true
  failure_policy: strict
  retention: 90d
  max_recording_bytes: 1048576
"#;
        let root = Root::load_str_with_env(yaml, no_env())?;
        let rec = required(root.recording.as_ref(), "recording section missing")?;
        assert!(rec.enabled);
        assert_eq!(rec.failure_policy, FailurePolicy::Strict);
        assert_eq!(
            rec.retention_duration()?,
            Some(Duration::from_secs(90 * 86_400))
        );
        assert_eq!(rec.max_recording_bytes, 1_048_576);
        Ok(())
    }

    #[test]
    fn recording_invalid_failure_policy_is_rejected() -> TestResult {
        // An unknown enum value fails at decode (REQ-023).
        let yaml =
            "version: v1\ncluster_name: c\nrecording:\n  enabled: true\n  failure_policy: paranoid\n";
        let err = rejected(yaml, no_env())?;
        assert!(matches!(err, Error::BadParameter(_)));
        Ok(())
    }

    #[test]
    fn recording_invalid_retention_names_the_field() -> TestResult {
        // Missing unit, bad number, and unknown unit each fail validation naming recording.retention.
        // The bare number is quoted so YAML keeps it a string and it reaches the retention parser.
        for bad in ["\"90\"", "xd", "5y"] {
            let yaml = format!(
                "version: v1\ncluster_name: c\nrecording:\n  enabled: true\n  retention: {bad}\n"
            );
            let err = rejected(&yaml, no_env())?;
            assert!(matches!(err, Error::BadParameter(_)));
            assert!(
                format!("{err:?}").contains("recording.retention"),
                "error must name the field, got: {err:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn recording_zero_max_bytes_is_rejected() -> TestResult {
        let yaml =
            "version: v1\ncluster_name: c\nrecording:\n  enabled: true\n  max_recording_bytes: 0\n";
        let err = rejected(yaml, no_env())?;
        assert!(matches!(err, Error::BadParameter(_)));
        assert!(format!("{err:?}").contains("recording.max_recording_bytes"));
        Ok(())
    }

    #[test]
    fn recording_unknown_field_is_rejected() -> TestResult {
        let yaml = "version: v1\ncluster_name: c\nrecording:\n  bogus: 1\n";
        let err = rejected(yaml, no_env())?;
        assert!(matches!(err, Error::BadParameter(_)));
        Ok(())
    }

    #[test]
    fn recording_env_override_flips_enabled() -> TestResult {
        let yaml = "version: v1\ncluster_name: c\nrecording:\n  enabled: false\n";
        let env = vec![("PATHWARD_RECORDING_ENABLED".to_string(), "true".to_string())];
        let root = Root::load_str_with_env(yaml, env)?;
        assert!(required(root.recording.as_ref(), "recording section missing")?.enabled);
        Ok(())
    }

    #[test]
    fn pathways_require_tunnel_parses_and_overrides() -> TestResult {
        let yaml =
            "version: v1\ncluster_name: c\npathways:\n  enabled: true\n  require_tunnel: true\n";
        let root = Root::load_str_with_env(yaml, no_env())?;
        assert_eq!(
            required(root.pathways.as_ref(), "pathways section missing")?.require_tunnel,
            Some(true)
        );
        // And the env override maps cleanly (section `pathways`, key `require_tunnel`).
        let env = vec![(
            "PATHWARD_PATHWAYS_REQUIRE_TUNNEL".to_string(),
            "false".to_string(),
        )];
        let root = Root::load_str_with_env(yaml, env)?;
        assert_eq!(
            required(root.pathways.as_ref(), "pathways section missing")?.require_tunnel,
            Some(false)
        );
        Ok(())
    }

    #[test]
    fn shared_yaml_file_loader_deserializes_strict_schemas() -> TestResult {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct TinyConfig {
            name: String,
        }

        let path = std::env::temp_dir().join(format!(
            "pw-config-shared-loader-{}.yaml",
            std::process::id()
        ));
        std::fs::write(&path, "name: relay-a\n")?;
        let config: TinyConfig = load_yaml_file(&path)?;
        std::fs::remove_file(path)?;
        assert_eq!(config.name, "relay-a");
        Ok(())
    }

    #[test]
    fn override_variables_cover_exactly_the_overridable_sections() -> TestResult {
        let doc = serde_yaml::to_value(fully_populated_root())?;
        let map = required(doc.as_mapping(), "root mapping")?;
        let mut sections: Vec<String> = map
            .keys()
            .filter_map(|k| k.as_str())
            .filter(|k| !matches!(*k, "version" | "cluster_name"))
            .map(str::to_string)
            .collect();
        sections.sort();
        let mut expected: Vec<String> =
            OVERRIDABLE_SECTIONS.iter().map(|s| s.to_string()).collect();
        expected.sort();
        assert_eq!(
            sections, expected,
            "Root sections and OVERRIDABLE_SECTIONS diverged"
        );
        Ok(())
    }

    #[test]
    fn every_listed_override_variable_is_accepted() -> TestResult {
        let vars = override_variables();
        assert!(vars.contains(&"PATHWARD_PROXY_ADMIN_UI_ENABLED".to_string()));
        assert!(vars.contains(&"PATHWARD_PATHWAYS_REQUIRE_TUNNEL".to_string()));
        assert!(vars.contains(&"PATHWARD_RECORDING_FAILURE_POLICY".to_string()));
        assert!(!vars.iter().any(|v| v == "PATHWARD_PROXY_LISTEN_ADDRX"));
        let mut sorted = vars.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(vars, sorted, "list must be sorted and deduplicated");
        let base = serde_yaml::to_value(fully_populated_root())?;
        for name in vars.iter().filter(|v| !v.ends_with('*')) {
            let rest = required(name.strip_prefix("PATHWARD_"), "prefix")?;
            let (section, key) = required(rest.split_once('_'), "section_key")?;
            let (section, key) = (section.to_ascii_lowercase(), key.to_ascii_lowercase());
            let current = required(
                base.get(&section).and_then(|s| s.get(&key)),
                "populated key",
            )?;
            let new = match current {
                Value::Bool(b) => (!b).to_string(),
                Value::Number(n) => (n.as_u64().unwrap_or(0) + 1).to_string(),
                // The only enum-typed scalar: its value must be a variant name.
                Value::String(_) if key == "failure_policy" => "strict".to_string(),
                Value::String(s) => format!("{s}-x"),
                other => return Err(format!("{name}: non-scalar value {other:?}").into()),
            };
            let mut doc = base.clone();
            apply_env_overrides(&mut doc, vec![(name.clone(), new.clone())])?;
            let applied = required(doc.get(&section).and_then(|s| s.get(&key)), "applied key")?;
            assert_ne!(applied, current, "{name} was not applied");
            let _decoded: Root = decode_yaml_value(doc, "config")
                .map_err(|e| format!("{name}={new} rejected: {e}"))?;
        }
        Ok(())
    }

    #[test]
    fn near_miss_override_name_is_unlisted_and_rejected() -> TestResult {
        let mut doc = serde_yaml::to_value(fully_populated_root())?;
        apply_env_overrides(
            &mut doc,
            vec![("PATHWARD_PROXY_LISTEN_ADDRX".into(), "x".into())],
        )?;
        assert!(decode_yaml_value::<Root>(doc, "config").is_err());
        assert!(!override_variables().contains(&"PATHWARD_PROXY_LISTEN_ADDRX".to_string()));
        Ok(())
    }
}

#[cfg(test)]
mod sso_resource_tests {
    use super::*;
    use pw_test_support::TestResult;

    fn roles() -> BTreeSet<String> {
        ["viewer"].into_iter().map(str::to_string).collect()
    }

    #[test]
    fn static_oidc_config_uses_typed_resource_validation() -> TestResult {
        let config: SsoConfig = serde_yaml::from_str(
            r#"
connectors:
  - name: workforce
    issuer: https://idp.example.com
    client_id: pathwarden
    client_secret: secret/workforce
    redirect_uri: https://proxy.example.com/web/sso/callback
    trait_allowlist: [department]
    stable_subject_claim: employee_id
    verified_email_claim: email
    claim_mappings:
      - claim: groups
        value: readers
        roles: [viewer]
"#,
        )?;
        let resources = config.to_resources(&roles())?;
        assert_eq!(resources.len(), 1);
        assert_eq!(resources[0].name, "workforce");
        let pw_sso::resource::SsoConnectorSpec::Oidc(spec) = &resources[0].spec else {
            return Err("static connector did not become OIDC".into());
        };
        assert_eq!(spec.trait_allowlist, ["department"]);
        assert_eq!(spec.stable_subject_claim, "employee_id");
        assert_eq!(spec.verified_email_claim.as_deref(), Some("email"));
        Ok(())
    }

    #[test]
    fn static_config_rejects_duplicates_partial_endpoints_and_missing_roles() -> TestResult {
        let duplicate: SsoConfig = serde_yaml::from_str(
            r#"
connectors:
  - name: duplicate
    issuer: https://idp.example.com
    client_id: pathwarden
    client_secret: secret/workforce
    redirect_uri: https://proxy.example.com/callback
    claim_mappings:
      - { claim: groups, value: readers, roles: [viewer] }
  - name: duplicate
    issuer: https://idp.example.com
    client_id: pathwarden
    client_secret: secret/workforce
    redirect_uri: https://proxy.example.com/callback
    claim_mappings:
      - { claim: groups, value: readers, roles: [viewer] }
"#,
        )?;
        assert!(duplicate.to_resources(&roles()).is_err());

        let mut partial = duplicate.connectors[0].clone();
        partial.name = "partial".to_string();
        partial.authorization_endpoint = Some("https://idp.example.com/authorize".to_string());
        assert!(partial.to_resource(0, &roles()).is_err());

        let mut missing = duplicate.connectors[0].clone();
        missing.name = "missing".to_string();
        missing.claim_mappings[0].roles = vec!["not-created".to_string()];
        assert!(missing.to_resource(0, &roles()).is_err());
        Ok(())
    }

    #[test]
    fn typed_saml_resource_projects_and_rejects_untrusted_variants() -> TestResult {
        let config: SsoConfig = serde_yaml::from_str(
            r#"
resources:
  - schema_version: 1
    name: saml
    revision: 0
    enabled: true
    logout_policy: local_only
    kind: saml
    metadata_url: https://provider.test:9443/saml/metadata
    issuer: https://idp.test:8443/realms/pathwarden-offline
    audience: https://pw.test/saml
    assertion_consumer_url: https://pw.test/web/sso/saml/callback
    signing_certificates: [env:SAML_SIGNING_CERT]
    binding: http_post
    username_attribute: username
    mappings:
      - { claim: username, value: synthetic.saml.operator, roles: [viewer] }
"#,
        )?;
        let resources = config.to_resources(&roles())?;
        assert_eq!(resources.len(), 1);
        assert_eq!(resources[0].name, "saml");
        assert!(!format!("{resources:?}").contains("env:SAML_SIGNING_CERT"));

        let mut duplicate = config.clone();
        duplicate.resources.push(config.resources[0].clone());
        assert!(duplicate.to_resources(&roles()).is_err());

        let mut invalid_name = config.clone();
        invalid_name.resources[0].name = "bad/name".into();
        assert!(invalid_name.to_resources(&roles()).is_err());

        let mut test_mode = config.clone();
        if let pw_sso::resource::SsoConnectorSpec::Saml(spec) = &mut test_mode.resources[0].spec {
            spec.test_mode = true;
        }
        assert!(test_mode.to_resources(&roles()).is_err());

        let mut revision = config.clone();
        revision.resources[0].revision = 1;
        assert!(revision.to_resources(&roles()).is_err());

        let mut secret = config;
        if let pw_sso::resource::SsoConnectorSpec::Saml(spec) = &mut secret.resources[0].spec {
            spec.signing_certificates[0] =
                pw_sso::resource::SecretRef::new("certificate-material")?;
        }
        assert!(secret.to_resources(&roles()).is_err());
        Ok(())
    }
    #[test]
    fn routing_rejects_overlap_and_unavailable_targets() -> TestResult {
        let config = SsoRoutingConfig {
            preference: SsoPreference::Chooser,
            rules: vec![
                SsoRouteRule {
                    domain: Some("example.com".into()),
                    identifier: None,
                    connector: "corp".into(),
                    label: Some("Corporate".into()),
                },
                SsoRouteRule {
                    domain: Some("example.com".into()),
                    identifier: None,
                    connector: "other".into(),
                    label: None,
                },
            ],
        };
        assert!(config
            .validate(
                &["corp".to_string(), "other".to_string()]
                    .into_iter()
                    .collect()
            )
            .is_err());
        let unavailable = SsoRoutingConfig {
            rules: vec![SsoRouteRule {
                domain: Some("example.net".into()),
                identifier: None,
                connector: "missing".into(),
                label: None,
            }],
            ..Default::default()
        };
        assert!(unavailable
            .validate(&["corp".to_string()].into_iter().collect())
            .is_err());
        Ok(())
    }

    #[test]
    fn routing_matches_domain_hint_without_identity_authority() {
        let config = SsoRoutingConfig {
            rules: vec![SsoRouteRule {
                domain: Some("example.com".into()),
                identifier: None,
                connector: "corp".into(),
                label: None,
            }],
            ..Default::default()
        };
        assert_eq!(
            config
                .route("alice@example.com")
                .map(|rule| rule.connector.as_str()),
            Some("corp")
        );
        assert!(config.route("alice@other.test").is_none());
    }
}
