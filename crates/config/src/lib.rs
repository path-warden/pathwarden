//! Strict YAML configuration loader for pathwarden.
//!
//! Behavior (design.md §4; Requirement 20.3-4):
//! - **Strict parsing**: every config struct is `#[serde(deny_unknown_fields)]`, so a typo or a
//!   field placed on the wrong service (e.g. `auth_addr` under `ssh`) is a hard error.
//! - **Env overrides**: `PATHWARD_<SECTION>_<KEY>=value` overrides `section.key`. The value is
//!   parsed as a YAML scalar, so `PATHWARD_PROXY_LISTEN_ADDR=...` (string) and a numeric/bool
//!   override both work.
//! - **Structural rule**: only [`ProxyConfig`] has an `auth_addr`; the non-proxy service configs
//!   omit the field, so `deny_unknown_fields` rejects it there.
//! - **Validation**: required scalar fields are non-`Option`, so serde rejects their absence;
//!   [`Root::validate`] adds cross-field checks.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use pw_errs::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_yaml::Value;
use std::path::Path;

mod handle;
pub use handle::{
    is_runtime_mutable, ApplyOutcome, ConfigHandle, ConfigPatch, RUNTIME_MUTABLE_PATHS,
};

/// Top-level configuration document.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Root {
    pub version: String,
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
}

/// Optional OIDC SSO federation (specs/admin-console-completion; Requirement 14). Absent → no SSO.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct SsoConfig {
    #[serde(default)]
    pub connectors: Vec<SsoConnectorConfig>,
}

fn default_scopes() -> String {
    "openid email profile groups".to_string()
}
fn default_username_claim() -> String {
    "sub".to_string()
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
    #[serde(default)]
    pub claim_mappings: Vec<ClaimMappingConfig>,
    #[serde(default)]
    pub authorization_endpoint: Option<String>,
    #[serde(default)]
    pub token_endpoint: Option<String>,
    #[serde(default)]
    pub jwks_uri: Option<String>,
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
    pub listen_addr: String,
    #[serde(default)]
    pub max_join_attempts_per_ip: Option<u32>,
    #[serde(default)]
    pub cert_ttl: Option<String>,
}

/// Only the proxy dials auth directly, so it is the *only* config that carries `auth_addr`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ProxyConfig {
    pub listen_addr: String,
    pub public_addr: String,
    pub auth_addr: String,
    #[serde(default)]
    pub join_token: Option<String>,
    #[serde(default)]
    pub data_dir: Option<String>,
    /// Serve the admin web console on the proxy public ingress. Off by default so the console (and
    /// the backend surface that supports it) is inert until an operator opts in (specs/admin-web-ui;
    /// Requirement 15.2, 16.1).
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
        serde_yaml::from_str(s).map_err(|e| Error::bad_parameter(format!("config parse: {e}")))
    }

    /// Cross-field validation beyond what serde enforces structurally.
    pub fn validate(&self) -> Result<()> {
        if self.version.trim().is_empty() {
            return Err(Error::bad_parameter("config: version must not be empty"));
        }
        if self.cluster_name.trim().is_empty() {
            return Err(Error::bad_parameter("config: cluster_name must not be empty"));
        }
        Ok(())
    }

    /// Load from a file, apply `PATHWARD_*` overrides from the process environment, then validate.
    pub fn load(path: &Path) -> Result<Root> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| Error::not_found(format!("config read {}: {e}", path.display())))?;
        Self::load_str_with_env(&raw, std::env::vars())
    }

    /// Testable core: parse `raw`, apply overrides from `env`, deserialize strictly, validate.
    pub fn load_str_with_env<I>(raw: &str, env: I) -> Result<Root>
    where
        I: IntoIterator<Item = (String, String)>,
    {
        let mut doc: Value = serde_yaml::from_str(raw)
            .map_err(|e| Error::bad_parameter(format!("config parse: {e}")))?;
        apply_env_overrides(&mut doc, env)?;
        let root: Root = serde_yaml::from_value(doc)
            .map_err(|e| Error::bad_parameter(format!("config decode: {e}")))?;
        root.validate()?;
        Ok(root)
    }
}

/// Top-level `Root` sections that a `PATHWARD_<SECTION>_<KEY>` variable may override. Any other
/// prefix is **ignored** here: components read those variables directly from the environment (e.g.
/// the server's secret `PATHWARD_JOIN_TOKEN` / `PATHWARD_ENCRYPTION_KEY` and toggles like
/// `PATHWARD_JOIN_ROLES` / `PATHWARD_RBAC_ENFORCE_APP` / `PATHWARD_BOOTSTRAP_ADMIN_DIR` /
/// `PATHWARD_FEDERATION_*` / `PATHWARD_WEB_ADMIN_*`), and they are not part of `Root`. Skipping them
/// lets a strict `--config` load succeed even when those variables are present in the environment.
/// (Keep this in sync with the optional section fields on [`Root`].)
const OVERRIDABLE_SECTIONS: &[&str] = &[
    "auth", "proxy", "ssh", "kube", "app", "connector", "debug", "pathways", "sso",
];

/// Apply `PATHWARD_<SECTION>_<KEY>` overrides onto a YAML mapping. `SECTION` is the first
/// underscore-delimited token after the prefix; the remainder is the (snake_case) key. The value is
/// re-parsed as a YAML scalar so numbers and booleans keep their type. Variables whose `SECTION` is
/// not a recognized `Root` section (see [`OVERRIDABLE_SECTIONS`]) are ignored — they are consumed
/// directly from the environment elsewhere and are not `Root` fields. Overrides that target a real
/// section but an unknown *key* are still applied, so `deny_unknown_fields` catches the typo on
/// decode.
fn apply_env_overrides<I>(doc: &mut Value, env: I) -> Result<()>
where
    I: IntoIterator<Item = (String, String)>,
{
    const PREFIX: &str = "PATHWARD_";
    for (name, value) in env {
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

        let scalar: Value = serde_yaml::from_str(&value)
            .unwrap_or_else(|_| Value::String(value.clone()));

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
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const MINIMAL: &str = r#"
version: v1
cluster_name: test-cluster
auth:
  listen_addr: "0.0.0.0:3025"
proxy:
  listen_addr: "0.0.0.0:443"
  public_addr: "cluster.example.com:443"
  auth_addr: "localhost:3025"
ssh:
  proxy_addr: "proxy:443"
"#;

    fn no_env() -> Vec<(String, String)> {
        Vec::new()
    }

    #[test]
    fn valid_config_loads() {
        let root = Root::load_str_with_env(MINIMAL, no_env()).unwrap();
        assert_eq!(root.version, "v1");
        assert_eq!(root.cluster_name, "test-cluster");
        assert_eq!(root.proxy.as_ref().unwrap().auth_addr, "localhost:3025");
        assert_eq!(root.ssh.as_ref().unwrap().proxy_addr, "proxy:443");
    }

    #[test]
    fn unknown_top_level_field_is_rejected() {
        let yaml = format!("{MINIMAL}\nbogus_field: 1\n");
        let err = Root::load_str_with_env(&yaml, no_env()).unwrap_err();
        assert!(matches!(err, Error::BadParameter(_)));
    }

    #[test]
    fn admin_ui_enabled_defaults_to_false() {
        // The flag is absent in MINIMAL, so it must default off.
        let root = Root::load_str_with_env(MINIMAL, no_env()).unwrap();
        assert!(!root.proxy.as_ref().unwrap().admin_ui_enabled);
    }

    #[test]
    fn admin_ui_enabled_parses_true() {
        let yaml = r#"
version: v1
cluster_name: c
proxy:
  listen_addr: "0.0.0.0:443"
  public_addr: "cluster.example.com:443"
  auth_addr: "localhost:3025"
  admin_ui_enabled: true
"#;
        let root = Root::load_str_with_env(yaml, no_env()).unwrap();
        assert!(root.proxy.as_ref().unwrap().admin_ui_enabled);
    }

    #[test]
    fn admin_ui_enabled_env_override() {
        // PATHWARD_PROXY_ADMIN_UI_ENABLED=true flips the default-off flag, type preserved as bool.
        let env = vec![(
            "PATHWARD_PROXY_ADMIN_UI_ENABLED".to_string(),
            "true".to_string(),
        )];
        let root = Root::load_str_with_env(MINIMAL, env).unwrap();
        assert!(root.proxy.as_ref().unwrap().admin_ui_enabled);
    }

    #[test]
    fn auth_addr_on_non_proxy_service_is_rejected() {
        // The structural rule: ssh has no auth_addr field, so deny_unknown_fields rejects it.
        let yaml = r#"
version: v1
cluster_name: c
ssh:
  proxy_addr: "proxy:443"
  auth_addr: "localhost:3025"
"#;
        let err = Root::load_str_with_env(yaml, no_env()).unwrap_err();
        assert!(matches!(err, Error::BadParameter(_)));
    }

    #[test]
    fn missing_required_field_is_rejected() {
        // proxy requires public_addr.
        let yaml = r#"
version: v1
cluster_name: c
proxy:
  listen_addr: "0.0.0.0:443"
  auth_addr: "localhost:3025"
"#;
        let err = Root::load_str_with_env(yaml, no_env()).unwrap_err();
        assert!(matches!(err, Error::BadParameter(_)));
    }

    #[test]
    fn empty_cluster_name_fails_validation() {
        let yaml = "version: v1\ncluster_name: \"\"\n";
        let err = Root::load_str_with_env(yaml, no_env()).unwrap_err();
        assert!(matches!(err, Error::BadParameter(_)));
    }

    #[test]
    fn env_override_replaces_scalar_value() {
        let env = vec![(
            "PATHWARD_AUTH_LISTEN_ADDR".to_string(),
            "0.0.0.0:9999".to_string(),
        )];
        let root = Root::load_str_with_env(MINIMAL, env).unwrap();
        assert_eq!(root.auth.as_ref().unwrap().listen_addr, "0.0.0.0:9999");
        // A non-overridden field is untouched.
        assert_eq!(root.proxy.as_ref().unwrap().listen_addr, "0.0.0.0:443");
    }

    #[test]
    fn env_override_preserves_numeric_type() {
        let env = vec![(
            "PATHWARD_AUTH_MAX_JOIN_ATTEMPTS_PER_IP".to_string(),
            "25".to_string(),
        )];
        let root = Root::load_str_with_env(MINIMAL, env).unwrap();
        assert_eq!(root.auth.as_ref().unwrap().max_join_attempts_per_ip, Some(25));
    }

    #[test]
    fn unrelated_env_vars_are_ignored() {
        let env = vec![("HOME".to_string(), "/root".to_string())];
        let root = Root::load_str_with_env(MINIMAL, env).unwrap();
        assert_eq!(root.cluster_name, "test-cluster");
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
    fn pathways_section_parses() {
        let root = Root::load_str_with_env(WITH_PATHWAYS, no_env()).unwrap();
        let pw = root.pathways.as_ref().unwrap();
        assert!(pw.enabled);
        assert_eq!(pw.default_backend.as_deref(), Some("mock"));
        assert_eq!(pw.readiness_timeout_secs, Some(45));
        assert_eq!(pw.max_total, Some(100));
        assert_eq!(pw.host_select_labels.get("zone").map(String::as_str), Some("us-east-1"));
        let limits = pw.role_limits.get("pathway-user").unwrap();
        assert_eq!(limits.backends, vec!["mock".to_string(), "firecracker".to_string()]);
        assert_eq!(limits.max_vcpus, 4);
        assert_eq!(limits.max_per_owner, 3);
        assert_eq!(limits.egress_modes, vec!["restricted".to_string()]);
        assert_eq!(limits.delegatable_roles, vec!["viewer".to_string()]);
    }

    #[test]
    fn pathways_env_overrides_scalar_fields() {
        let env = vec![
            ("PATHWARD_PATHWAYS_DEFAULT_BACKEND".to_string(), "firecracker".to_string()),
            ("PATHWARD_PATHWAYS_ENABLED".to_string(), "true".to_string()),
            ("PATHWARD_PATHWAYS_MAX_TOTAL".to_string(), "7".to_string()),
        ];
        let root = Root::load_str_with_env(WITH_PATHWAYS, env).unwrap();
        let pw = root.pathways.as_ref().unwrap();
        assert_eq!(pw.default_backend.as_deref(), Some("firecracker"));
        assert!(pw.enabled);
        assert_eq!(pw.max_total, Some(7)); // numeric type preserved through YAML scalar reparse
    }

    #[test]
    fn pathways_unknown_field_is_rejected() {
        let yaml = "version: v1\ncluster_name: c\npathways:\n  bogus: 1\n";
        let err = Root::load_str_with_env(yaml, no_env()).unwrap_err();
        assert!(matches!(err, Error::BadParameter(_)));
    }

    #[test]
    fn foreign_env_vars_are_ignored_not_fatal() {
        // Variables whose section is not a Root section (secrets/toggles the server reads directly
        // from the environment) must not break a strict --config load, while a real-section override
        // applied alongside them still takes effect.
        let env = vec![
            ("PATHWARD_ENCRYPTION_KEY".to_string(), "deadbeef".to_string()),
            ("PATHWARD_JOIN_TOKEN".to_string(), "secret".to_string()),
            ("PATHWARD_JOIN_ROLES".to_string(), "node,app".to_string()),
            ("PATHWARD_RBAC_ENFORCE_APP".to_string(), "true".to_string()),
            ("PATHWARD_BOOTSTRAP_ADMIN_DIR".to_string(), "/admin".to_string()),
            ("PATHWARD_FEDERATION_NAME".to_string(), "root".to_string()),
            ("PATHWARD_WEB_ADMIN_PASSWORD".to_string(), "pw".to_string()),
            // A legitimate, real-section override applied at the same time:
            ("PATHWARD_AUTH_LISTEN_ADDR".to_string(), "0.0.0.0:9999".to_string()),
        ];
        let root = Root::load_str_with_env(MINIMAL, env).unwrap();
        assert_eq!(root.cluster_name, "test-cluster");
        assert_eq!(root.auth.as_ref().unwrap().listen_addr, "0.0.0.0:9999");
    }

    #[test]
    fn known_section_unknown_key_override_still_rejected() {
        // A typo'd key under a real section is applied and then caught by deny_unknown_fields, so
        // override typos are not silently swallowed.
        let env = vec![(
            "PATHWARD_PROXY_LISTEN_ADDRX".to_string(),
            "0.0.0.0:1".to_string(),
        )];
        let err = Root::load_str_with_env(MINIMAL, env).unwrap_err();
        assert!(matches!(err, Error::BadParameter(_)));
    }

    #[test]
    fn pathways_require_tunnel_parses_and_overrides() {
        let yaml = "version: v1\ncluster_name: c\npathways:\n  enabled: true\n  require_tunnel: true\n";
        let root = Root::load_str_with_env(yaml, no_env()).unwrap();
        assert_eq!(root.pathways.as_ref().unwrap().require_tunnel, Some(true));
        // And the env override maps cleanly (section `pathways`, key `require_tunnel`).
        let env = vec![(
            "PATHWARD_PATHWAYS_REQUIRE_TUNNEL".to_string(),
            "false".to_string(),
        )];
        let root = Root::load_str_with_env(yaml, env).unwrap();
        assert_eq!(root.pathways.as_ref().unwrap().require_tunnel, Some(false));
    }
}
