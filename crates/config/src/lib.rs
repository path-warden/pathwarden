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
use serde::Deserialize;
use serde_yaml::Value;
use std::path::Path;

/// Top-level configuration document.
#[derive(Debug, Clone, Deserialize, PartialEq)]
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
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AuthConfig {
    pub listen_addr: String,
    #[serde(default)]
    pub max_join_attempts_per_ip: Option<u32>,
    #[serde(default)]
    pub cert_ttl: Option<String>,
}

/// Only the proxy dials auth directly, so it is the *only* config that carries `auth_addr`.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ProxyConfig {
    pub listen_addr: String,
    pub public_addr: String,
    pub auth_addr: String,
    #[serde(default)]
    pub join_token: Option<String>,
    #[serde(default)]
    pub data_dir: Option<String>,
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SshConfig {
    pub proxy_addr: String,
    #[serde(default)]
    pub labels: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct KubeConfig {
    pub proxy_addr: String,
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AppConfig {
    pub proxy_addr: String,
    #[serde(default)]
    pub join_token: Option<String>,
    #[serde(default)]
    pub data_dir: Option<String>,
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ConnectorConfig {
    pub proxy_addr: String,
    #[serde(default)]
    pub destination_dir: Option<String>,
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DebugConfig {
    pub listen_addr: String,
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

/// Apply `PATHWARD_<SECTION>_<KEY>` overrides onto a YAML mapping. `SECTION` is the first
/// underscore-delimited token after the prefix; the remainder is the (snake_case) key. The value is
/// re-parsed as a YAML scalar so numbers and booleans keep their type.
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
}
