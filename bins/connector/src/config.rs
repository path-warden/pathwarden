//! Connector configuration file (YAML) and CLI-override resolution.
//!
//! The config file is the source of truth for the connector's non-secret settings; CLI flags
//! override individual fields, and built-in defaults fill the rest (precedence: flag > file >
//! default). The join token is **never** read from the file — it always comes from `--token` /
//! `PATHWARD_JOIN_TOKEN` so it can stay in a Kubernetes Secret rather than a mounted ConfigMap.

use pw_errs::{Error, Result};
use serde::Deserialize;

const DEFAULT_PROXY_ADDR: &str = "127.0.0.1:443";
const DEFAULT_PROXY_SNI: &str = "localhost";
const DEFAULT_DEST_DIR: &str = "/var/run/pathwarden";
const DEFAULT_RENEW_SECS: u64 = 1800;

/// An app to serve: its name and the roles to impersonate when minting its app certificate.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppEntry {
    pub name: String,
    #[serde(default)]
    pub roles: Vec<String>,
}

/// A local-forward listener: bind `0.0.0.0:<port>` and bridge connections through the cluster as the
/// proxy-app client for `app`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForwardEntry {
    pub app: String,
    pub port: u16,
}
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadEnrollmentConfig {
    pub binding: String,
    pub join_token_file: String,
    pub issue_token_file: String,
    pub api: Option<WorkloadApiConfig>,
}

/// Only the workload subcommand consumes this configuration. No default socket or UID.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadApiConfig {
    pub socket: std::path::PathBuf,
    pub trust_domain: String,
    pub delegated_role: String,
    pub peers: Vec<WorkloadPeer>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadPeer {
    pub uid: u32,
    pub query: Option<PeerQuery>,
    #[serde(default)]
    pub bundles: bool,
    #[serde(default)]
    pub validate_audiences: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum PeerQuery {
    Name { name: String },
    Labels { labels: pw_rbac::Labels },
}

impl From<PeerQuery> for pw_rbac::workload::IssuanceQuery {
    fn from(value: PeerQuery) -> Self {
        match value {
            PeerQuery::Name { name } => Self::Named(name),
            PeerQuery::Labels { labels } => Self::Labels(labels),
        }
    }
}

/// Connector config file schema (non-secret settings only).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ConnectorConfig {
    pub proxy_addr: Option<String>,
    pub proxy_sni: Option<String>,
    pub ca_pem: Option<String>,
    pub bot_name: Option<String>,
    pub destination_dir: Option<String>,
    pub renew_secs: Option<u64>,
    pub resilient_sessions: Option<bool>,
    #[serde(default)]
    pub apps: Vec<AppEntry>,
    #[serde(default)]
    pub forwards: Vec<ForwardEntry>,
    pub workload_enrollment: Option<WorkloadEnrollmentConfig>,
}

/// CLI flag overrides (scalars `None` when unset; the list flags are empty when unset).
#[derive(Debug, Default)]
pub struct ConnectorOverrides {
    pub proxy_addr: Option<String>,
    pub proxy_sni: Option<String>,
    pub ca_pem: Option<String>,
    pub bot_name: Option<String>,
    pub dest_dir: Option<String>,
    pub renew_secs: Option<u64>,
    pub resilient_sessions: Option<bool>,
    pub apps: Vec<String>,
    pub forwards: Vec<String>,
}

/// Fully-resolved connector settings after applying CLI overrides over the file and defaults.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedConnector {
    pub proxy_addr: String,
    pub proxy_sni: String,
    pub ca_pem: String,
    pub bot_name: String,
    pub dest_dir: String,
    pub renew_secs: u64,
    pub resilient_sessions: bool,
    pub apps: Vec<(String, Vec<String>)>,
    pub forwards: Vec<(String, String)>,
}

/// App/forward names are interpolated into filesystem paths (`<dest>/<app>/...`), so they must not
/// contain path separators or `..`. Same allowlist the RBAC crate applies to role names.
pub fn valid_app_name(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Parse an `app=host:port` forward spec into `(app, listen_addr)`, validating the app name.
pub fn parse_forward(spec: &str) -> Result<(String, String)> {
    let (app, addr) = spec
        .split_once('=')
        .ok_or_else(|| Error::bad_parameter(format!("forward '{spec}' must be 'app=host:port'")))?;
    let (app, addr) = (app.trim(), addr.trim());
    if app.is_empty() || addr.is_empty() {
        return Err(Error::bad_parameter(format!(
            "forward '{spec}' must be 'app=host:port'"
        )));
    }
    if !valid_app_name(app) {
        return Err(Error::bad_parameter(format!(
            "forward app '{app}' has invalid characters (allowed: A-Z a-z 0-9 - _)"
        )));
    }
    Ok((app.to_string(), addr.to_string()))
}

/// Parse a `name:role1,role2` (or bare `name`) app spec into `(name, roles)`, validating the name.
pub fn parse_app_spec(spec: &str) -> Result<(String, Vec<String>)> {
    let (name, roles) = match spec.split_once(':') {
        Some((n, r)) => (
            n.trim().to_string(),
            r.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
        ),
        None => (spec.trim().to_string(), Vec::new()),
    };
    if !valid_app_name(&name) {
        return Err(Error::bad_parameter(format!(
            "app '{name}' has invalid characters (allowed: A-Z a-z 0-9 - _)"
        )));
    }
    Ok((name, roles))
}

/// Load and strictly parse a connector config YAML file (`deny_unknown_fields`).
pub fn load_connector_config(path: &str) -> Result<ConnectorConfig> {
    pw_config::load_yaml_file(path)
}

/// Resolve the effective connector settings: CLI flag > config file > built-in default. Any `--app`
/// flags replace the file's `apps`; any `--forward` flags replace the file's `forwards`.
pub fn resolve_connector(
    file: ConnectorConfig,
    ov: ConnectorOverrides,
) -> Result<ResolvedConnector> {
    let proxy_addr = ov
        .proxy_addr
        .or(file.proxy_addr)
        .unwrap_or_else(|| DEFAULT_PROXY_ADDR.to_string());
    let proxy_sni = ov
        .proxy_sni
        .or(file.proxy_sni)
        .unwrap_or_else(|| DEFAULT_PROXY_SNI.to_string());
    let ca_pem = ov.ca_pem.or(file.ca_pem).ok_or_else(|| {
        Error::bad_parameter("connector: ca_pem is required (config `ca_pem` or --ca)")
    })?;
    if ca_pem.trim().is_empty() {
        return Err(Error::bad_parameter("connector: ca_pem must not be empty"));
    }
    let dest_dir = ov
        .dest_dir
        .or(file.destination_dir)
        .unwrap_or_else(|| DEFAULT_DEST_DIR.to_string());
    let renew_secs = ov
        .renew_secs
        .or(file.renew_secs)
        .unwrap_or(DEFAULT_RENEW_SECS);
    let resilient_sessions = ov
        .resilient_sessions
        .or(file.resilient_sessions)
        .unwrap_or(true);
    let bot_name = ov.bot_name.or(file.bot_name).ok_or_else(|| {
        Error::bad_parameter("connector: bot_name is required (config `bot_name` or --bot-name)")
    })?;

    let apps = if !ov.apps.is_empty() {
        ov.apps
            .iter()
            .map(|s| parse_app_spec(s))
            .collect::<Result<Vec<_>>>()?
    } else {
        let mut v = Vec::with_capacity(file.apps.len());
        for a in file.apps {
            if !valid_app_name(&a.name) {
                return Err(Error::bad_parameter(format!(
                    "app '{}' has invalid characters (allowed: A-Z a-z 0-9 - _)",
                    a.name
                )));
            }
            v.push((a.name, a.roles));
        }
        v
    };

    let forwards = if !ov.forwards.is_empty() {
        ov.forwards
            .iter()
            .map(|s| parse_forward(s))
            .collect::<Result<Vec<_>>>()?
    } else {
        let mut v = Vec::with_capacity(file.forwards.len());
        for f in file.forwards {
            if !valid_app_name(&f.app) {
                return Err(Error::bad_parameter(format!(
                    "forward app '{}' has invalid characters (allowed: A-Z a-z 0-9 - _)",
                    f.app
                )));
            }
            v.push((f.app, format!("0.0.0.0:{}", f.port)));
        }
        v
    };

    Ok(ResolvedConnector {
        ca_pem,
        proxy_addr,
        proxy_sni,
        bot_name,
        dest_dir,
        renew_secs,
        resilient_sessions,
        apps,
        forwards,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_parses_full_document() -> Result<()> {
        let yaml = r#"
proxy_addr: "pw-server:8443"
proxy_sni: "pw-server"
ca_pem: "/etc/pathwarden/ca.pem"
bot_name: "bot-1"
destination_dir: "/var/run/pathwarden"
renew_secs: 1800
apps:
  - name: echo
    roles: [app]
forwards:
  - app: echo
    port: 9100
"#;
        let cfg: ConnectorConfig = serde_yaml::from_str(yaml)
            .map_err(|error| Error::bad_parameter(format!("test config parse failed: {error}")))?;
        assert_eq!(cfg.bot_name.as_deref(), Some("bot-1"));
        assert_eq!(cfg.apps[0].roles, vec!["app".to_string()]);
        assert_eq!(cfg.forwards[0].port, 9100);
        Ok(())
    }

    #[test]
    fn config_rejects_unknown_field() {
        let yaml = "bot_name: b\nbogus: 1\n";
        assert!(serde_yaml::from_str::<ConnectorConfig>(yaml).is_err());
    }

    #[test]
    fn cli_flags_override_file() -> Result<()> {
        let file = ConnectorConfig {
            ca_pem: Some("/etc/pathwarden/ca.pem".into()),
            bot_name: Some("file-bot".into()),
            apps: vec![AppEntry {
                name: "fileapp".into(),
                roles: vec!["x".into()],
            }],
            forwards: vec![ForwardEntry {
                app: "fileapp".into(),
                port: 1,
            }],
            ..Default::default()
        };
        let ov = ConnectorOverrides {
            proxy_addr: Some("flag-host:2".into()),
            bot_name: Some("flag-bot".into()),
            apps: vec!["echo:app,reader".into()],
            forwards: vec!["echo=0.0.0.0:9100".into()],
            ..Default::default()
        };
        let r = resolve_connector(file, ov)?;
        assert_eq!(r.proxy_addr, "flag-host:2");
        assert_eq!(r.bot_name, "flag-bot");
        assert_eq!(
            r.apps,
            vec![(
                "echo".to_string(),
                vec!["app".to_string(), "reader".to_string()]
            )]
        );
        assert_eq!(
            r.forwards,
            vec![("echo".to_string(), "0.0.0.0:9100".to_string())]
        );
        Ok(())
    }

    #[test]
    fn parse_forward_valid_and_invalid() -> Result<()> {
        assert_eq!(
            parse_forward("echo=0.0.0.0:9100")?,
            ("echo".to_string(), "0.0.0.0:9100".to_string())
        );
        assert_eq!(parse_forward(" db = host:5432 ")?.0, "db");
        assert!(parse_forward("no-equals").is_err());
        assert!(parse_forward("=host:9100").is_err());
        assert!(parse_forward("app=").is_err());
        // App names that could escape the credential directory are rejected.
        assert!(parse_forward("../etc=host:9100").is_err());
        assert!(parse_forward("a/b=host:9100").is_err());
        Ok(())
    }

    #[test]
    fn invalid_app_name_in_file_rejected() {
        let file = ConnectorConfig {
            bot_name: Some("b".into()),
            ca_pem: Some("/etc/pathwarden/ca.pem".into()),
            apps: vec![AppEntry {
                name: "../etc".into(),
                roles: vec![],
            }],
            ..Default::default()
        };
        assert!(resolve_connector(file, ConnectorOverrides::default()).is_err());
    }
}
