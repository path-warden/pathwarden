//! Relay configuration file (YAML) and CLI-override resolution.
//!
//! The config file is the source of truth for the relay's non-secret settings; CLI flags override
//! individual fields, and built-in defaults fill the rest (precedence: flag > file > default). The
//! join token is **never** read from the file — it always comes from `--token` /
//! `PATHWARD_JOIN_TOKEN` so it can stay in a Kubernetes Secret rather than a mounted ConfigMap.

use pw_errs::{Error, Result};
use serde::Deserialize;

const DEFAULT_PROXY_ADDR: &str = "127.0.0.1:443";
const DEFAULT_PROXY_SNI: &str = "localhost";
const DEFAULT_NODE_NAME: &str = "relay-1";

/// One application the relay advertises and bridges to its upstream.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppEntry {
    /// Name the app is advertised/registered as.
    pub name: String,
    /// Upstream URI, e.g. `tcp://127.0.0.1:8080` or `http://127.0.0.1:8080`.
    pub uri: String,
    /// Optional additional TCP ports this app serves (multi-port apps).
    #[serde(default)]
    pub tcp_ports: Vec<u16>,
}

/// Relay config file schema (non-secret settings only). Every scalar is optional so the file may set
/// only what it wants and let CLI flags / defaults supply the rest.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct RelayConfig {
    pub proxy_addr: Option<String>,
    /// Additional proxy instance addresses to maintain a reverse tunnel to (connect-to-every-instance,
    /// Requirement 7.5). When set, the relay dials one tunnel per address; when empty it dials only
    /// `proxy_addr`.
    #[serde(default)]
    pub proxy_addrs: Vec<String>,
    pub proxy_sni: Option<String>,
    pub node_name: Option<String>,
    #[serde(default)]
    pub apps: Vec<AppEntry>,
}

/// CLI flag overrides (each `None` when the flag was not given).
#[derive(Debug, Default)]
pub struct RelayOverrides {
    pub proxy_addr: Option<String>,
    pub proxy_sni: Option<String>,
    pub node_name: Option<String>,
    pub app_name: Option<String>,
    pub app_uri: Option<String>,
}

/// Fully-resolved relay settings after applying CLI overrides over the file and defaults.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedRelay {
    /// The primary proxy address, used for the join + inventory-heartbeat client.
    pub proxy_addr: String,
    /// Every proxy instance to maintain a reverse tunnel to (Requirement 7.5); always non-empty and
    /// includes `proxy_addr`.
    pub proxy_addrs: Vec<String>,
    pub proxy_sni: String,
    pub node_name: String,
    pub apps: Vec<AppEntry>,
}

/// Load and strictly parse a relay config YAML file (`deny_unknown_fields`).
pub fn load_relay_config(path: &str) -> Result<RelayConfig> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| Error::bad_parameter(format!("read config {path}: {e}")))?;
    serde_yaml::from_str(&raw)
        .map_err(|e| Error::bad_parameter(format!("parse config {path}: {e}")))
}

/// Resolve the effective relay settings: CLI flag > config file > built-in default. A single
/// `--app-name`/`--app-uri` pair (which must be given together) replaces the file's `apps` list.
pub fn resolve_relay(file: RelayConfig, ov: RelayOverrides) -> Result<ResolvedRelay> {
    resolve_relay_opts(file, ov, true)
}

/// As [`resolve_relay`], but `require_apps` gates the "at least one app" rule: a kube relay serves an
/// upstream API server rather than advertised apps, so it resolves with an empty app list.
pub fn resolve_relay_opts(
    file: RelayConfig,
    ov: RelayOverrides,
    require_apps: bool,
) -> Result<ResolvedRelay> {
    let proxy_addr = ov
        .proxy_addr
        .or(file.proxy_addr)
        .unwrap_or_else(|| DEFAULT_PROXY_ADDR.to_string());
    // Every proxy instance to tunnel to: a configured static list, else just the primary address.
    // The primary is always included so the join/heartbeat address also gets a tunnel.
    let mut proxy_addrs = file.proxy_addrs;
    if !proxy_addrs.iter().any(|a| a == &proxy_addr) {
        proxy_addrs.insert(0, proxy_addr.clone());
    }
    let proxy_sni = ov
        .proxy_sni
        .or(file.proxy_sni)
        .unwrap_or_else(|| DEFAULT_PROXY_SNI.to_string());
    let node_name = ov
        .node_name
        .or(file.node_name)
        .unwrap_or_else(|| DEFAULT_NODE_NAME.to_string());

    let apps = match (ov.app_name, ov.app_uri) {
        (Some(name), Some(uri)) => vec![AppEntry {
            name,
            uri,
            tcp_ports: Vec::new(),
        }],
        (None, None) => file.apps,
        _ => {
            return Err(Error::bad_parameter(
                "relay: --app-name and --app-uri must be given together",
            ))
        }
    };
    if require_apps && apps.is_empty() {
        return Err(Error::bad_parameter(
            "relay: at least one app is required (config `apps` or --app-name + --app-uri)",
        ));
    }
    for a in &apps {
        if a.name.trim().is_empty() || a.uri.trim().is_empty() {
            return Err(Error::bad_parameter(
                "relay: each app needs a non-empty name and uri",
            ));
        }
    }
    Ok(ResolvedRelay {
        proxy_addr,
        proxy_addrs,
        proxy_sni,
        node_name,
        apps,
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
node_name: "relay-1"
apps:
  - name: echo
    uri: "tcp://127.0.0.1:9000"
  - name: web
    uri: "http://127.0.0.1:8080"
    tcp_ports: [8081, 8082]
"#;
        let cfg: RelayConfig = serde_yaml::from_str(yaml)
            .map_err(|error| Error::bad_parameter(format!("test config parse failed: {error}")))?;
        assert_eq!(cfg.proxy_addr.as_deref(), Some("pw-server:8443"));
        assert_eq!(cfg.apps.len(), 2);
        assert_eq!(cfg.apps[1].tcp_ports, vec![8081, 8082]);
        Ok(())
    }

    #[test]
    fn config_rejects_unknown_field() {
        let yaml = "node_name: r\nbogus: 1\n";
        assert!(serde_yaml::from_str::<RelayConfig>(yaml).is_err());
    }

    #[test]
    fn resolve_uses_defaults_when_empty_but_requires_an_app() -> Result<()> {
        // No file, no overrides → defaults, but an app is mandatory, so this errors.
        let Err(err) = resolve_relay(RelayConfig::default(), RelayOverrides::default()) else {
            return Err(Error::internal("empty relay configuration was accepted"));
        };
        assert!(format!("{err}").contains("at least one app"));
        Ok(())
    }

    #[test]
    fn resolve_applies_defaults_with_file_app() -> Result<()> {
        let file = RelayConfig {
            apps: vec![AppEntry {
                name: "echo".into(),
                uri: "tcp://x:1".into(),
                tcp_ports: vec![],
            }],
            ..Default::default()
        };
        let r = resolve_relay(file, RelayOverrides::default())?;
        assert_eq!(r.proxy_addr, DEFAULT_PROXY_ADDR);
        assert_eq!(r.proxy_sni, DEFAULT_PROXY_SNI);
        assert_eq!(r.node_name, DEFAULT_NODE_NAME);
        assert_eq!(r.apps.len(), 1);
        Ok(())
    }

    #[test]
    fn cli_flags_override_file() -> Result<()> {
        let file = RelayConfig {
            proxy_addr: Some("file-host:1".into()),
            proxy_addrs: Vec::new(),
            proxy_sni: Some("file-sni".into()),
            node_name: Some("file-node".into()),
            apps: vec![AppEntry {
                name: "fileapp".into(),
                uri: "tcp://x:1".into(),
                tcp_ports: vec![],
            }],
        };
        let ov = RelayOverrides {
            proxy_addr: Some("flag-host:2".into()),
            node_name: Some("flag-node".into()),
            app_name: Some("flagapp".into()),
            app_uri: Some("tcp://y:2".into()),
            ..Default::default()
        };
        let r = resolve_relay(file, ov)?;
        assert_eq!(r.proxy_addr, "flag-host:2"); // flag wins
        assert_eq!(r.proxy_sni, "file-sni"); // file kept (no flag)
        assert_eq!(r.node_name, "flag-node");
        // The single --app-name/--app-uri replaces the file's apps.
        assert_eq!(
            r.apps,
            vec![AppEntry {
                name: "flagapp".into(),
                uri: "tcp://y:2".into(),
                tcp_ports: vec![]
            }]
        );
        Ok(())
    }

    #[test]
    fn proxy_addrs_defaults_to_the_primary_and_includes_it_when_listed() -> Result<()> {
        // No list → just the primary address.
        let file = RelayConfig {
            proxy_addr: Some("a:1".into()),
            apps: vec![AppEntry {
                name: "e".into(),
                uri: "tcp://x:1".into(),
                tcp_ports: vec![],
            }],
            ..Default::default()
        };
        let r = resolve_relay(file, RelayOverrides::default())?;
        assert_eq!(r.proxy_addrs, vec!["a:1".to_string()]);

        // A static list that omits the primary still gets it prepended (so join/heartbeat is tunneled).
        let file = RelayConfig {
            proxy_addr: Some("a:1".into()),
            proxy_addrs: vec!["b:2".into(), "c:3".into()],
            apps: vec![AppEntry {
                name: "e".into(),
                uri: "tcp://x:1".into(),
                tcp_ports: vec![],
            }],
            ..Default::default()
        };
        let r = resolve_relay(file, RelayOverrides::default())?;
        assert_eq!(
            r.proxy_addrs,
            vec!["a:1".to_string(), "b:2".into(), "c:3".into()]
        );
        Ok(())
    }

    #[test]
    fn app_name_without_uri_is_rejected() {
        let ov = RelayOverrides {
            app_name: Some("x".into()),
            ..Default::default()
        };
        assert!(resolve_relay(RelayConfig::default(), ov).is_err());
    }

    #[test]
    fn empty_app_fields_rejected() {
        let file = RelayConfig {
            apps: vec![AppEntry {
                name: "".into(),
                uri: "tcp://x:1".into(),
                tcp_ports: vec![],
            }],
            ..Default::default()
        };
        assert!(resolve_relay(file, RelayOverrides::default()).is_err());
    }
}
