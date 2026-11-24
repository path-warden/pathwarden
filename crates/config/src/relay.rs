//! Shared relay YAML schema and resolution.
//!
//! The relay runtime and provisioning tools consume this module so application routing has one
//! strict configuration interface.

use pw_errs::{Error, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;

const DEFAULT_PROXY_ADDR: &str = "127.0.0.1:443";
const DEFAULT_PROXY_SNI: &str = "localhost";
const DEFAULT_NODE_NAME: &str = "relay-1";

/// One application the relay advertises and bridges to its upstream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppEntry {
    /// Name the app is advertised and registered as.
    pub name: String,
    /// Upstream URI, such as `tcp://127.0.0.1:8080` or `http://127.0.0.1:8080`.
    pub uri: String,
    /// Optional additional TCP ports this app serves.
    #[serde(default)]
    pub tcp_ports: Vec<u16>,
    /// Explicit PEM CA bundles used to verify HTTPS upstreams.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tls_ca_pems: Vec<String>,
}

/// Non-secret relay YAML schema.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct RelayConfig {
    pub proxy_addr: Option<String>,
    /// Additional proxy instances to maintain reverse tunnels to.
    #[serde(default)]
    pub proxy_addrs: Vec<String>,
    pub proxy_sni: Option<String>,
    pub node_name: Option<String>,
    #[serde(default)]
    pub apps: Vec<AppEntry>,
}

/// CLI overrides applied over a relay YAML document.
#[derive(Debug, Default)]
pub struct RelayOverrides {
    pub proxy_addr: Option<String>,
    pub proxy_sni: Option<String>,
    pub node_name: Option<String>,
    pub app_name: Option<String>,
    pub app_uri: Option<String>,
}

/// Fully resolved relay settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedRelay {
    pub proxy_addr: String,
    pub proxy_addrs: Vec<String>,
    pub proxy_sni: String,
    pub node_name: String,
    pub apps: Vec<AppEntry>,
}

/// Load and strictly parse a relay YAML document.
pub fn load_relay_config(path: impl AsRef<Path>) -> Result<RelayConfig> {
    crate::load_yaml_file(path)
}

/// Resolve an application relay, requiring at least one configured application.
pub fn resolve_relay(file: RelayConfig, overrides: RelayOverrides) -> Result<ResolvedRelay> {
    resolve_relay_opts(file, overrides, true)
}

/// Resolve relay settings, optionally permitting an empty application list for kube relays.
pub fn resolve_relay_opts(
    file: RelayConfig,
    overrides: RelayOverrides,
    require_apps: bool,
) -> Result<ResolvedRelay> {
    let proxy_addr = overrides
        .proxy_addr
        .or(file.proxy_addr)
        .unwrap_or_else(|| DEFAULT_PROXY_ADDR.to_string());
    let mut proxy_addrs = file.proxy_addrs;
    if !proxy_addrs.iter().any(|address| address == &proxy_addr) {
        proxy_addrs.insert(0, proxy_addr.clone());
    }
    let proxy_sni = overrides
        .proxy_sni
        .or(file.proxy_sni)
        .unwrap_or_else(|| DEFAULT_PROXY_SNI.to_string());
    let node_name = overrides
        .node_name
        .or(file.node_name)
        .unwrap_or_else(|| DEFAULT_NODE_NAME.to_string());

    let apps = match (overrides.app_name, overrides.app_uri) {
        (Some(name), Some(uri)) => vec![AppEntry {
            name,
            uri,
            tcp_ports: Vec::new(),
            tls_ca_pems: Vec::new(),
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
    for app in &apps {
        if app.name.trim().is_empty() || app.uri.trim().is_empty() {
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
    fn resolve_requires_an_app() -> Result<()> {
        let Err(error) = resolve_relay(RelayConfig::default(), RelayOverrides::default()) else {
            return Err(Error::internal("empty relay configuration was accepted"));
        };
        assert!(format!("{error}").contains("at least one app"));
        Ok(())
    }

    #[test]
    fn resolve_applies_defaults_with_file_app() -> Result<()> {
        let file = RelayConfig {
            apps: vec![AppEntry {
                name: "echo".into(),
                uri: "tcp://x:1".into(),
                tcp_ports: vec![],
                tls_ca_pems: Vec::new(),
            }],
            ..Default::default()
        };
        let resolved = resolve_relay(file, RelayOverrides::default())?;
        assert_eq!(resolved.proxy_addr, DEFAULT_PROXY_ADDR);
        assert_eq!(resolved.proxy_sni, DEFAULT_PROXY_SNI);
        assert_eq!(resolved.node_name, DEFAULT_NODE_NAME);
        assert_eq!(resolved.apps.len(), 1);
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
                tls_ca_pems: Vec::new(),
            }],
        };
        let overrides = RelayOverrides {
            proxy_addr: Some("flag-host:2".into()),
            node_name: Some("flag-node".into()),
            app_name: Some("flagapp".into()),
            app_uri: Some("tcp://y:2".into()),
            ..Default::default()
        };
        let resolved = resolve_relay(file, overrides)?;
        assert_eq!(resolved.proxy_addr, "flag-host:2");
        assert_eq!(resolved.proxy_sni, "file-sni");
        assert_eq!(resolved.node_name, "flag-node");
        assert_eq!(
            resolved.apps,
            vec![AppEntry {
                name: "flagapp".into(),
                uri: "tcp://y:2".into(),
                tcp_ports: vec![],
                tls_ca_pems: Vec::new(),
            }]
        );
        Ok(())
    }

    #[test]
    fn proxy_addresses_include_primary() -> Result<()> {
        let file = RelayConfig {
            proxy_addr: Some("a:1".into()),
            proxy_addrs: vec!["b:2".into(), "c:3".into()],
            apps: vec![AppEntry {
                name: "e".into(),
                uri: "tcp://x:1".into(),
                tcp_ports: vec![],
                tls_ca_pems: Vec::new(),
            }],
            ..Default::default()
        };
        let resolved = resolve_relay(file, RelayOverrides::default())?;
        assert_eq!(
            resolved.proxy_addrs,
            vec!["a:1".to_string(), "b:2".into(), "c:3".into()]
        );
        Ok(())
    }

    #[test]
    fn incomplete_app_override_is_rejected() {
        let overrides = RelayOverrides {
            app_name: Some("x".into()),
            ..Default::default()
        };
        assert!(resolve_relay(RelayConfig::default(), overrides).is_err());
    }

    #[test]
    fn empty_app_fields_are_rejected() {
        let file = RelayConfig {
            apps: vec![AppEntry {
                name: String::new(),
                uri: "tcp://x:1".into(),
                tcp_ports: vec![],
                tls_ca_pems: Vec::new(),
            }],
            ..Default::default()
        };
        assert!(resolve_relay(file, RelayOverrides::default()).is_err());
    }
}
