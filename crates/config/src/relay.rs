//! Shared relay YAML schema and resolution.
//!
//! The relay runtime and provisioning tools consume this module so application routing has one
//! strict configuration interface.

use pw_errs::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_yaml::Value;
use std::collections::BTreeSet;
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

/// Authoring-time check for static application targets. Errors never contain the URI,
/// which may contain a mistakenly pasted password or query token.
pub fn validate_app_uri(raw: &str) -> std::result::Result<(), &'static str> {
    if !raw.starts_with("http://") && !raw.starts_with("https://") && !raw.starts_with("tcp://") {
        return Err("expected an http://, https:// or tcp:// application URI; native database, Kubernetes and SFTP protocols are not app profiles");
    }
    let uri = raw
        .parse::<http::Uri>()
        .map_err(|_| "invalid application URI")?;
    let authority = uri.authority().ok_or("application URI requires a host")?;
    if authority.host().is_empty() || authority.as_str().contains('@') {
        return Err("application URI requires a host without embedded credentials");
    }
    if authority.as_str() != authority.host() && authority.port_u16().is_none_or(|port| port == 0) {
        return Err("invalid application URI port");
    }
    Ok(())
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
    /// True only for the explicitly versioned v2 agent document.
    #[serde(skip)]
    pub versioned: bool,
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

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentDocumentV2 {
    #[serde(rename = "version")]
    _version: serde::de::IgnoredAny,
    #[serde(default)]
    pathwarden: AgentPathwardenV2,
    #[serde(default)]
    app_service: AgentAppServiceV2,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentPathwardenV2 {
    nodename: Option<String>,
    proxy_server: Option<String>,
    proxy_sni: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentAppServiceV2 {
    #[serde(default)]
    apps: Vec<AppEntry>,
}

/// Parse a relay document, dispatching explicitly between the unversioned legacy schema and the
/// versioned v2 agent schema. `source` is included in diagnostics (normally a file path).
pub fn parse_relay_config(raw: &str, source: impl std::fmt::Display) -> Result<RelayConfig> {
    let source = source.to_string();
    let value: Value = serde_yaml::from_str(raw)
        .map_err(|error| Error::bad_parameter(format!("parse config {source}: {error}")))?;
    let mapping = value.as_mapping().ok_or_else(|| {
        Error::bad_parameter(format!(
            "parse config {source}: document must be a YAML mapping"
        ))
    })?;
    let version = mapping.get("version");
    let has_v2_shape = mapping.contains_key("pathwarden") || mapping.contains_key("app_service");

    if let Some(version) = version {
        let version = version.as_str().ok_or_else(|| {
            Error::bad_parameter(format!("parse config {source}: version: must be a string"))
        })?;
        if version != "v2" {
            return Err(Error::bad_parameter(format!(
                "parse config {source}: version: unsupported '{version}' (supported: v2)"
            )));
        }
        super::check_v2_resource_sections(&value, &source)?;
        if let Some(key) = mapping.keys().find_map(|key| {
            key.as_str().filter(|key| {
                matches!(
                    *key,
                    "proxy_addr" | "proxy_addrs" | "proxy_sni" | "node_name" | "apps"
                )
            })
        }) {
            return Err(Error::bad_parameter(format!(
                "parse config {source}: {key}: legacy field cannot be combined with version: v2; use pathwarden/app_service"
            )));
        }
        let document: AgentDocumentV2 = super::decode_yaml_value(value, &source)?;
        if document.app_service.apps.is_empty() {
            return Err(Error::bad_parameter(format!(
                "parse config {source}: app_service.apps: at least one app is required"
            )));
        }
        let mut names = BTreeSet::new();
        for (index, app) in document.app_service.apps.iter().enumerate() {
            if app.name.trim().is_empty() {
                return Err(Error::bad_parameter(format!(
                    "parse config {source}: app_service.apps[{index}].name: must not be empty"
                )));
            }
            validate_app_uri(&app.uri).map_err(|reason| {
                Error::bad_parameter(format!("{source}: app_service.apps[{index}].uri: {reason}"))
            })?;
            if !names.insert(app.name.trim()) {
                return Err(Error::bad_parameter(format!(
                    "parse config {source}: app_service.apps[{index}].name: duplicate application name"
                )));
            }
        }
        return Ok(RelayConfig {
            proxy_addr: document.pathwarden.proxy_server,
            proxy_addrs: Vec::new(),
            proxy_sni: document.pathwarden.proxy_sni,
            node_name: document.pathwarden.nodename,
            apps: document.app_service.apps,
            versioned: true,
        });
    }
    if has_v2_shape {
        return Err(Error::bad_parameter(format!(
            "parse config {source}: pathwarden/app_service require version: v2"
        )));
    }
    super::decode_yaml_value(value, &source)
}

/// Load and strictly parse a relay YAML document.
pub fn load_relay_config(path: impl AsRef<Path>) -> Result<RelayConfig> {
    let path = path.as_ref();
    let raw = std::fs::read_to_string(path).map_err(|error| {
        Error::bad_parameter(format!("read config {}: {error}", path.display()))
    })?;
    parse_relay_config(&raw, path.display())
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
    if !require_apps && file.versioned {
        return Err(Error::bad_parameter(
            "v2 agent app_service.apps cannot be combined with --kube-upstream",
        ));
    }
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
    for (index, app) in apps.iter().enumerate() {
        if app.name.trim().is_empty() {
            return Err(Error::bad_parameter(format!(
                "relay: apps[{index}].name must not be empty"
            )));
        }
        validate_app_uri(&app.uri).map_err(|reason| {
            Error::bad_parameter(format!("relay: apps[{index}].uri: {reason}"))
        })?;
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
            versioned: false,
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

    #[test]
    fn v2_agent_matches_legacy_effective_settings() -> Result<()> {
        let legacy = parse_relay_config(
            "proxy_addr: pw-server:8443\nproxy_sni: pw-server\nnode_name: relay-1\napps:\n  - name: echo\n    uri: tcp://127.0.0.1:9000\n",
            "legacy.yaml",
        )?;
        let v2 = parse_relay_config(
            "version: v2\npathwarden:\n  nodename: relay-1\n  proxy_server: pw-server:8443\n  proxy_sni: pw-server\napp_service:\n  apps:\n    - name: echo\n      uri: tcp://127.0.0.1:9000\n",
            "agent.yaml",
        )?;
        assert_eq!(
            resolve_relay(legacy, RelayOverrides::default())?,
            resolve_relay(v2, RelayOverrides::default())?
        );
        Ok(())
    }

    #[test]
    fn v2_rejects_unqualified_sections_without_echoing_values() -> Result<()> {
        for (section, path) in [
            (
                "kubernetes_service: {kubeconfig_file: private-marker}",
                "kubernetes_service",
            ),
            ("db_service: {databases: [private-marker]}", "db_service"),
            (
                "discovery_service: {discovery_group: private-marker}",
                "discovery_service",
            ),
            (
                "ssh_service: {labels: {env: private-marker}}",
                "ssh_service",
            ),
            (
                "app_service: {resources: [{labels: {env: private-marker}}]}",
                "app_service.resources",
            ),
        ] {
            let yaml = format!("version: v2\n{section}\n");
            for result in [
                super::super::Root::from_yaml_str(&yaml).map(|_| ()),
                parse_relay_config(&yaml, "agent.yaml").map(|_| ()),
            ] {
                let err = result
                    .err()
                    .ok_or_else(|| Error::internal("unqualified section accepted"))?;
                let message = err.to_string();
                assert!(
                    message.contains(path) && !message.contains("private-marker"),
                    "{message}"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn app_upstreams_preserve_static_routes_and_reject_native_protocols() -> Result<()> {
        for uri in [
            "http://web:8080/a@b",
            "https://[::1]:8443/",
            "tcp://db.internal",
            "tcp://[::1]:22",
        ] {
            assert!(validate_app_uri(uri).is_ok(), "{uri}");
        }
        for uri in [
            "sftp://files:22",
            "postgres://db:5432",
            "https://u:p@web/",
            "tcp://db:65536",
            "http://host:0",
        ] {
            let yaml =
                format!("version: v2\napp_service:\n  apps:\n    - name: web\n      uri: {uri}\n");
            let err = parse_relay_config(&yaml, "agent.yaml")
                .err()
                .ok_or_else(|| Error::internal("invalid app URI accepted"))?;
            assert!(err.to_string().contains("app_service.apps[0].uri"));
            assert!(!err.to_string().contains(uri));
        }
        Ok(())
    }

    #[test]
    fn v2_rejects_mixed_unknown_and_secret_fields() {
        for yaml in [
            "version: v2\nnode_name: relay\npathwarden: {}\n",
            "version: v2\npathwarden:\n  join_token: secret\n",
            "pathwarden: {}\napp_service: {}\n",
            "version: v3\n",
        ] {
            assert!(parse_relay_config(yaml, "operator-owned/agent.yaml").is_err());
        }
    }

    #[test]
    fn v2_invalid_apps_report_the_field() -> Result<()> {
        for (yaml, field) in [
            (
                "version: v2\napp_service:\n  apps:\n    - name: ''\n      uri: http://x\n",
                "app_service.apps[0].name",
            ),
            (
                "version: v2\napp_service:\n  apps:\n    - name: web\n      uri: ''\n",
                "app_service.apps[0].uri",
            ),
            (
                "version: v2\napp_service:\n  apps: []\n",
                "app_service.apps",
            ),
        ] {
            let error = parse_relay_config(yaml, "operator-owned/agent.yaml")
                .err()
                .ok_or_else(|| Error::internal("invalid app config accepted"))?;
            let rendered = format!("{error}");
            assert!(rendered.contains(field));
        }
        Ok(())
    }

    #[test]
    fn v2_apps_cannot_be_silently_dropped_for_kube() -> Result<()> {
        let config = parse_relay_config(
            "version: v2\npathwarden: {}\napp_service:\n  apps:\n    - name: web\n      uri: http://web:8080\n",
            "operator-owned/agent.yaml",
        )?;
        let error = resolve_relay_opts(config, RelayOverrides::default(), false)
            .err()
            .ok_or_else(|| Error::internal("v2 apps silently dropped"))?;
        assert!(format!("{error}").contains("cannot be combined"));
        Ok(())
    }

    #[test]
    fn v2_rejects_duplicate_app_names_and_names_mixed_field() -> Result<()> {
        let error = parse_relay_config(
            "version: v2\nproxy_sni: legacy\npathwarden: {}\napp_service:\n  apps:\n    - name: web\n      uri: http://one\n    - name: web\n      uri: http://two\n",
            "operator-owned/agent.yaml",
        )
        .err().ok_or_else(|| Error::internal("accepted mixed field"))?;
        assert!(format!("{error}").contains("proxy_sni"));

        let error = parse_relay_config(
            "version: v2\npathwarden: {}\napp_service:\n  apps:\n    - name: web\n      uri: http://one\n    - name: web\n      uri: http://two\n",
            "operator-owned/agent.yaml",
        )
        .err().ok_or_else(|| Error::internal("accepted duplicate app"))?;
        let rendered = format!("{error}");
        assert!(rendered.contains("app_service.apps[1].name"));
        assert!(rendered.contains("duplicate"));
        Ok(())
    }

    #[test]
    fn v2_rejects_duplicate_fields() -> Result<()> {
        let error = parse_relay_config(
            "version: v2\npathwarden:\n  proxy_sni: one\n  proxy_sni: two\n",
            "operator-owned/agent.yaml",
        )
        .err()
        .ok_or_else(|| Error::internal("accepted duplicate field"))?;
        assert!(format!("{error}").contains("operator-owned/agent.yaml"));
        Ok(())
    }

    #[test]
    fn operator_owned_file_uses_same_normalizer() -> Result<()> {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/config/agent.yaml");
        let resolved = resolve_relay(load_relay_config(path)?, RelayOverrides::default())?;
        assert_eq!(resolved.node_name, "app-agent-1");
        assert_eq!(resolved.proxy_addr, "localhost:18443");
        assert_eq!(resolved.apps[1].name, "metrics");
        Ok(())
    }
}
