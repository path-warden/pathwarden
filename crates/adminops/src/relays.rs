//! Relay-provisioning core (specs/resources-console; Requirement 4): validate input → mint a
//! single-use, expiring node-join token → persist the relay definition → render the relay's YAML.
//!
//! Used identically by the web console (`POST /admin/v1/relays`) and the CLI
//! (`POST /auth/v1/relays` ← `pathwardctl relay create`). The join token is returned exactly once and
//! is deliberately **not** written into the YAML — it is supplied separately via `--token` /
//! `PATHWARD_JOIN_TOKEN`, consistent with the project's "secrets never in config files" rule.

use crate::random_token;
use pw_audit::{AuditEvent, Log};
use pw_backend::{Backend, Item};
use pw_errs::{Error, Result};
use pw_join::{NodeTokenRecord, NodeTokenStore, TokenKind};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

pub const RELAY_DEF_PREFIX: &str = "/relay_defs/";
/// Token-validity bounds: 5 minutes to 30 days; `0` selects the default. The 30-day ceiling is a hard
/// cap — a longer lifetime is rejected (Requirement 13.5).
pub const MIN_TTL_SECS: u64 = 300;
pub const MAX_TTL_SECS: u64 = 30 * 24 * 3600;
pub const DEFAULT_TTL_SECS: u64 = 3600;

/// One application a created relay will advertise. Mirrors the `bins/relay` `AppEntry` schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppEntryDto {
    pub name: String,
    /// The upstream target the relay dials (`tcp://host:port` or `http://host:port`) — the resource
    /// hostname and served port behind the relay.
    pub uri: String,
    #[serde(default)]
    pub tcp_ports: Vec<u16>,
    /// The cluster-facing hostname by which clients reach this app in the PC (Requirement 16.1). When
    /// absent, the app is addressed only by its `name` via the certificate route.
    #[serde(default)]
    pub cluster_hostname: Option<String>,
    /// The role(s) required to access this app; a connector/user must hold one of these in its
    /// authoritative CA-signed roles (Requirement 14.1). Empty means no per-app role restriction
    /// beyond cluster membership.
    #[serde(default)]
    pub required_roles: Vec<String>,
}

/// The stored "this relay exists in the cluster" record (Requirement 4.5). Persisted under
/// `/relay_defs/<node_name>`; read back to reconcile with the live tunnel pool and regenerate YAML.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayDef {
    pub node_name: String,
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default)]
    pub apps: Vec<AppEntryDto>,
    pub created_at_unix: u64,
}

/// Non-secret proxy coordinates baked into the generated YAML.
pub struct ProxyParams {
    pub proxy_addr: String,
    pub proxy_sni: String,
}

/// Request to provision a relay.
pub struct ProvisionRelayReq {
    pub node_name: String,
    pub roles: Vec<String>,
    pub apps: Vec<AppEntryDto>,
    /// Selected validity; `0` → [`DEFAULT_TTL_SECS`]; out of `[MIN_TTL_SECS, MAX_TTL_SECS]` rejected.
    pub ttl_secs: u64,
    /// When true, the minted join token is multiple-use (valid until it expires); otherwise single-use
    /// (Requirement 13.3).
    pub multi_use: bool,
}

/// Result of provisioning: the one-time token (never persisted in plaintext, shown once) and the
/// generated YAML (carries no token).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvisionRelayOut {
    pub token: String,
    pub yaml: String,
}

fn relay_def_key(node_name: &str) -> String {
    format!("{RELAY_DEF_PREFIX}{node_name}")
}

fn unix_secs(t: SystemTime) -> u64 {
    t.duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// A node name is safe as a backend key suffix and as a relay identity: non-empty, `[A-Za-z0-9_-]`.
fn validate_node_name(name: &str) -> Result<()> {
    if name.is_empty() {
        return Err(Error::bad_parameter("relay node name must not be empty"));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        return Err(Error::bad_parameter(format!(
            "relay node name '{name}' has invalid characters (allowed: A-Z a-z 0-9 - _)"
        )));
    }
    Ok(())
}

fn validate_apps(apps: &[AppEntryDto]) -> Result<()> {
    if apps.is_empty() {
        return Err(Error::bad_parameter(
            "relay needs at least one app (name + uri)",
        ));
    }
    for a in apps {
        if a.name.trim().is_empty() || a.uri.trim().is_empty() {
            return Err(Error::bad_parameter(
                "each relay app needs a non-empty name and uri",
            ));
        }
    }
    Ok(())
}

/// Resolve the effective TTL: `0` → default; otherwise reject anything outside the allowed window.
fn resolve_ttl(ttl_secs: u64) -> Result<u64> {
    match ttl_secs {
        0 => Ok(DEFAULT_TTL_SECS),
        t if (MIN_TTL_SECS..=MAX_TTL_SECS).contains(&t) => Ok(t),
        t => Err(Error::bad_parameter(format!(
            "token validity {t}s out of range [{MIN_TTL_SECS}, {MAX_TTL_SECS}]"
        ))),
    }
}

/// Render a `RelayConfig`-shaped YAML for the relay binary. Field names mirror `bins/relay`'s
/// `RelayConfig`/`AppEntry`; the token is intentionally absent.
pub fn render_relay_yaml(def: &RelayDef, proxy: &ProxyParams) -> Result<String> {
    #[derive(Serialize)]
    struct App {
        name: String,
        uri: String,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        tcp_ports: Vec<u16>,
    }
    #[derive(Serialize)]
    struct Doc {
        proxy_addr: String,
        proxy_sni: String,
        node_name: String,
        apps: Vec<App>,
    }
    let doc = Doc {
        proxy_addr: proxy.proxy_addr.clone(),
        proxy_sni: proxy.proxy_sni.clone(),
        node_name: def.node_name.clone(),
        apps: def
            .apps
            .iter()
            .map(|a| App {
                name: a.name.clone(),
                uri: a.uri.clone(),
                tcp_ports: a.tcp_ports.clone(),
            })
            .collect(),
    };
    let body = serde_yaml::to_string(&doc)
        .map_err(|e| Error::internal(format!("render relay yaml: {e}")))?;
    Ok(format!(
        "# pathwarden relay configuration (generated)\n\
         # The join token is NOT stored here; supply it separately via --token or \
         PATHWARD_JOIN_TOKEN.\n\
         {body}"
    ))
}

/// Provision a relay: validate, mint a node-join token, persist the relay definition, render YAML.
///
/// Ordering for atomicity (Requirement 4.5): the token is minted *before* the definition is created.
/// `Backend::create` is the atomic gate for the definition, so if it loses a name race the only
/// residue is a self-expiring orphan token — never a half-created relay that reports success.
pub async fn provision_relay(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    actor: &str,
    req: ProvisionRelayReq,
    proxy: &ProxyParams,
) -> Result<ProvisionRelayOut> {
    validate_node_name(&req.node_name)?;
    validate_apps(&req.apps)?;
    let ttl = resolve_ttl(req.ttl_secs)?;

    // Clean 409 before minting anything, so a duplicate name doesn't leave an orphan token.
    let key = relay_def_key(&req.node_name);
    match backend.get(&key).await {
        Ok(_) => {
            return Err(Error::already_exists(format!(
                "relay '{}' already exists",
                req.node_name
            )))
        }
        Err(Error::NotFound(_)) => {}
        Err(e) => return Err(e),
    }

    let now = SystemTime::now();
    let token = random_token()?;
    let record = NodeTokenRecord {
        roles: req.roles.clone(),
        impersonate_roles: Vec::new(),
        allowed_node_names: vec![req.node_name.clone()],
        allowed_bot_names: Vec::new(),
        kind: TokenKind::Node,
        expires_at_unix: Some(unix_secs(now + Duration::from_secs(ttl))),
        multi_use: req.multi_use,
    };
    NodeTokenStore::new(backend.clone())
        .mint(&token, record)
        .await?;

    let def = RelayDef {
        node_name: req.node_name.clone(),
        roles: req.roles,
        apps: req.apps,
        created_at_unix: unix_secs(now),
    };
    let value =
        serde_json::to_vec(&def).map_err(|e| Error::internal(format!("encode relay def: {e}")))?;
    backend.create(Item::new(key, value)).await?;

    let yaml = render_relay_yaml(&def, proxy)?;
    // Audit in the core so both front doors record identical events with the `actor` field
    // (specs/resources-console; Requirement 9.3, 9.8).
    let _ = audit
        .emit(
            AuditEvent::new("relay.created")
                .with("relay", &def.node_name)
                .with("actor", actor),
        )
        .await;
    let _ = audit
        .emit(
            AuditEvent::new("relay.token_minted")
                .with("relay", &def.node_name)
                .with("actor", actor),
        )
        .await;
    Ok(ProvisionRelayOut { token, yaml })
}

/// Mint a fresh join token for an already-defined relay (Requirement 13.2) — e.g. when the original
/// expired before it was used. The relay definition must already exist; this does not recreate it.
/// Returns the one-time token (shown once), reusing the definition's roles and node-name binding.
pub async fn reissue_relay_token(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    actor: &str,
    node_name: &str,
    ttl_secs: u64,
    multi_use: bool,
) -> Result<String> {
    validate_node_name(node_name)?;
    let ttl = resolve_ttl(ttl_secs)?;
    let key = relay_def_key(node_name);
    let item = match backend.get(&key).await {
        Ok(item) => item,
        Err(Error::NotFound(_)) => {
            return Err(Error::not_found(format!("relay '{node_name}' is not defined")))
        }
        Err(e) => return Err(e),
    };
    let def: RelayDef = serde_json::from_slice(&item.value)
        .map_err(|e| Error::internal(format!("decode relay def: {e}")))?;

    let now = SystemTime::now();
    let token = random_token()?;
    let record = NodeTokenRecord {
        roles: def.roles.clone(),
        impersonate_roles: Vec::new(),
        allowed_node_names: vec![node_name.to_string()],
        allowed_bot_names: Vec::new(),
        kind: TokenKind::Node,
        expires_at_unix: Some(unix_secs(now + Duration::from_secs(ttl))),
        multi_use,
    };
    NodeTokenStore::new(backend.clone())
        .mint(&token, record)
        .await?;
    let _ = audit
        .emit(
            AuditEvent::new("relay.token_reissued")
                .with("relay", node_name)
                .with("actor", actor),
        )
        .await;
    Ok(token)
}

/// List the stored relay definitions (for reconcile / regenerate).
pub async fn list_relay_defs(backend: &Arc<dyn Backend>) -> Result<Vec<RelayDef>> {
    let items = backend
        .get_range(RELAY_DEF_PREFIX, "/relay_defs0", 0)
        .await?;
    let mut out = Vec::with_capacity(items.len());
    for it in items {
        out.push(
            serde_json::from_slice(&it.value)
                .map_err(|e| Error::internal(format!("decode relay def {}: {e}", it.key)))?,
        );
    }
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use pw_audit::BufferLog;
    use pw_backend::MemoryBackend;
    use pw_join::{JoinCtx, TokenValidator, Validator};

    fn tlog() -> Arc<dyn Log> {
        Arc::new(BufferLog::new(64))
    }

    fn app(name: &str, uri: &str) -> AppEntryDto {
        AppEntryDto {
            name: name.into(),
            uri: uri.into(),
            tcp_ports: Vec::new(),
            cluster_hostname: None,
            required_roles: Vec::new(),
        }
    }

    fn req(node: &str) -> ProvisionRelayReq {
        ProvisionRelayReq {
            node_name: node.into(),
            roles: vec!["node".into(), "app".into(), "proxy".into()],
            apps: vec![app("echo", "tcp://127.0.0.1:9000")],
            ttl_secs: 3600,
            multi_use: false,
        }
    }

    fn proxy() -> ProxyParams {
        ProxyParams {
            proxy_addr: "pathwarden-server:8443".into(),
            proxy_sni: "pathwarden-server".into(),
        }
    }

    // A deny-unknown-fields mirror of the relay binary's RelayConfig, used to prove the generated
    // YAML uses exactly the field names the relay accepts and leaks no extra fields.
    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RelayConfigMirror {
        proxy_addr: Option<String>,
        proxy_sni: Option<String>,
        node_name: Option<String>,
        #[serde(default)]
        apps: Vec<AppMirror>,
    }
    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct AppMirror {
        name: String,
        uri: String,
        #[serde(default)]
        tcp_ports: Vec<u16>,
    }

    #[test]
    fn yaml_round_trips_into_relay_schema_and_has_no_token() {
        let def = RelayDef {
            node_name: "relay-1".into(),
            roles: vec!["node".into()],
            apps: vec![
                app("echo", "tcp://127.0.0.1:9000"),
                AppEntryDto {
                    name: "web".into(),
                    uri: "http://127.0.0.1:8080".into(),
                    tcp_ports: vec![8081, 8082],
                    cluster_hostname: Some("web.cluster.example".into()),
                    required_roles: vec!["web-access".into()],
                },
            ],
            created_at_unix: 0,
        };
        let yaml = render_relay_yaml(&def, &proxy()).unwrap();
        let parsed: RelayConfigMirror = serde_yaml::from_str(&yaml).unwrap();
        assert_eq!(parsed.proxy_addr.as_deref(), Some("pathwarden-server:8443"));
        assert_eq!(parsed.proxy_sni.as_deref(), Some("pathwarden-server"));
        assert_eq!(parsed.node_name.as_deref(), Some("relay-1"));
        assert_eq!(parsed.apps.len(), 2);
        assert_eq!(parsed.apps[0].name, "echo");
        assert_eq!(parsed.apps[0].uri, "tcp://127.0.0.1:9000");
        assert!(parsed.apps[0].tcp_ports.is_empty());
        assert_eq!(parsed.apps[1].name, "web");
        assert_eq!(parsed.apps[1].uri, "http://127.0.0.1:8080");
        assert_eq!(parsed.apps[1].tcp_ports, vec![8081, 8082]);
        assert!(yaml.contains("token is NOT stored here"));
        assert!(!yaml.to_lowercase().contains("token:"));
    }

    #[tokio::test]
    async fn provision_persists_def_mints_token_returns_yaml() {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let out = provision_relay(&backend, &tlog(), "admin", req("relay-1"), &proxy())
            .await
            .unwrap();
        // Definition persisted.
        let defs = list_relay_defs(&backend).await.unwrap();
        assert_eq!(defs.len(), 1);
        assert_eq!(defs[0].node_name, "relay-1");
        assert_eq!(defs[0].apps.len(), 1);
        // YAML carries the node name + app, but not the token.
        assert!(out.yaml.contains("relay-1"));
        assert!(out.yaml.contains("tcp://127.0.0.1:9000"));
        assert!(!out.yaml.contains(&out.token));
        // The minted token is consumable (single-use) for that node name and grants the roles.
        let rec = NodeTokenStore::new(backend)
            .consume(&out.token, Some("relay-1"), None, SystemTime::now())
            .await
            .unwrap();
        assert_eq!(rec.roles, vec!["node", "app", "proxy"]);
        assert_eq!(rec.allowed_node_names, vec!["relay-1"]);
    }

    #[tokio::test]
    async fn duplicate_node_name_rejected_without_orphaning() {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        provision_relay(&backend, &tlog(), "admin", req("relay-1"), &proxy())
            .await
            .unwrap();
        let err = provision_relay(&backend, &tlog(), "admin", req("relay-1"), &proxy())
            .await
            .unwrap_err();
        assert!(matches!(err, Error::AlreadyExists(_)));
        // No orphan token from the rejected duplicate: only the first provision's token exists.
        let tokens = backend
            .get_range("/node_join_tokens/", "/node_join_tokens0", 0)
            .await
            .unwrap();
        assert_eq!(tokens.len(), 1);
    }

    #[tokio::test]
    async fn multi_use_provision_mints_a_reusable_token() {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let mut r = req("relay-m");
        r.multi_use = true;
        let out = provision_relay(&backend, &tlog(), "admin", r, &proxy())
            .await
            .unwrap();
        let store = NodeTokenStore::new(backend);
        assert!(store
            .consume(&out.token, Some("relay-m"), None, SystemTime::now())
            .await
            .is_ok());
        assert!(store
            .consume(&out.token, Some("relay-m"), None, SystemTime::now())
            .await
            .is_ok(), "multi-use token remains valid for repeated registration");
    }

    #[tokio::test]
    async fn reissue_mints_a_new_token_for_an_existing_relay() {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        provision_relay(&backend, &tlog(), "admin", req("relay-1"), &proxy())
            .await
            .unwrap();
        let token = reissue_relay_token(&backend, &tlog(), "admin", "relay-1", 3600, false)
            .await
            .unwrap();
        let rec = NodeTokenStore::new(backend)
            .consume(&token, Some("relay-1"), None, SystemTime::now())
            .await
            .unwrap();
        assert_eq!(rec.roles, vec!["node", "app", "proxy"]);
    }

    #[tokio::test]
    async fn reissue_for_undefined_relay_is_not_found() {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let err = reissue_relay_token(&backend, &tlog(), "admin", "ghost", 3600, false)
            .await
            .unwrap_err();
        assert!(matches!(err, Error::NotFound(_)));
        // Nothing was minted for an undefined relay.
        let tokens = backend
            .get_range("/node_join_tokens/", "/node_join_tokens0", 0)
            .await
            .unwrap();
        assert!(tokens.is_empty());
    }

    #[tokio::test]
    async fn ttl_zero_uses_default_and_out_of_range_rejected() {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let mut r = req("relay-default");
        r.ttl_secs = 0;
        let out = provision_relay(&backend, &tlog(), "admin", r, &proxy()).await.unwrap();
        let rec = NodeTokenStore::new(backend.clone())
            .consume(&out.token, Some("relay-default"), None, SystemTime::now())
            .await
            .unwrap();
        let exp = rec.expires_at_unix.unwrap();
        let now = unix_secs(SystemTime::now());
        // Default TTL applied (allow a few seconds of slack).
        assert!(exp >= now + DEFAULT_TTL_SECS - 5 && exp <= now + DEFAULT_TTL_SECS + 5);

        let mut too_long = req("relay-x");
        too_long.ttl_secs = MAX_TTL_SECS + 1;
        assert!(matches!(
            provision_relay(&backend, &tlog(), "admin", too_long, &proxy()).await,
            Err(Error::BadParameter(_))
        ));
        let mut too_short = req("relay-y");
        too_short.ttl_secs = MIN_TTL_SECS - 1;
        assert!(matches!(
            provision_relay(&backend, &tlog(), "admin", too_short, &proxy()).await,
            Err(Error::BadParameter(_))
        ));
    }

    #[tokio::test]
    async fn invalid_name_and_empty_apps_rejected() {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let mut bad_name = req("bad name!");
        bad_name.node_name = "bad name!".into();
        assert!(matches!(
            provision_relay(&backend, &tlog(), "admin", bad_name, &proxy()).await,
            Err(Error::BadParameter(_))
        ));
        let mut no_apps = req("relay-1");
        no_apps.apps = Vec::new();
        assert!(matches!(
            provision_relay(&backend, &tlog(), "admin", no_apps, &proxy()).await,
            Err(Error::BadParameter(_))
        ));
    }

    #[tokio::test]
    async fn provision_audits_with_actor_field() {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let audit: Arc<dyn Log> = Arc::new(BufferLog::new(64));
        provision_relay(&backend, &audit, "alice", req("relay-1"), &proxy())
            .await
            .unwrap();
        let created = audit.search(Some("relay.created".into()), 10).await.unwrap();
        assert_eq!(created.len(), 1);
        assert_eq!(
            created[0].fields.get("actor").map(|s| s.as_str()),
            Some("alice"),
            "relay audit must carry the actor field uniformly (Requirement 9.8)"
        );
        let minted = audit
            .search(Some("relay.token_minted".into()), 10)
            .await
            .unwrap();
        assert_eq!(minted.len(), 1);
    }

    #[tokio::test]
    async fn provisioned_token_accepted_by_dynamic_validator() {
        // Cross-crate (Requirement 4.6 / 2.6): the token from provision_relay validates at join time
        // through the dynamic TokenValidator over the same backend and grants the requested roles.
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let out = provision_relay(&backend, &tlog(), "admin", req("relay-1"), &proxy())
            .await
            .unwrap();
        let validator = TokenValidator::new(Vec::new(), backend).with_dynamic(true);
        let granted = validator
            .validate(JoinCtx {
                token: out.token,
                node_name: Some("relay-1".into()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(granted.roles, vec!["node", "app", "proxy"]);
        assert_eq!(granted.kind, TokenKind::Node);
    }
}
