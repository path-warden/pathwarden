//! Relay-provisioning core (specs/resources-console; Requirement 4): validate input → mint a
//! single-use, expiring node-join token → persist the relay definition → render the relay's YAML.
//!
//! Used identically by the web console (`POST /admin/v1/relays`) and the CLI
//! (`POST /auth/v1/relays` ← `pathwardctl relay create`). The join token is returned exactly once and
//! is deliberately **not** written into the YAML — it is supplied separately via `--token` /
//! `PATHWARD_JOIN_TOKEN`, consistent with the project's "secrets never in config files" rule.

use crate::random_token;
use pw_audit::{AuditEvent, AuditIntent, Log};
use pw_backend::{Backend, Condition, Item, Mutation};
use pw_errs::{Error, Result};
use pw_join::{NodeTokenRecord, NodeTokenStore, TokenKind};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
pub const RELAY_DEF_PREFIX: &str = "/relay_defs/";
/// Revision-fenced catalog marker changed with every reviewed definition mutation.
pub const RELAY_CATALOG_GENERATION_KEY: &str = "/relay_catalog/generation";
/// Bounded catalog reads for transparent egress admission.
pub const MAX_EGRESS_RELAY_DEFINITIONS: usize = 4096;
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
    /// Explicit HTTPS upstream trust, separate from cluster tunnel trust.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tls_ca_pems: Vec<String>,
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

impl AppEntryDto {
    /// RBAC labels come from the reviewed catalog entry, never the client-supplied route.
    pub fn into_access_labels(self) -> pw_rbac::Labels {
        let mut labels = pw_rbac::Labels::from([("name".into(), self.name)]);
        if let Some(host) = self.cluster_hostname {
            labels.insert("cluster_hostname".into(), host);
        }
        labels
    }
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
    for (index, app) in apps.iter().enumerate() {
        if app.name.trim().is_empty() {
            return Err(Error::bad_parameter(format!("apps[{index}].name must not be empty")));
        }
        pw_config::relay::validate_app_uri(&app.uri)
            .map_err(|reason| Error::bad_parameter(format!("apps[{index}].uri: {reason}")))?;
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
        #[serde(skip_serializing_if = "Vec::is_empty")]
        tls_ca_pems: Vec<String>,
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
                tls_ca_pems: a.tls_ca_pems.clone(),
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

/// Provision a relay: validate, mint a node-join token, render YAML, persist the relay definition,
/// then emit its audit events.
///
/// `Backend::create` is the atomic gate for the definition. Failures after creation remove the
/// definition before returning, so callers never observe a failed provision as a configured relay.
/// A token minted before a create/audit failure is an inaccessible, self-expiring orphan.
pub async fn provision_relay(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    actor: &str,
    req: ProvisionRelayReq,
    proxy: &ProxyParams,
    operation_id: &str,
    checks: Vec<Condition>,
) -> Result<ProvisionRelayOut> {
    validate_node_name(&req.node_name)?;
    validate_apps(&req.apps)?;
    let ttl = resolve_ttl(req.ttl_secs)?;
    let key = relay_def_key(&req.node_name);
    if backend.get(&key).await.is_ok() {
        return Err(Error::already_exists(format!(
            "relay '{}' already exists",
            req.node_name
        )));
    }
    let now = SystemTime::now();
    let token = random_token()?;
    let catalog_condition = match backend.get(RELAY_CATALOG_GENERATION_KEY).await {
        Ok(item) => Condition::Revision {
            key: item.key,
            revision: item.revision,
        },
        Err(Error::NotFound(_)) => Condition::Absent {
            key: RELAY_CATALOG_GENERATION_KEY.into(),
        },
        Err(error) => return Err(error),
    };
    let def = RelayDef {
        node_name: req.node_name.clone(),
        roles: req.roles,
        apps: req.apps,
        created_at_unix: unix_secs(now),
    };
    let yaml = render_relay_yaml(&def, proxy)?;
    let value =
        serde_json::to_vec(&def).map_err(|e| Error::internal(format!("encode relay def: {e}")))?;
    let event = AuditEvent::new("relay.created")
        .with("relay", &def.node_name)
        .with("actor", actor)
        .for_operation(operation_id, "commit");
    let mut checks = checks;
    checks.push(catalog_condition);
    let intent = AuditIntent::new(event, checks, None);
    let record = NodeTokenRecord {
        roles: def.roles.clone(),
        impersonate_roles: Vec::new(),
        allowed_node_names: vec![def.node_name.clone()],
        allowed_bot_names: Vec::new(),
        kind: TokenKind::Node,
        expires_at_unix: Some(unix_secs(now + Duration::from_secs(ttl))),
        multi_use: false,
        audit_operation_id: None,
        audit_phase: None,
    };
    NodeTokenStore::new(backend.clone())
        .mint_audited(
            &token,
            record,
            audit.clone(),
            intent,
            vec![
                Mutation::Put(Item::new(RELAY_CATALOG_GENERATION_KEY, b"1".to_vec())),
                Mutation::Put(Item::new(key, value)),
            ],
        )
        .await?;
    Ok(ProvisionRelayOut { token, yaml })
}

/// List all persisted relay definitions, sorted by their backend keys.
pub async fn list_relay_defs(backend: &Arc<dyn Backend>) -> Result<Vec<RelayDef>> {
    backend
        .get_range(RELAY_DEF_PREFIX, "/relay_defs0", 0)
        .await?
        .into_iter()
        .map(|item| {
            serde_json::from_slice(&item.value)
                .map_err(|error| Error::internal(format!("decode relay def: {error}")))
        })
        .collect()
}

/// Mint a fresh join token for an already-defined relay.
pub async fn reissue_relay_token(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    actor: &str,
    node_name: &str,
    ttl_secs: u64,
    operation_id: &str,
    checks: Vec<Condition>,
) -> Result<String> {
    validate_node_name(node_name)?;
    let ttl = resolve_ttl(ttl_secs)?;
    let key = relay_def_key(node_name);
    let item = backend
        .get(&key)
        .await
        .map_err(|_| Error::not_found(format!("relay '{node_name}' is not defined")))?;
    let def: RelayDef = serde_json::from_slice(&item.value)
        .map_err(|e| Error::internal(format!("decode relay def: {e}")))?;
    let token = random_token()?;
    let record = NodeTokenRecord {
        roles: def.roles,
        impersonate_roles: Vec::new(),
        allowed_node_names: vec![node_name.to_string()],
        allowed_bot_names: Vec::new(),
        kind: TokenKind::Node,
        expires_at_unix: Some(unix_secs(SystemTime::now() + Duration::from_secs(ttl))),
        multi_use: false,
        audit_operation_id: None,
        audit_phase: None,
    };
    let event = AuditEvent::new("relay.token_reissued")
        .with("relay", node_name)
        .with("actor", actor)
        .for_operation(operation_id, "commit");
    NodeTokenStore::new(backend.clone())
        .mint_audited(
            &token,
            record,
            audit.clone(),
            AuditIntent::new(event, checks, None),
            Vec::new(),
        )
        .await?;
    Ok(token)
}
#[cfg(test)]
mod tests {
    use super::*;
    use pw_audit::BackendLog;
    use pw_backend::MemoryBackend;
    use pw_join::{JoinCtx, JoinMethod, JoinOperationStore, JoinTarget, TokenValidator, Validator};
    use pw_test_support::{required, TestResult};
    use std::time::SystemTime;
    struct FailingLog;

    #[async_trait::async_trait]
    impl Log for FailingLog {
        async fn emit(&self, _event: AuditEvent) -> Result<pw_audit::AuditReceipt> {
            Err(Error::unavailable("audit unavailable"))
        }
        async fn stage(
            &self,
            _intent: pw_audit::AuditIntent,
            _batch: pw_backend::Batch,
        ) -> Result<pw_backend::BatchReceipt> {
            Err(Error::unavailable("audit unavailable"))
        }
        async fn accept(&self, _release: &pw_audit::ReleaseRef) -> Result<pw_audit::AuditReceipt> {
            Err(Error::unavailable("audit unavailable"))
        }
        async fn commit(
            &self,
            _intent: pw_audit::AuditIntent,
            _batch: pw_backend::Batch,
        ) -> Result<pw_audit::AuditReceipt> {
            Err(Error::unavailable("audit unavailable"))
        }
        async fn check_release(
            &self,
            _release: &pw_audit::ReleaseRef,
        ) -> Result<pw_audit::AuditReceipt> {
            Err(Error::unavailable("audit unavailable"))
        }
        fn is_bound_to(&self, _backend: &dyn Backend) -> bool {
            false
        }
        async fn search(&self, _kind: Option<String>, _limit: usize) -> Result<Vec<AuditEvent>> {
            Err(Error::unavailable("audit unavailable"))
        }
    }
    fn backend_log(backend: &Arc<dyn Backend>) -> Arc<dyn Log> {
        Arc::new(BackendLog::new(backend.clone()))
    }

    fn tlog() -> Arc<dyn Log> {
        Arc::new(BackendLog::new(MemoryBackend::new()))
    }
    async fn consume_dynamic(
        backend: &Arc<dyn Backend>,
        token: &str,
        target: JoinTarget,
        operation_id: &str,
    ) -> Result<pw_join::JoinOperation> {
        let validator = TokenValidator::new(Vec::new(), backend.clone()).with_dynamic(true);
        let ctx = JoinCtx {
            token: token.into(),
            method: JoinMethod::Token,
            target,
        };
        let prepared = validator.prepare(&ctx).await?;
        let audit = backend_log(backend);
        let store = JoinOperationStore::new(backend.clone(), audit)?;
        let operation = store
            .begin(operation_id, &ctx, prepared, Duration::from_secs(3600))
            .await?;
        store.consume(&operation).await
    }

    fn app(name: &str, uri: &str) -> AppEntryDto {
        AppEntryDto {
            name: name.into(),
            uri: uri.into(),
            tcp_ports: Vec::new(),
            tls_ca_pems: Vec::new(),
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
        }
    }

    fn proxy() -> ProxyParams {
        ProxyParams {
            proxy_addr: "pathwarden-server:8443".into(),
            proxy_sni: "pathwarden-server".into(),
        }
    }

    #[test]
    fn yaml_round_trips_into_relay_schema_and_has_no_token() -> TestResult {
        let def = RelayDef {
            node_name: "relay-1".into(),
            roles: vec!["node".into()],
            apps: vec![
                app("echo", "tcp://127.0.0.1:9000"),
                AppEntryDto {
                    name: "web".into(),
                    uri: "http://127.0.0.1:8080".into(),
                    tcp_ports: vec![8081, 8082],
                    tls_ca_pems: Vec::new(),
                    cluster_hostname: Some("web.cluster.example".into()),
                    required_roles: vec!["web-access".into()],
                },
            ],
            created_at_unix: 0,
        };
        let yaml = render_relay_yaml(&def, &proxy())?;
        let parsed: pw_config::relay::RelayConfig = serde_yaml::from_str(&yaml)?;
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
        Ok(())
    }

    #[tokio::test]
    async fn provision_persists_def_mints_token_returns_yaml() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let out = provision_relay(
            &backend,
            &backend_log(&backend),
            "admin",
            req("relay-1"),
            &proxy(),
            "relay-provision-basic",
            Vec::new(),
        )
        .await?;
        // Definition persisted.
        let defs = list_relay_defs(&backend).await?;
        assert_eq!(defs.len(), 1);
        assert_eq!(defs[0].node_name, "relay-1");
        assert_eq!(defs[0].apps.len(), 1);
        // YAML carries the node name + app, but not the token.
        assert!(out.yaml.contains("relay-1"));
        assert!(out.yaml.contains("tcp://127.0.0.1:9000"));
        assert!(!out.yaml.contains(&out.token));
        // The minted token is consumable (single-use) for that node name and grants the roles.
        assert!(matches!(
            consume_dynamic(
                &backend,
                &out.token,
                JoinTarget::Relay("another-relay".into()),
                "relay-provision-wrong-target",
            )
            .await,
            Err(Error::AccessDenied(_))
        ));
        let consumed = consume_dynamic(
            &backend,
            &out.token,
            JoinTarget::Relay("relay-1".into()),
            "relay-provision-basic-join",
        )
        .await?;
        assert_eq!(consumed.granted().roles, vec!["node", "app", "proxy"]);
        Ok(())
    }

    #[tokio::test]
    async fn native_protocol_in_mixed_app_list_leaves_catalog_and_tokens_untouched() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let log = backend_log(&backend);
        provision_relay(&backend, &log, "admin", req("existing"), &proxy(), "create-valid", Vec::new()).await?;
        let mut candidate = req("candidate");
        candidate.apps.push(app("ledger", "postgres://operator:private-marker@database:5432"));
        let rejected = provision_relay(&backend, &log, "admin", candidate, &proxy(), "reject-protocol", Vec::new()).await;
        assert!(matches!(rejected, Err(Error::BadParameter(msg))
            if msg.contains("apps[1].uri") && !msg.contains("private-marker")));
        let defs = list_relay_defs(&backend).await?;
        assert_eq!(defs.iter().map(|d| d.node_name.as_str()).collect::<Vec<_>>(), ["existing"]);
        assert_eq!(backend.get_range("/node_join_tokens/", "/node_join_tokens0", 0).await?.len(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn duplicate_node_name_rejected_without_orphaning() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        provision_relay(
            &backend,
            &backend_log(&backend),
            "admin",
            req("relay-1"),
            &proxy(),
            "relay-create",
            Vec::new(),
        )
        .await?;
        assert!(matches!(
            provision_relay(
                &backend,
                &tlog(),
                "admin",
                req("relay-1"),
                &proxy(),
                "relay-duplicate",
                Vec::new()
            )
            .await,
            Err(Error::AlreadyExists(_))
        ));
        // No orphan token from the rejected duplicate: only the first provision's token exists.
        let tokens = backend
            .get_range("/node_join_tokens/", "/node_join_tokens0", 0)
            .await?;
        assert_eq!(tokens.len(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn audit_failure_does_not_leave_a_relay_definition() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let audit: Arc<dyn Log> = Arc::new(FailingLog);
        assert!(provision_relay(
            &backend,
            &audit,
            "admin",
            req("relay-1"),
            &proxy(),
            "relay-audit-failure",
            Vec::new()
        )
        .await
        .is_err());
        assert!(list_relay_defs(&backend).await?.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn provisioned_token_cannot_be_reused() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let out = provision_relay(
            &backend,
            &backend_log(&backend),
            "admin",
            req("relay-m"),
            &proxy(),
            "relay-create",
            Vec::new(),
        )
        .await?;
        assert!(consume_dynamic(
            &backend,
            &out.token,
            JoinTarget::Relay("relay-m".into()),
            "relay-reuse-first"
        )
        .await
        .is_ok());
        assert!(
            consume_dynamic(
                &backend,
                &out.token,
                JoinTarget::Relay("relay-m".into()),
                "relay-reuse-second"
            )
            .await
            .is_err(),
            "a relay token must be consumed by its first registration"
        );
        Ok(())
    }

    #[tokio::test]
    async fn reissue_mints_a_new_token_for_an_existing_relay() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        provision_relay(
            &backend,
            &backend_log(&backend),
            "admin",
            req("relay-1"),
            &proxy(),
            "relay-create",
            Vec::new(),
        )
        .await?;
        let token = reissue_relay_token(
            &backend,
            &backend_log(&backend),
            "admin",
            "relay-1",
            3600,
            "relay-reissue",
            Vec::new(),
        )
        .await?;
        let consumed = consume_dynamic(
            &backend,
            &token,
            JoinTarget::Relay("relay-1".into()),
            "relay-reissue-join",
        )
        .await?;
        assert_eq!(consumed.granted().roles, vec!["node", "app", "proxy"]);
        Ok(())
    }

    #[tokio::test]
    async fn reissue_for_undefined_relay_is_not_found() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        assert!(matches!(
            reissue_relay_token(
                &backend,
                &tlog(),
                "admin",
                "ghost",
                3600,
                "relay-reissue-missing",
                Vec::new()
            )
            .await,
            Err(Error::NotFound(_))
        ));
        // Nothing was minted for an undefined relay.
        let tokens = backend
            .get_range("/node_join_tokens/", "/node_join_tokens0", 0)
            .await?;
        assert!(tokens.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn ttl_zero_uses_default_and_out_of_range_rejected() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let mut r = req("relay-default");
        r.ttl_secs = 0;
        let out = provision_relay(
            &backend,
            &backend_log(&backend),
            "admin",
            r,
            &proxy(),
            "relay-default",
            Vec::new(),
        )
        .await?;
        let rec = NodeTokenStore::new(backend.clone())
            .inspect(
                &JoinCtx {
                    token: out.token.clone(),
                    method: JoinMethod::Token,
                    target: JoinTarget::Relay("relay-default".into()),
                },
                SystemTime::now(),
            )
            .await?
            .0;
        consume_dynamic(
            &backend,
            &out.token,
            JoinTarget::Relay("relay-default".into()),
            "relay-default-join",
        )
        .await?;
        let exp = required(rec.expires_at_unix, "relay token has no expiry")?;
        let now = unix_secs(SystemTime::now());
        // Default TTL applied (allow a few seconds of slack).
        assert!(exp >= now + DEFAULT_TTL_SECS - 5 && exp <= now + DEFAULT_TTL_SECS + 5);

        let mut too_long = req("relay-x");
        too_long.ttl_secs = MAX_TTL_SECS + 1;
        assert!(matches!(
            provision_relay(
                &backend,
                &tlog(),
                "admin",
                too_long,
                &proxy(),
                "relay-too-long",
                Vec::new()
            )
            .await,
            Err(Error::BadParameter(_))
        ));
        let mut too_short = req("relay-y");
        too_short.ttl_secs = MIN_TTL_SECS - 1;
        assert!(matches!(
            provision_relay(
                &backend,
                &tlog(),
                "admin",
                too_short,
                &proxy(),
                "relay-too-short",
                Vec::new()
            )
            .await,
            Err(Error::BadParameter(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn invalid_name_and_empty_apps_rejected() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let mut bad_name = req("bad name!");
        bad_name.node_name = "bad name!".into();
        assert!(matches!(
            provision_relay(
                &backend,
                &tlog(),
                "admin",
                bad_name,
                &proxy(),
                "relay-bad-name",
                Vec::new()
            )
            .await,
            Err(Error::BadParameter(_))
        ));
        let mut no_apps = req("relay-1");
        no_apps.apps = Vec::new();
        assert!(matches!(
            provision_relay(
                &backend,
                &tlog(),
                "admin",
                no_apps,
                &proxy(),
                "relay-no-apps",
                Vec::new()
            )
            .await,
            Err(Error::BadParameter(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn provision_audits_with_actor_field() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
        provision_relay(
            &backend,
            &audit,
            "alice",
            req("relay-1"),
            &proxy(),
            "op-audit",
            Vec::new(),
        )
        .await?;
        let created = audit.search(Some("relay.created".into()), 10).await?;
        assert_eq!(created.len(), 1);
        assert_eq!(
            created[0].fields.get("actor").map(|s| s.as_str()),
            Some("alice"),
            "relay audit must carry the actor field uniformly (Requirement 9.8)"
        );
        Ok(())
    }

    #[tokio::test]
    async fn provisioned_token_accepted_by_dynamic_validator() -> TestResult {
        // Cross-crate (Requirement 4.6 / 2.6): the token from provision_relay validates at join time
        // through the dynamic TokenValidator over the same backend and grants the requested roles.
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let audit = backend_log(&backend);
        let out = provision_relay(
            &backend,
            &audit,
            "admin",
            req("relay-1"),
            &proxy(),
            "relay-validator-accept",
            Vec::new(),
        )
        .await?;
        let validator = TokenValidator::new(Vec::new(), backend.clone()).with_dynamic(true);
        let ctx = JoinCtx {
            token: out.token,
            method: JoinMethod::Token,
            target: JoinTarget::Relay("relay-1".into()),
        };
        let prepared = validator.prepare(&ctx).await?;
        let store = JoinOperationStore::new(backend, audit)?;
        let operation = store
            .begin(
                "relay-validator-accept-join",
                &ctx,
                prepared,
                Duration::from_secs(3600),
            )
            .await?;
        let consumed = store.consume(&operation).await?;
        assert_eq!(consumed.granted().roles, vec!["node", "app", "proxy"]);
        assert_eq!(consumed.granted().kind, TokenKind::Node);
        Ok(())
    }
}
