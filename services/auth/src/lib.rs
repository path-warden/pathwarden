//! Auth Service: HTTP/JSON API for join, certificate issuance, and resource CRUD
//! (design.md §3.10; Requirements 2, 3, 5, 6, 8, 10, 13).
//!
//! Exposed as an [`axum::Router`] over shared [`AuthState`] so handlers are unit-testable via
//! `oneshot` without binding a port. The auth service speaks plain HTTP — the proxy terminates TLS,
//! CA-verifies the client certificate, and forwards `pathward-auth` connections here with the
//! verified identity injected in the `X-Pathward-Verified-Cert` header (and the real source IP in
//! `X-Pathward-Client-IP`). Identity comes only from that proxy-vouched header, never a request body
//! or a client-supplied bearer token (Requirement 1.1-1.5, 2.1-2.4).
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

mod dto;
mod handlers;

pub use dto::*;

use pw_audit::Log;
use pw_backend::Backend;
use pw_ca::Issuer;
use pw_inventory::Registry;
use pw_join::{RateLimiter, Validator};
use pw_locks::LockStore;
use std::sync::Arc;
use std::time::Duration;

/// Per-endpoint TTL caps (Requirement 6.3).
#[derive(Debug, Clone)]
pub struct TtlCaps {
    pub renewal: Duration,
    pub app_cert: Duration,
    pub app_jwt: Duration,
    pub ssh_host: Duration,
    pub ssh_user: Duration,
    pub impersonated: Duration,
}

impl Default for TtlCaps {
    fn default() -> Self {
        TtlCaps {
            renewal: Duration::from_secs(12 * 3600),
            app_cert: Duration::from_secs(3600),
            app_jwt: Duration::from_secs(3600),
            ssh_host: Duration::from_secs(24 * 3600),
            ssh_user: Duration::from_secs(12 * 3600),
            impersonated: Duration::from_secs(3600),
        }
    }
}

/// Shared dependencies for all auth handlers.
pub struct AuthState {
    pub ca: Arc<dyn Issuer>,
    pub validator: Arc<dyn Validator>,
    pub rate: Arc<RateLimiter>,
    pub locks: Arc<dyn LockStore>,
    pub registry: Arc<dyn Registry>,
    pub backend: Arc<dyn Backend>,
    pub audit: Arc<dyn Log>,
    pub web_sessions: Arc<dyn pw_websession::SessionManager>,
    pub webauthn: Arc<dyn pw_webauthn::Manager>,
    /// SCIM provisioning bearer token. `None` disables SCIM (deny-all, fail-closed). A SCIM IdP
    /// presents `Authorization: Bearer <token>` (it has no cluster certificate); the token is verified
    /// constant-time (Requirement 3.1-3.2).
    pub scim_token: Option<String>,
    /// Group name → roles granted by membership (SCIM group-to-role binding).
    pub group_role_bindings: std::collections::BTreeMap<String, Vec<String>>,
    pub cluster: String,
    pub caps: TtlCaps,
    /// Default join cert TTL.
    pub join_cert_ttl: Duration,
    /// The Pathways orchestrator, when the feature is enabled (specs/pathways). `None` disables the
    /// `/auth/v1/pathways` routes.
    pub pathways: Option<Arc<pw_pathways_svc::Orchestrator>>,
    /// The cluster authorization checker — the same shared `DynamicChecker` the orchestrator uses, so
    /// console role edits affect auth decisions live (specs/admin-console-completion R11).
    pub checker: Arc<dyn pw_rbac::Checker>,
    /// The runtime-editable role catalog, so admin tooling (pathwardctl) can manage roles over the
    /// auth API — the same store the console and orchestrator use, so edits take effect live.
    pub roles: Arc<dyn pw_rbac::RoleStore>,
    /// When true, app-scoped cert issuance is gated by `checker.check_app_access`. Off by default so
    /// existing deployments are unchanged until an operator opts in to RBAC app enforcement.
    pub enforce_app_rbac: bool,
    /// Trusted-cluster (federation) record store — leaf↔root trust (specs/trusted-clusters).
    pub trust: Arc<pw_federation::TrustStore>,
    /// Single-use trusted-cluster join tokens (Requirement 1).
    pub fed_tokens: Arc<pw_federation::FederationTokens>,
    /// Whether the CA is durable. Federation requires it; trust establishment is refused when false
    /// (Requirement 2.8, 14.3).
    pub persistent_ca: bool,
    /// The proxy's public address (`host:port`) and SNI, baked into generated relay YAML
    /// (specs/resources-console; Requirement 4). Mirrors the values the orchestrator injects.
    pub proxy_public_addr: String,
    pub proxy_sni: String,
    /// The public `host:port` a `kubectl` client reaches the kube access listener at, embedded as the
    /// `server` in kubeconfigs issued by `POST /kube/v1/kubeconfig` (Requirement 12.3). `None` when the
    /// kube access service is not enabled, in which case the endpoint returns `503`.
    pub kube_public_addr: Option<String>,
    /// The Kubernetes ServiceAccount delegated-join token, when configured (specs/kubernetes-
    /// serviceaccount-join). `None` means the Kubernetes join method is not offered — a request that
    /// declares it is denied (REQ-162). The secret-token path is unaffected either way.
    pub k8s_join: Option<Arc<pw_join::K8sJoinToken>>,
}

/// Build the auth API router.
pub fn router(state: Arc<AuthState>) -> axum::Router {
    use axum::routing::{delete, get, post, put};
    axum::Router::new()
        .route("/auth/v1/join", post(handlers::join))
        .route("/auth/v1/ca/certs", get(handlers::ca_certs))
        .route("/auth/v1/issue/tls", post(handlers::issue_tls))
        .route("/auth/v1/issue/mfa", post(handlers::issue_tls_mfa))
        .route(
            "/auth/v1/issue/tls/impersonate",
            post(handlers::issue_tls_impersonate),
        )
        .route("/auth/v1/issue/tls/app", post(handlers::issue_tls_app))
        .route("/auth/v1/issue/database", post(handlers::issue_database))
        .route(
            "/auth/v1/issue/tls/delegated",
            post(handlers::issue_tls_delegated),
        )
        .route(
            "/auth/v1/pathways",
            post(handlers::create_pathway).get(handlers::list_pathways),
        )
        .route(
            "/auth/v1/pathways/:id",
            get(handlers::get_pathway).delete(handlers::delete_pathway),
        )
        .route("/auth/v1/issue/ssh", post(handlers::issue_ssh))
        .route("/auth/v1/issue/ssh/host", post(handlers::issue_ssh_host))
        .route("/auth/v1/issue/jwt/app", post(handlers::issue_jwt_app))
        .route("/kube/v1/kubeconfig", post(handlers::kube_kubeconfig))
        .route("/auth/v1/bots/:name", get(handlers::get_bot))
        .route(
            "/auth/v1/web_sessions",
            post(handlers::create_web_session).delete(handlers::revoke_web_sessions),
        )
        .route(
            "/auth/v1/web_sessions/:id",
            get(handlers::get_web_session).delete(handlers::revoke_web_session),
        )
        .route("/auth/v1/login_tokens", post(handlers::create_login_token))
        .route("/auth/v1/login_tokens/:id", get(handlers::get_login_token))
        .route(
            "/auth/v1/login_tokens/:id/fulfill",
            post(handlers::fulfill_login_token),
        )
        .route("/auth/v1/locks", post(handlers::create_lock))
        .route("/auth/v1/locks/:target", delete(handlers::delete_lock))
        .route(
            "/auth/v1/roles",
            post(handlers::create_role).get(handlers::list_roles),
        )
        .route("/auth/v1/roles/:name", delete(handlers::delete_role))
        // Relay provisioning (the CLI door; shares adminops::relays with the web console).
        .route("/auth/v1/relays", post(handlers::provision_relay))
        .route("/auth/v1/relays/defs", get(handlers::list_relay_defs))
        .route(
            "/auth/v1/databases",
            post(handlers::create_database_resource).get(handlers::list_database_resources),
        )
        .route(
            "/auth/v1/databases/:name",
            put(handlers::update_database_resource).delete(handlers::delete_database_resource),
        )
        .route(
            "/auth/v1/databases/:name/disable",
            post(handlers::disable_database_resource),
        )
        // Auto-upgrade registry: admin sets versions / registers signed artifacts; any agent reads.
        .route(
            "/auth/v1/upgrades/versions",
            post(handlers::upgrade_set_version),
        )
        .route(
            "/auth/v1/upgrades/versions/:kind",
            get(handlers::upgrade_get_version),
        )
        .route(
            "/auth/v1/upgrades/artifacts",
            // Raise the body limit above the default 2 MiB so a signed artifact up to
            // `MAX_INLINE_ARTIFACT` (16 MiB) fits after base64 inflation (~1.33x); the decoded-size
            // cap is enforced in `adminops::upgrades::register_artifact`.
            post(handlers::upgrade_register_artifact)
                .layer(axum::extract::DefaultBodyLimit::max(24 * 1024 * 1024)),
        )
        .route(
            "/auth/v1/upgrades/artifacts/:kind/:version",
            get(handlers::upgrade_get_artifact),
        )
        .route("/auth/v1/ca/rotate", post(handlers::rotate_ca))
        .route(
            "/auth/v1/audit",
            get(handlers::search_audit).post(handlers::ingest_audit),
        )
        .route(
            "/auth/v1/webauthn/credentials",
            post(handlers::wa_store_credential),
        )
        .route(
            "/auth/v1/webauthn/credential_ids/:user",
            get(handlers::wa_credential_ids),
        )
        .route(
            "/auth/v1/webauthn/has_credentials/:user",
            get(handlers::wa_has_credentials),
        )
        .route(
            "/auth/v1/webauthn/challenges",
            post(handlers::wa_new_challenge),
        )
        .route("/auth/v1/webauthn/verify", post(handlers::wa_verify))
        .route(
            "/scim/v2/Groups",
            post(handlers::scim_create_group).get(handlers::scim_list_groups),
        )
        .route(
            "/scim/v2/Groups/:name",
            get(handlers::scim_get_group).delete(handlers::scim_delete_group),
        )
        .route(
            "/scim/v2/Users",
            post(handlers::scim_create_user).get(handlers::scim_list_users),
        )
        .route("/scim/v2/Users/:name", delete(handlers::scim_delete_user))
        .route(
            "/auth/v1/resources/:kind/:ns/:name",
            put(handlers::put_resource).delete(handlers::delete_resource),
        )
        .route(
            "/auth/v1/resources/:kind/:ns",
            get(handlers::list_resources),
        )
        // Trusted clusters (federation): mint token (admin), leaf join (token), list/delete remote
        // clusters (admin) (specs/trusted-clusters; Requirements 1, 2, 7).
        .route(
            "/auth/v1/federation/tokens",
            post(handlers::federation_mint_token),
        )
        .route(
            "/auth/v1/issue/tls/cluster",
            post(handlers::issue_tls_cluster),
        )
        .route("/auth/v1/federation/join", post(handlers::federation_join))
        .route(
            "/auth/v1/federation/remote_clusters",
            get(handlers::list_remote_clusters),
        )
        .route(
            "/auth/v1/federation/remote_clusters/:name",
            delete(handlers::delete_remote_cluster),
        )
        .route(
            "/auth/v1/federation/trusted",
            post(handlers::federation_create_trusted).get(handlers::list_trusted_clusters),
        )
        .route(
            "/auth/v1/federation/trusted/:name",
            delete(handlers::delete_trusted_cluster),
        )
        .with_state(state)
}

/// Bind `listen_addr` and serve the auth API until `shutdown` resolves. The auth service speaks
/// plain HTTP (the proxy fronts TLS), so this is a plain `axum::serve`.
pub async fn serve<F>(state: Arc<AuthState>, listen_addr: &str, shutdown: F) -> pw_errs::Result<()>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let listener = tokio::net::TcpListener::bind(listen_addr)
        .await
        .map_err(|e| pw_errs::Error::unavailable(format!("auth bind {listen_addr}: {e}")))?;
    axum::serve(listener, router(state).into_make_service())
        .with_graceful_shutdown(shutdown)
        .await
        .map_err(|e| pw_errs::Error::internal(format!("auth serve: {e}")))?;
    Ok(())
}

/// Backend key for a bot record.
pub(crate) fn bot_key(name: &str) -> String {
    format!("/bots/{name}")
}

/// Backend key for a bot-instance record (the generation counter, one per joined instance).
pub(crate) fn bot_instance_key(bot: &str, instance: &str) -> String {
    format!("/bot_instances/{bot}/{instance}")
}

/// Hex SHA-256 of a token's plaintext (returned to joiners to detect token rotation).
pub(crate) fn token_hash(token: &str) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, token.as_bytes());
    hex::encode(digest.as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use pw_backend::MemoryBackend;
    use pw_ca::{CertAuthority, Encryptor, Issuer, TlsCertReq};
    use pw_identity::parse_cert_der;
    use pw_inventory::BackendRegistry;
    use pw_join::{AllowedToken, TokenValidator};
    use pw_locks::{BackendLockStore, Lock};
    use pw_test_support::{required, TestResult};
    use std::time::SystemTime;
    use tower::ServiceExt;

    /// A minimal in-memory [`pw_rbac::RoleStore`] for fixtures (synchronously constructible, unlike
    /// the backend-backed store) — enough to exercise the `/auth/v1/roles` admin endpoints.
    #[derive(Default)]
    struct MemRoleStore(std::sync::Mutex<std::collections::BTreeMap<String, pw_rbac::Role>>);

    #[async_trait::async_trait]
    impl pw_rbac::RoleStore for MemRoleStore {
        async fn list(&self) -> Result<Vec<pw_rbac::StoredRole>, pw_errs::Error> {
            Ok(self
                .0
                .lock()
                .map_err(|_| pw_errs::Error::internal("role store mutex poisoned"))?
                .values()
                .cloned()
                .map(|role| pw_rbac::StoredRole {
                    role,
                    origin: pw_rbac::RoleOrigin::Editable,
                })
                .collect())
        }
        async fn get(&self, name: &str) -> Result<Option<pw_rbac::StoredRole>, pw_errs::Error> {
            Ok(self
                .0
                .lock()
                .map_err(|_| pw_errs::Error::internal("role store mutex poisoned"))?
                .get(name)
                .cloned()
                .map(|role| pw_rbac::StoredRole {
                    role,
                    origin: pw_rbac::RoleOrigin::Editable,
                }))
        }
        async fn put(&self, role: pw_rbac::Role) -> Result<(), pw_errs::Error> {
            self.0
                .lock()
                .map_err(|_| pw_errs::Error::internal("role store mutex poisoned"))?
                .insert(role.name.clone(), role);
            Ok(())
        }
        async fn delete(&self, name: &str) -> Result<(), pw_errs::Error> {
            // Mirror the real store: deleting a missing role is NotFound (so the handler 404s).
            if self
                .0
                .lock()
                .map_err(|_| pw_errs::Error::internal("role store mutex poisoned"))?
                .remove(name)
                .is_none()
            {
                return Err(pw_errs::Error::not_found(format!("role '{name}'")));
            }
            Ok(())
        }
    }

    fn build() -> TestResult<(Arc<AuthState>, Arc<CertAuthority>)> {
        build_state(true)
    }

    fn build_state(persistent_ca: bool) -> TestResult<(Arc<AuthState>, Arc<CertAuthority>)> {
        build_state_webauthn(persistent_ca, None, None)
    }

    /// As [`build_state`], but with an optional WebAuthn manager override so a test can inject a stub
    /// that isolates step-up issuance wiring from real WebAuthn crypto (which pw-webauthn tests), and
    /// an optional Kubernetes delegated-join token so a test can exercise the `kubernetes` join method.
    fn build_state_webauthn(
        persistent_ca: bool,
        webauthn_override: Option<Arc<dyn pw_webauthn::Manager>>,
        k8s_join: Option<Arc<pw_join::K8sJoinToken>>,
    ) -> TestResult<(Arc<AuthState>, Arc<CertAuthority>)> {
        let backend = MemoryBackend::new();
        let ca = Arc::new(CertAuthority::new(
            "test",
            Encryptor::from_master(b"unit-key")?,
        )?);
        let tokens = vec![
            AllowedToken::from_plaintext("nodetok", vec!["node".into()], 4)?,
            AllowedToken::from_plaintext("bottok", vec!["bot".into()], 4)?
                .with_impersonate(vec!["viewer".into()]),
        ];
        let validator = Arc::new(TokenValidator::new(tokens, backend.clone()));
        let (jwt_priv, jwt_pubs) = ca.jwt_signing_material()?;
        let web_sessions = Arc::new(pw_websession::Manager::new(
            backend.clone(),
            jwt_priv.as_bytes(),
            &to_byte_vecs(&jwt_pubs),
            "test",
        )?);
        let checker = Arc::new(pw_rbac::RoleChecker::new(vec![pw_rbac::Role {
            name: "admin".into(),
            allow: vec![pw_rbac::Rule {
                resources: vec![pw_rbac::ResourceKind::Database],
                actions: vec![pw_rbac::Action::Connect],
                labels: pw_rbac::LabelSelector::default(),
            }],
            deny: vec![],
            session_ttl: None,
            require_mfa: false,
        }]));
        let state = Arc::new(AuthState {
            ca: ca.clone(),
            trust: Arc::new(pw_federation::TrustStore::new(backend.clone())),
            fed_tokens: Arc::new(pw_federation::FederationTokens::new(backend.clone())),
            persistent_ca,
            proxy_public_addr: "proxy:443".into(),
            proxy_sni: "proxy".into(),
            kube_public_addr: None,
            k8s_join,
            validator,
            rate: Arc::new(RateLimiter::new(0, Duration::from_secs(60))),
            locks: Arc::new(BackendLockStore::new(backend.clone())),
            registry: Arc::new(BackendRegistry::new(backend.clone())),
            webauthn: webauthn_override.unwrap_or_else(|| {
                Arc::new(pw_webauthn::BackendManager::new(
                    backend.clone(),
                    "cluster.example.com",
                ))
            }),
            scim_token: Some("scim-test-token".into()),
            backend,
            audit: Arc::new(pw_audit::BufferLog::new(256)),
            web_sessions,
            group_role_bindings: {
                let mut m = std::collections::BTreeMap::new();
                m.insert("engineering".to_string(), vec!["dev".to_string()]);
                m
            },
            cluster: "test".into(),
            caps: TtlCaps::default(),
            join_cert_ttl: Duration::from_secs(12 * 3600),
            pathways: None,
            checker,
            roles: Arc::new(MemRoleStore::default()),
            enforce_app_rbac: false,
        });
        Ok((state, ca))
    }

    fn to_byte_vecs(pems: &[String]) -> Vec<Vec<u8>> {
        pems.iter().map(|p| p.as_bytes().to_vec()).collect()
    }

    /// Build an auth state with the Pathways orchestrator wired in (mock backend, immediate
    /// readiness). Shares the same backend/locks/CA as the rest of the auth state.
    fn build_with_pathways() -> TestResult<(Arc<AuthState>, Arc<CertAuthority>)> {
        use pw_pathways::{BackendRegistry as VmRegistry, MockBackend};
        use pw_pathways_svc::{
            CaDelegator, ImmediateReadiness, Orchestrator, OrchestratorDeps, PathwayPolicy,
            PathwayStore,
        };

        let backend = MemoryBackend::new();
        let ca = Arc::new(CertAuthority::new(
            "test",
            Encryptor::from_master(b"unit-key")?,
        )?);
        let locks = Arc::new(BackendLockStore::new(backend.clone()));
        let audit = Arc::new(pw_audit::BufferLog::new(256));

        let mut vm_registry = VmRegistry::new();
        vm_registry.register(Arc::new(MockBackend::new("mock")));

        let role = pw_rbac::Role {
            name: "pathway-user".into(),
            allow: vec![pw_rbac::Rule {
                resources: vec![pw_rbac::ResourceKind::Pathway],
                actions: vec![
                    pw_rbac::Action::Create,
                    pw_rbac::Action::Read,
                    pw_rbac::Action::Delete,
                    pw_rbac::Action::List,
                ],
                labels: pw_rbac::LabelSelector({
                    let mut m = std::collections::BTreeMap::new();
                    m.insert("owner".into(), "{{internal.username}}".into());
                    m
                }),
            }],
            deny: Vec::new(),
            session_ttl: None,
            require_mfa: false,
        };
        let mut role_limits = std::collections::BTreeMap::new();
        role_limits.insert(
            "pathway-user".to_string(),
            pw_config::PathwayLimitsConfig {
                backends: vec!["mock".into()],
                max_vcpus: 4,
                max_mem_mib: 4096,
                max_disk_mib: 0,
                max_per_owner: 5,
                egress_modes: vec!["unrestricted".into(), "restricted".into()],
                delegatable_roles: vec![],
            },
        );
        let cfg = pw_config::PathwaysConfig {
            enabled: true,
            default_backend: Some("mock".into()),
            max_total: Some(50),
            role_limits,
            ..Default::default()
        };
        let orch = Arc::new(Orchestrator::new(OrchestratorDeps {
            backends: vm_registry,
            store: PathwayStore::new(backend.clone()),
            rbac: Arc::new(pw_rbac::RoleChecker::new(vec![role])),
            locks: locks.clone(),
            audit: audit.clone(),
            delegator: Arc::new(CaDelegator::new(ca.clone(), locks.clone(), "test")),
            readiness: Arc::new(ImmediateReadiness),
            policy: PathwayPolicy::from_config(&cfg)?,
            proxy_addr: "proxy:443".into(),
            proxy_sni: "proxy".into(),
            readiness_timeout: Duration::from_millis(200),
            default_backend: Some("mock".into()),
            config: None,
        }));

        let (jwt_priv, jwt_pubs) = ca.jwt_signing_material()?;
        let web_sessions = Arc::new(pw_websession::Manager::new(
            backend.clone(),
            jwt_priv.as_bytes(),
            &to_byte_vecs(&jwt_pubs),
            "test",
        )?);
        let validator = Arc::new(TokenValidator::new(vec![], backend.clone()));
        let state = Arc::new(AuthState {
            ca: ca.clone(),
            trust: Arc::new(pw_federation::TrustStore::new(backend.clone())),
            fed_tokens: Arc::new(pw_federation::FederationTokens::new(backend.clone())),
            persistent_ca: true,
            proxy_public_addr: "proxy:443".into(),
            proxy_sni: "proxy".into(),
            kube_public_addr: None,
            k8s_join: None,
            validator,
            rate: Arc::new(RateLimiter::new(0, Duration::from_secs(60))),
            locks,
            registry: Arc::new(BackendRegistry::new(backend.clone())),
            webauthn: Arc::new(pw_webauthn::BackendManager::new(
                backend.clone(),
                "cluster.example.com",
            )),
            scim_token: Some("scim-test-token".into()),
            backend,
            audit,
            web_sessions,
            group_role_bindings: Default::default(),
            cluster: "test".into(),
            caps: TtlCaps::default(),
            join_cert_ttl: Duration::from_secs(12 * 3600),
            pathways: Some(orch),
            checker: Arc::new(pw_rbac::RoleChecker::new(vec![])),
            roles: Arc::new(MemRoleStore::default()),
            enforce_app_rbac: false,
        });
        Ok((state, ca))
    }

    /// Issue a test cert and return its base64(DER) as the proxy would inject it in the trusted
    /// verified-certificate header (the auth service reads identity only from that header).
    async fn verified_cert(
        ca: &CertAuthority,
        username: &str,
        roles: Vec<String>,
        renewable: bool,
        bot_name: Option<String>,
    ) -> TestResult<String> {
        let pair = ca
            .issue_tls(TlsCertReq {
                username: username.into(),
                roles,
                traits: Default::default(),
                cluster: "test".into(),
                ttl: Duration::from_secs(3600),
                renewable,
                bot_name,
                pinned_ip: None,
                route_to_app: None,
                route_to_cluster: None,
                bot_instance: None,
                generation: None,
                mfa_verified: false,
                route_to_database: None,
            })
            .await?;
        let der = pw_ca::pem_to_der(&pair.cert_pem)?;
        Ok(base64::engine::general_purpose::STANDARD.encode(der))
    }

    fn post(uri: &str, body: serde_json::Value) -> TestResult<http::Request<axum::body::Body>> {
        Ok(http::Request::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json")
            .body(axum::body::Body::from(serde_json::to_vec(&body)?))?)
    }

    /// A SCIM request carrying the test provisioning token (Requirement 3.1).
    fn scim_req(
        method: &str,
        uri: &str,
        body: Option<serde_json::Value>,
    ) -> TestResult<http::Request<axum::body::Body>> {
        let mut b = http::Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", "Bearer scim-test-token");
        let body = match body {
            Some(v) => {
                b = b.header("content-type", "application/json");
                axum::body::Body::from(serde_json::to_vec(&v)?)
            }
            None => axum::body::Body::empty(),
        };
        Ok(b.body(body)?)
    }

    async fn send(
        state: &Arc<AuthState>,
        req: http::Request<axum::body::Body>,
    ) -> TestResult<(StatusCode, Vec<u8>)> {
        let resp = router(state.clone()).oneshot(req).await?;
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await?
            .to_vec();
        Ok((status, bytes))
    }

    #[tokio::test]
    async fn role_endpoints_admin_gated_and_roundtrip() -> TestResult {
        let (state, ca) = build()?;
        let admin = verified_cert(&ca, "admin", vec!["admin".into()], false, None).await?;
        let viewer = verified_cert(&ca, "joe", vec!["viewer".into()], false, None).await?;
        let role_json = serde_json::json!({
            "name": "echo-access",
            "allow": [{ "resources": ["app"], "actions": ["read"] }],
        });
        let role_req = |auth: &str| -> TestResult<_> {
            Ok(http::Request::builder()
                .method("POST")
                .uri("/auth/v1/roles")
                .header("x-pathward-verified-cert", auth)
                .header("content-type", "application/json")
                .body(axum::body::Body::from(serde_json::to_vec(&role_json)?))?)
        };

        // Helpers to probe the list/delete routes with a chosen identity.
        let list_req = |auth: &str| -> TestResult<_> {
            Ok(http::Request::builder()
                .method("GET")
                .uri("/auth/v1/roles")
                .header("x-pathward-verified-cert", auth)
                .body(axum::body::Body::empty())?)
        };
        let del_req = |auth: &str, name: &str| -> TestResult<_> {
            Ok(http::Request::builder()
                .method("DELETE")
                .uri(format!("/auth/v1/roles/{name}"))
                .header("x-pathward-verified-cert", auth)
                .body(axum::body::Body::empty())?)
        };

        // A non-admin cert is rejected from all three routes.
        let (status, _) = send(&state, role_req(&viewer)?).await?;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _) = send(&state, list_req(&viewer)?).await?;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _) = send(&state, del_req(&viewer, "echo-access")?).await?;
        assert_eq!(status, StatusCode::FORBIDDEN);

        // Admin creates the role.
        let (status, _) = send(&state, role_req(&admin)?).await?;
        assert_eq!(status, StatusCode::CREATED);

        // Duplicate create is rejected.
        let (status, _) = send(&state, role_req(&admin)?).await?;
        assert_eq!(status, StatusCode::CONFLICT);

        // It appears in the list with the allow rule intact.
        let (status, body) = send(&state, list_req(&admin)?).await?;
        assert_eq!(status, StatusCode::OK);
        let roles: Vec<pw_rbac::Role> = serde_json::from_slice(&body)?;
        let echo = required(
            roles.iter().find(|r| r.name == "echo-access"),
            "created role",
        )?;
        assert_eq!(echo.allow[0].resources, vec![pw_rbac::ResourceKind::App]);
        assert_eq!(echo.allow[0].actions, vec![pw_rbac::Action::Read]);

        // Delete it; deleting again is a 404 (the store reports NotFound).
        let (status, _) = send(&state, del_req(&admin, "echo-access")?).await?;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let (status, _) = send(&state, del_req(&admin, "echo-access")?).await?;
        assert_eq!(status, StatusCode::NOT_FOUND);

        Ok(())
    }

    use axum::http::StatusCode;

    /// With RBAC app enforcement on, a role created through the shared store flips the app-access
    /// decision live — no restart (specs/admin-console-completion R11).
    async fn build_with_app_rbac() -> TestResult<(
        Arc<AuthState>,
        Arc<CertAuthority>,
        Arc<pw_rbac::BackendRoleStore>,
    )> {
        let backend = MemoryBackend::new();
        let ca = Arc::new(CertAuthority::new(
            "test",
            Encryptor::from_master(b"unit-key")?,
        )?);
        let store = pw_rbac::BackendRoleStore::new(backend.clone(), vec![]).await?;
        let (jwt_priv, jwt_pubs) = ca.jwt_signing_material()?;
        let web_sessions = Arc::new(pw_websession::Manager::new(
            backend.clone(),
            jwt_priv.as_bytes(),
            &to_byte_vecs(&jwt_pubs),
            "test",
        )?);
        let state = Arc::new(AuthState {
            ca: ca.clone(),
            trust: Arc::new(pw_federation::TrustStore::new(backend.clone())),
            fed_tokens: Arc::new(pw_federation::FederationTokens::new(backend.clone())),
            persistent_ca: true,
            proxy_public_addr: "proxy:443".into(),
            proxy_sni: "proxy".into(),
            kube_public_addr: None,
            k8s_join: None,
            validator: Arc::new(TokenValidator::new(vec![], backend.clone())),
            rate: Arc::new(RateLimiter::new(0, Duration::from_secs(60))),
            locks: Arc::new(BackendLockStore::new(backend.clone())),
            registry: Arc::new(BackendRegistry::new(backend.clone())),
            webauthn: Arc::new(pw_webauthn::BackendManager::new(
                backend.clone(),
                "cluster.example.com",
            )),
            scim_token: Some("scim-test-token".into()),
            backend,
            audit: Arc::new(pw_audit::BufferLog::new(256)),
            web_sessions,
            group_role_bindings: Default::default(),
            cluster: "test".into(),
            caps: TtlCaps::default(),
            join_cert_ttl: Duration::from_secs(12 * 3600),
            pathways: None,
            checker: store.checker(),
            roles: store.clone(),
            enforce_app_rbac: true,
        });
        Ok((state, ca, store))
    }

    #[tokio::test]
    async fn app_access_reflects_store_role_edits_live() -> TestResult {
        use pw_rbac::{Action, LabelSelector, ResourceKind, Role, RoleStore, Rule};
        let (state, ca, store) = build_with_app_rbac().await?;
        let auth = verified_cert(&ca, "alice", vec!["appuser".to_string()], false, None).await?;
        let body = serde_json::json!({ "app_name": "grafana" });
        let req = || -> TestResult<_> {
            Ok(http::Request::builder()
                .method("POST")
                .uri("/auth/v1/issue/tls/app")
                .header("content-type", "application/json")
                .header("x-pathward-verified-cert", auth.clone())
                .body(axum::body::Body::from(serde_json::to_vec(&body)?))?)
        };

        // No allow rule for `appuser` → app access denied.
        let (status, _) = send(&state, req()?).await?;
        assert_eq!(status, StatusCode::FORBIDDEN);

        // Grant App access to `appuser` through the shared store...
        store
            .put(Role {
                name: "appuser".into(),
                allow: vec![Rule {
                    resources: vec![ResourceKind::App],
                    actions: vec![Action::Read],
                    labels: LabelSelector::default(),
                }],
                deny: Vec::new(),
                session_ttl: None,
                require_mfa: false,
            })
            .await?;

        // ...and the next issuance is authorized, with no restart.
        let (status, _) = send(&state, req()?).await?;
        assert_eq!(status, StatusCode::OK);

        // Revoking the role denies again, live.
        store.delete("appuser").await?;
        let (status, _) = send(&state, req()?).await?;
        assert_eq!(status, StatusCode::FORBIDDEN);

        Ok(())
    }

    #[tokio::test]
    async fn join_with_valid_token_returns_cert_and_roles() -> TestResult {
        let (state, _ca) = build()?;
        let (status, body) = send(
            &state,
            post(
                "/auth/v1/join",
                serde_json::json!({"token": "nodetok", "node_name": "n1"}),
            )?,
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        let resp: JoinResp = serde_json::from_slice(&body)?;
        assert_eq!(resp.roles, vec!["node"]);
        assert!(resp.cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(!resp.ca_cert_pem.is_empty());
        assert_eq!(resp.token_hash.len(), 64);

        Ok(())
    }

    // --- Kubernetes delegated join (specs/kubernetes-serviceaccount-join) --------------------------

    const K8S_KID: &str = "auth-test-k8s-key";

    /// Build a Kubernetes join token bound to `subjects` plus an ES256 signer for its JWKS key.
    fn k8s_token_and_signer(
        subjects: &[&str],
        roles: &[&str],
    ) -> TestResult<(Arc<pw_join::K8sJoinToken>, String)> {
        use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|_| std::io::Error::other("failed to generate Kubernetes test key"))?;
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
            .map_err(|_| std::io::Error::other("failed to parse Kubernetes test key"))?;
        let sec1 = key.public_key().as_ref();
        let b64url = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
        let jwk = serde_json::json!({
            "kty": "EC", "crv": "P-256", "x": b64url(&sec1[1..33]), "y": b64url(&sec1[33..65]),
            "use": "sig", "alg": "ES256", "kid": K8S_KID,
        });
        let jwks = serde_json::from_value(serde_json::json!({ "keys": [jwk] }))?;
        let private_pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            base64::engine::general_purpose::STANDARD.encode(pkcs8.as_ref())
        );
        let token = pw_join::K8sJoinToken::new(
            "https://kubernetes.default.svc",
            vec!["pathwarden".into()],
            jwks,
            subjects.iter().map(|s| s.to_string()).collect(),
            roles.iter().map(|s| s.to_string()).collect(),
        );
        Ok((Arc::new(token), private_pem))
    }

    fn sign_sa_jwt(private_pem: &str, sub: &str) -> TestResult<String> {
        let exp = (SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)?
            .as_secs()
            + 3600) as i64;
        let claims = serde_json::json!({
            "iss": "https://kubernetes.default.svc",
            "aud": ["pathwarden"],
            "exp": exp,
            "sub": sub,
        });
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
        header.kid = Some(K8S_KID.to_string());
        let key = jsonwebtoken::EncodingKey::from_ec_pem(private_pem.as_bytes())?;
        Ok(jsonwebtoken::encode(&header, &claims, &key)?)
    }

    async fn audit_events(
        state: &Arc<AuthState>,
        ca: &Arc<CertAuthority>,
        kind: &str,
    ) -> TestResult<Vec<pw_audit::AuditEvent>> {
        let admin = verified_cert(ca, "root", vec!["admin".into()], false, None).await?;
        let req = http::Request::builder()
            .uri(format!("/auth/v1/audit?kind={kind}"))
            .header("x-pathward-verified-cert", &admin)
            .body(axum::body::Body::empty())?;
        let (status, body) = send(state, req).await?;
        assert_eq!(status, StatusCode::OK);
        Ok(serde_json::from_slice(&body)?)
    }

    #[tokio::test]
    async fn k8s_join_with_valid_jwt_grants_roles_and_audits() -> TestResult {
        let (k8s, signer) = k8s_token_and_signer(&["pathwarden:agent"], &["node", "app"])?;
        let (state, ca) = build_state_webauthn(true, None, Some(k8s))?;
        let jwt = sign_sa_jwt(&signer, "system:serviceaccount:pathwarden:agent")?;
        let (status, body) = send(
            &state,
            post(
                "/auth/v1/join",
                serde_json::json!({"token": jwt, "method": "kubernetes", "node_name": "agent-1"}),
            )?,
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        let resp: JoinResp = serde_json::from_slice(&body)?;
        assert_eq!(resp.roles, vec!["node", "app"]);
        assert!(resp.cert_pem.contains("BEGIN CERTIFICATE"));

        // A delegated-join audit event records the method and the verified subject (REQ-164).
        let events = audit_events(&state, &ca, "join.delegated").await?;
        let ev = required(
            events.iter().find(|event| event.kind == "join.delegated"),
            "delegated-join audit event",
        )?;
        assert_eq!(
            ev.fields.get("method").map(String::as_str),
            Some("kubernetes")
        );
        assert_eq!(
            ev.fields.get("subject").map(String::as_str),
            Some("pathwarden:agent")
        );

        Ok(())
    }

    #[tokio::test]
    async fn k8s_join_denied_when_method_not_configured() -> TestResult {
        // The default fixture configures no Kubernetes join token.
        let (state, _ca) = build()?;
        let (status, _) = send(
            &state,
            post(
                "/auth/v1/join",
                serde_json::json!({"token": "irrelevant", "method": "kubernetes"}),
            )?,
        )
        .await?;
        assert_eq!(status, StatusCode::FORBIDDEN);

        Ok(())
    }

    #[tokio::test]
    async fn k8s_join_bad_jwt_denied_and_audit_omits_jwt() -> TestResult {
        let (k8s, _signer) = k8s_token_and_signer(&["pathwarden:agent"], &["node"])?;
        let (state, ca) = build_state_webauthn(true, None, Some(k8s))?;
        let garbage = "not.a.valid.jwt";
        let (status, _) = send(
            &state,
            post(
                "/auth/v1/join",
                serde_json::json!({"token": garbage, "method": "kubernetes"}),
            )?,
        )
        .await?;
        assert_eq!(status, StatusCode::FORBIDDEN);
        // The failure is audited with a fixed reason token and never the presented JWT (REQ-165).
        let events = audit_events(&state, &ca, "bot.join.failure").await?;
        let ev = required(
            events.iter().find(|event| event.kind == "bot.join.failure"),
            "join-failure audit event",
        )?;
        let reason = ev.fields.get("reason").cloned().unwrap_or_default();
        assert!(reason.contains("k8s_jwt_invalid"), "reason was {reason:?}");
        assert!(!reason.contains(garbage), "reason must not echo the JWT");

        Ok(())
    }

    #[tokio::test]
    async fn join_without_method_uses_secret_path_even_when_k8s_configured() -> TestResult {
        // Configuring the Kubernetes method must not disturb the secret-token path (REQ-161).
        let (k8s, _signer) = k8s_token_and_signer(&["pathwarden:agent"], &["node"])?;
        let (state, _ca) = build_state_webauthn(true, None, Some(k8s))?;
        let (status, body) = send(
            &state,
            post(
                "/auth/v1/join",
                serde_json::json!({"token": "nodetok", "node_name": "n1"}),
            )?,
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        let resp: JoinResp = serde_json::from_slice(&body)?;
        assert_eq!(resp.roles, vec!["node"]);

        Ok(())
    }

    #[tokio::test]
    async fn join_writes_bot_record_with_permitted_roles() -> TestResult {
        let (state, _ca) = build()?;
        let (status, _body) = send(
            &state,
            post(
                "/auth/v1/join",
                serde_json::json!({"token": "bottok", "bot_name": "ci-bot"}),
            )?,
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        let item = state.backend.get("/bots/ci-bot").await?;
        let record: BotRecord = serde_json::from_slice(&item.value)?;
        assert_eq!(record.permitted_roles, vec!["viewer"]);

        Ok(())
    }

    #[tokio::test]
    async fn join_creates_bot_instance_at_generation_one() -> TestResult {
        let (state, _ca) = build()?;
        let (status, body) = send(
            &state,
            post(
                "/auth/v1/join",
                serde_json::json!({"token": "bottok", "bot_name": "ci-bot"}),
            )?,
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        let resp: JoinResp = serde_json::from_slice(&body)?;
        // The join cert carries a bot-instance id and generation 1 (Req 1.2).
        let id = parse_cert_der(&pw_ca::pem_to_der(&resp.cert_pem)?)?;
        assert_eq!(id.generation, Some(1));
        let instance = required(id.bot_instance.clone(), "bot instance in join certificate")?;
        // The backing instance record exists at generation 1.
        let item = state
            .backend
            .get(&crate::bot_instance_key("ci-bot", &instance))
            .await?;
        let rec: BotInstance = serde_json::from_slice(&item.value)?;
        assert_eq!(rec.generation, 1);
        assert_eq!(rec.bot_name, "ci-bot");

        Ok(())
    }

    /// Join a bot and return its freshly-issued cert as base64(DER), as the proxy injects it.
    async fn join_bot_cert(state: &Arc<AuthState>) -> TestResult<String> {
        let (status, body) = send(
            state,
            post(
                "/auth/v1/join",
                serde_json::json!({"token": "bottok", "bot_name": "ci-bot"}),
            )?,
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        let resp: JoinResp = serde_json::from_slice(&body)?;
        Ok(base64::engine::general_purpose::STANDARD.encode(pw_ca::pem_to_der(&resp.cert_pem)?))
    }

    /// A renewal request (`issue/tls` with `renew:true`) presenting `cert_b64` as the verified cert.
    fn renew_req(cert_b64: &str) -> TestResult<http::Request<axum::body::Body>> {
        Ok(http::Request::builder()
            .method("POST")
            .uri("/auth/v1/issue/tls")
            .header("x-pathward-verified-cert", cert_b64)
            .header("content-type", "application/json")
            .body(axum::body::Body::from(serde_json::to_vec(
                &serde_json::json!({"renew": true}),
            )?))?)
    }

    #[tokio::test]
    async fn renew_advances_generation() -> TestResult {
        let (state, _ca) = build()?;
        let cert_gen1 = join_bot_cert(&state).await?;
        let (status, body) = send(&state, renew_req(&cert_gen1)?).await?;
        assert_eq!(status, StatusCode::OK);
        let resp: CertResp = serde_json::from_slice(&body)?;
        let renewed = parse_cert_der(&pw_ca::pem_to_der(&resp.cert_pem)?)?;
        assert_eq!(
            renewed.generation,
            Some(2),
            "renewal advances the generation 1 -> 2"
        );

        Ok(())
    }

    #[tokio::test]
    async fn cloned_cert_renewed_twice_locks_bot_and_audits_theft() -> TestResult {
        let (state, _ca) = build()?;
        let cert_gen1 = join_bot_cert(&state).await?;
        // Legit renewal advances the stored generation to 2.
        assert_eq!(
            send(&state, renew_req(&cert_gen1)?).await?.0,
            StatusCode::OK
        );
        // A clone renews with the same gen-1 cert -> mismatch -> bot locked + denied (Req 1.3, 1.5).
        assert_eq!(
            send(&state, renew_req(&cert_gen1)?).await?.0,
            StatusCode::FORBIDDEN
        );
        // The lock now denies all subsequent access for the bot (top-of-issue locks.check).
        assert_eq!(
            send(&state, renew_req(&cert_gen1)?).await?.0,
            StatusCode::FORBIDDEN
        );
        // The suspected theft was durably audited (Req 1.5).
        let ev = state
            .audit
            .search(Some("credential.theft".into()), 0)
            .await?;
        assert!(!ev.is_empty(), "a CREDENTIAL_THEFT event was recorded");

        Ok(())
    }

    #[tokio::test]
    async fn concurrent_renews_of_same_generation_only_one_succeeds() -> TestResult {
        let (state, _ca) = build()?;
        let cert_gen1 = join_bot_cert(&state).await?;
        let (s1, c1) = (state.clone(), cert_gen1.clone());
        let (s2, c2) = (state.clone(), cert_gen1.clone());
        let (r1, r2) = tokio::join!(
            async move { send(&s1, renew_req(&c1)?).await.map(|result| result.0) },
            async move { send(&s2, renew_req(&c2)?).await.map(|result| result.0) },
        );
        let statuses = [r1?, r2?];
        let ok = statuses
            .iter()
            .filter(|status| **status == StatusCode::OK)
            .count();
        assert_eq!(
            ok, 1,
            "exactly one concurrent renewal of one generation succeeds (CAS)"
        );

        Ok(())
    }

    #[tokio::test]
    async fn renewable_cert_without_instance_is_denied() -> TestResult {
        let (state, ca) = build()?;
        // A renewable cert with no bot-instance binding (legacy) cannot renew: fail closed (Req 1.6).
        let cert = verified_cert(
            &ca,
            "legacy-bot",
            vec!["bot".into()],
            true,
            Some("legacy-bot".into()),
        )
        .await?;
        let (status, _) = send(&state, renew_req(&cert)?).await?;
        assert_eq!(status, StatusCode::FORBIDDEN);

        Ok(())
    }

    #[tokio::test]
    async fn join_with_bad_token_is_denied() -> TestResult {
        let (state, _ca) = build()?;
        let (status, _) = send(
            &state,
            post("/auth/v1/join", serde_json::json!({"token": "wrong"}))?,
        )
        .await?;
        assert_eq!(status, StatusCode::FORBIDDEN);

        Ok(())
    }

    #[tokio::test]
    async fn ca_certs_returns_active_certs() -> TestResult {
        let (state, _ca) = build()?;
        let req = http::Request::builder()
            .uri("/auth/v1/ca/certs")
            .body(axum::body::Body::empty())?;
        let (status, body) = send(&state, req).await?;
        assert_eq!(status, StatusCode::OK);
        let resp: CaCertsResp = serde_json::from_slice(&body)?;
        assert_eq!(resp.certs.len(), 1);

        Ok(())
    }

    #[tokio::test]
    async fn issue_tls_without_cert_is_unauthorized() -> TestResult {
        let (state, _ca) = build()?;
        let (status, _) = send(&state, post("/auth/v1/issue/tls", serde_json::json!({}))?).await?;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        Ok(())
    }

    #[tokio::test]
    async fn renew_requires_renewable_cert() -> TestResult {
        let (state, ca) = build()?;
        // Renewable, bot-instance-bound cert -> renew succeeds (a renewable cert must be instance-bound
        // for the generation counter, teleport-parity-hardening Req 1.2).
        let auth = join_bot_cert(&state).await?;
        let req = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/issue/tls")
            .header("content-type", "application/json")
            .header("x-pathward-verified-cert", &auth)
            .body(axum::body::Body::from("{\"renew\":true}"))?;
        let (status, _) = send(&state, req).await?;
        assert_eq!(status, StatusCode::OK);

        // Non-renewable cert -> renew rejected.
        let auth2 = verified_cert(&ca, "alice", vec!["viewer".into()], false, None).await?;
        let req2 = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/issue/tls")
            .header("content-type", "application/json")
            .header("x-pathward-verified-cert", &auth2)
            .body(axum::body::Body::from("{\"renew\":true}"))?;
        let (status2, _) = send(&state, req2).await?;
        assert_eq!(status2, StatusCode::FORBIDDEN);

        Ok(())
    }

    #[tokio::test]
    async fn locked_user_is_denied_issuance() -> TestResult {
        let (state, ca) = build()?;
        state.locks.create(Lock::new("alice", "incident")).await?;
        let auth = verified_cert(&ca, "alice", vec!["viewer".into()], true, None).await?;
        let req = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/issue/tls")
            .header("content-type", "application/json")
            .header("x-pathward-verified-cert", &auth)
            .body(axum::body::Body::from("{}"))?;
        let (status, _) = send(&state, req).await?;
        assert_eq!(status, StatusCode::FORBIDDEN);

        Ok(())
    }

    #[tokio::test]
    async fn ttl_is_capped_silently() -> TestResult {
        let (state, ca) = build()?;
        // Non-renewable cert: TTL capping applies to all issuance and avoids the generation path.
        let auth = verified_cert(&ca, "alice", vec!["viewer".into()], false, None).await?;
        // Request 1000h; cap is 12h. Response is 200 (cap is silent), cert respects the cap.
        let req = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/issue/tls")
            .header("content-type", "application/json")
            .header("x-pathward-verified-cert", &auth)
            .body(axum::body::Body::from(serde_json::to_vec(
                &serde_json::json!({"ttl_secs": 1000 * 3600}),
            )?))?;
        let (status, body) = send(&state, req).await?;
        assert_eq!(status, StatusCode::OK);
        let resp: CertResp = serde_json::from_slice(&body)?;
        let parsed = parse_cert_der(&pw_ca::pem_to_der(&resp.cert_pem)?)?;
        let max = SystemTime::now() + Duration::from_secs(13 * 3600);
        assert!(parsed.not_after <= max, "TTL must be capped to ~12h");

        Ok(())
    }

    // --- per-session MFA + per-role session TTL (specs/per-session-mfa-and-ttl) ------------------

    /// A WebAuthn manager stub whose `verify` always succeeds — isolates step-up issuance wiring from
    /// real WebAuthn crypto (verified in pw-webauthn).
    struct AlwaysOkWebauthn;
    #[async_trait::async_trait]
    impl pw_webauthn::Manager for AlwaysOkWebauthn {
        async fn store_credential(
            &self,
            _u: &str,
            _c: pw_webauthn::Credential,
        ) -> pw_errs::Result<()> {
            Ok(())
        }
        async fn list_credentials(
            &self,
            _u: &str,
        ) -> pw_errs::Result<Vec<pw_webauthn::Credential>> {
            Ok(Vec::new())
        }
        async fn credential_ids(&self, _u: &str) -> pw_errs::Result<Vec<pw_webauthn::CredId>> {
            Ok(Vec::new())
        }
        async fn delete_credential(&self, _u: &str, _id: &str) -> pw_errs::Result<()> {
            Ok(())
        }
        async fn has_credentials(&self, _u: &str) -> pw_errs::Result<bool> {
            Ok(true)
        }
        async fn new_challenge(&self, _u: &str) -> pw_errs::Result<pw_webauthn::Challenge> {
            Err(pw_errs::Error::internal("unused in test"))
        }
        async fn verify(
            &self,
            _u: &str,
            _c: &str,
            _r: pw_webauthn::AssertionResponse,
        ) -> pw_errs::Result<()> {
            Ok(())
        }
    }

    fn dummy_assertion() -> serde_json::Value {
        serde_json::json!({
            "credential_id": "cred-1",
            "authenticator_data": [],
            "client_data_json": [],
            "signature": []
        })
    }

    #[tokio::test]
    async fn role_create_rejects_zero_session_ttl() -> TestResult {
        // REQ-126: a zero session_ttl is rejected at the create door.
        let (state, ca) = build()?;
        let admin = verified_cert(&ca, "root", vec!["admin".into()], false, None).await?;
        let req = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/roles")
            .header("x-pathward-verified-cert", &admin)
            .header("content-type", "application/json")
            .body(axum::body::Body::from(serde_json::to_vec(
                &serde_json::json!({"name": "z", "session_ttl": 0}),
            )?))?;
        assert_eq!(send(&state, req).await?.0, StatusCode::BAD_REQUEST);

        Ok(())
    }

    #[tokio::test]
    async fn per_role_session_ttl_clamps_issued_cert() -> TestResult {
        // REQ-127/130: a role's short session_ttl bounds the issued cert well under the 12h global cap.
        let (state, ca) = build()?;
        state
            .roles
            .put(pw_rbac::Role {
                name: "shortsess".into(),
                allow: Vec::new(),
                deny: Vec::new(),
                session_ttl: Some(300),
                require_mfa: false,
            })
            .await?;
        let auth = verified_cert(&ca, "alice", vec!["shortsess".into()], false, None).await?;
        let req = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/issue/tls")
            .header("x-pathward-verified-cert", &auth)
            .header("content-type", "application/json")
            .body(axum::body::Body::from(serde_json::to_vec(
                &serde_json::json!({"ttl_secs": 1000 * 3600}),
            )?))?;
        let (status, body) = send(&state, req).await?;
        assert_eq!(status, StatusCode::OK);
        let resp: CertResp = serde_json::from_slice(&body)?;
        let parsed = parse_cert_der(&pw_ca::pem_to_der(&resp.cert_pem)?)?;
        // 300s role cap applied, not the 12h global (distinguishes the two unambiguously).
        assert!(parsed.not_after <= SystemTime::now() + Duration::from_secs(600));
        assert!(parsed.not_after > SystemTime::now() + Duration::from_secs(120));
        // And the ordinary path carries no MFA claim (REQ-137).
        assert!(!parsed.identity.mfa_verified);

        Ok(())
    }

    #[tokio::test]
    async fn mfa_step_up_issues_cert_with_claim_and_audits() -> TestResult {
        // REQ-133/146: a valid step-up issues a cert carrying the MFAVerified claim and audits it.
        let (state, ca) = build_state_webauthn(true, Some(Arc::new(AlwaysOkWebauthn)), None)?;
        let auth = verified_cert(&ca, "alice", vec!["viewer".into()], false, None).await?;
        let req = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/issue/mfa")
            .header("x-pathward-verified-cert", &auth)
            .header("content-type", "application/json")
            .body(axum::body::Body::from(serde_json::to_vec(
                &serde_json::json!({
                    "challenge_id": "ch-1",
                    "response": dummy_assertion(),
                    "ttl_secs": 600
                }),
            )?))?;
        let (status, body) = send(&state, req).await?;
        assert_eq!(status, StatusCode::OK);
        let resp: CertResp = serde_json::from_slice(&body)?;
        let parsed = parse_cert_der(&pw_ca::pem_to_der(&resp.cert_pem)?)?;
        assert!(
            parsed.identity.mfa_verified,
            "step-up cert must carry the MFAVerified claim"
        );
        let events = state.audit.search(Some("mfa.verified".into()), 0).await?;
        assert_eq!(events.len(), 1, "one mfa.verified audit event");
        assert_eq!(
            events[0].fields.get("user").map(String::as_str),
            Some("alice")
        );

        Ok(())
    }

    #[tokio::test]
    async fn mfa_step_up_denied_on_bad_assertion() -> TestResult {
        // REQ-134/148: a failed assertion denies issuance (no MFA cert) and audits an auth.failure.
        let (state, ca) = build()?; // real BackendManager: an unknown challenge fails verification.
        let auth = verified_cert(&ca, "alice", vec!["viewer".into()], false, None).await?;
        let req = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/issue/mfa")
            .header("x-pathward-verified-cert", &auth)
            .header("content-type", "application/json")
            .body(axum::body::Body::from(serde_json::to_vec(
                &serde_json::json!({
                    "challenge_id": "does-not-exist",
                    "response": dummy_assertion()
                }),
            )?))?;
        let (status, _) = send(&state, req).await?;
        assert_ne!(status, StatusCode::OK, "verification must fail");
        let failures = state.audit.search(Some("auth.failure".into()), 0).await?;
        assert!(
            failures
                .iter()
                .any(|e| e.fields.get("reason").map(String::as_str) == Some("mfa_step_up_failed")),
            "an mfa_step_up_failed auth.failure must be recorded"
        );

        Ok(())
    }

    #[tokio::test]
    async fn issue_jwt_app_returns_token() -> TestResult {
        let (state, ca) = build()?;
        let auth = verified_cert(&ca, "alice", vec!["app".into()], false, None).await?;
        let req = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/issue/jwt/app")
            .header("content-type", "application/json")
            .header("x-pathward-verified-cert", &auth)
            .body(axum::body::Body::from(serde_json::to_vec(
                &serde_json::json!({"app_name": "grafana"}),
            )?))?;
        let (status, body) = send(&state, req).await?;
        assert_eq!(status, StatusCode::OK);
        let resp: JwtResp = serde_json::from_slice(&body)?;
        assert!(!resp.token.is_empty());
        assert!(resp.expires_at > 0);

        Ok(())
    }

    #[tokio::test]
    async fn impersonate_issues_nonrenewable_cert_for_permitted_roles() -> TestResult {
        let (state, ca) = build()?;
        // Seed the bot record (permitted: viewer) via a bot join.
        send(
            &state,
            post(
                "/auth/v1/join",
                serde_json::json!({"token": "bottok", "bot_name": "ci-bot"}),
            )?,
        )
        .await?;
        let auth = verified_cert(
            &ca,
            "ci-bot",
            vec!["bot".into()],
            true,
            Some("ci-bot".into()),
        )
        .await?;
        let req = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/issue/tls/impersonate")
            .header("content-type", "application/json")
            .header("x-pathward-verified-cert", &auth)
            .body(axum::body::Body::from(serde_json::to_vec(
                &serde_json::json!({"roles": ["viewer"]}),
            )?))?;
        let (status, body) = send(&state, req).await?;
        assert_eq!(status, StatusCode::OK);
        let resp: CertResp = serde_json::from_slice(&body)?;
        let parsed = pw_identity::parse_cert_der(&pw_ca::pem_to_der(&resp.cert_pem)?)?;
        assert_eq!(parsed.identity.roles, vec!["viewer"]);
        assert!(!parsed.renewable, "impersonated cert must be non-renewable");
        assert_eq!(parsed.bot_name, None, "must not carry bot_name");

        Ok(())
    }

    #[tokio::test]
    async fn impersonate_rejects_non_bot_cert() -> TestResult {
        let (state, ca) = build()?;
        let auth = verified_cert(&ca, "alice", vec!["viewer".into()], false, None).await?;
        let req = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/issue/tls/impersonate")
            .header("content-type", "application/json")
            .header("x-pathward-verified-cert", &auth)
            .body(axum::body::Body::from(serde_json::to_vec(
                &serde_json::json!({"roles": ["viewer"]}),
            )?))?;
        let (status, _) = send(&state, req).await?;
        assert_eq!(status, StatusCode::FORBIDDEN);

        Ok(())
    }

    #[tokio::test]
    async fn impersonate_rejects_roles_outside_permitted_set() -> TestResult {
        let (state, ca) = build()?;
        send(
            &state,
            post(
                "/auth/v1/join",
                serde_json::json!({"token": "bottok", "bot_name": "ci-bot"}),
            )?,
        )
        .await?;
        let auth = verified_cert(
            &ca,
            "ci-bot",
            vec!["bot".into()],
            true,
            Some("ci-bot".into()),
        )
        .await?;
        let req = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/issue/tls/impersonate")
            .header("content-type", "application/json")
            .header("x-pathward-verified-cert", &auth)
            .body(axum::body::Body::from(serde_json::to_vec(
                &serde_json::json!({"roles": ["admin"]}),
            )?))?;
        let (status, _) = send(&state, req).await?;
        assert_eq!(status, StatusCode::FORBIDDEN);

        Ok(())
    }

    #[tokio::test]
    async fn pathways_routes_404_when_disabled() -> TestResult {
        let (state, ca) = build()?;
        let auth = verified_cert(&ca, "alice", vec!["pathway-user".into()], false, None).await?;
        let req = http::Request::builder()
            .method("GET")
            .uri("/auth/v1/pathways")
            .header("x-pathward-verified-cert", &auth)
            .body(axum::body::Body::empty())?;
        let (status, _) = send(&state, req).await?;
        assert_eq!(status, StatusCode::NOT_FOUND);

        Ok(())
    }

    #[tokio::test]
    async fn pathways_create_get_list_delete_roundtrip() -> TestResult {
        let (state, ca) = build_with_pathways()?;
        let auth = verified_cert(&ca, "alice", vec!["pathway-user".into()], false, None).await?;
        let body = serde_json::json!({
            "spec": {
                "backend": "mock",
                "image": {"kernel_rootfs": {"kernel": "k", "rootfs": "r"}},
                "vcpus": 1, "mem_mib": 256, "disk_mib": 512,
                "network": "in_memory",
                "egress": {"mode": "unrestricted", "allowed": []},
                "ttl_secs": 600
            },
            "roles": []
        });
        let create = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/pathways")
            .header("content-type", "application/json")
            .header("x-pathward-verified-cert", &auth)
            .body(axum::body::Body::from(serde_json::to_vec(&body)?))?;
        let (status, bytes) = send(&state, create).await?;
        assert_eq!(
            status,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&bytes)
        );
        let created: pw_pathways_svc::Pathway = serde_json::from_slice(&bytes)?;
        assert_eq!(created.owner, "alice");

        // GET the pathway.
        let get = http::Request::builder()
            .method("GET")
            .uri(format!("/auth/v1/pathways/{}", created.id))
            .header("x-pathward-verified-cert", &auth)
            .body(axum::body::Body::empty())?;
        let (status, _) = send(&state, get).await?;
        assert_eq!(status, StatusCode::OK);

        // Non-owner GET is a generic denial (403), no existence disclosure (Requirement 1.6).
        let bob = verified_cert(&ca, "bob", vec!["pathway-user".into()], false, None).await?;
        let get_bob = http::Request::builder()
            .method("GET")
            .uri(format!("/auth/v1/pathways/{}", created.id))
            .header("x-pathward-verified-cert", &bob)
            .body(axum::body::Body::empty())?;
        let (status, _) = send(&state, get_bob).await?;
        assert_eq!(status, StatusCode::FORBIDDEN);

        // DELETE removes it.
        let del = http::Request::builder()
            .method("DELETE")
            .uri(format!("/auth/v1/pathways/{}", created.id))
            .header("x-pathward-verified-cert", &auth)
            .body(axum::body::Body::empty())?;
        let (status, _) = send(&state, del).await?;
        assert_eq!(status, StatusCode::OK);

        Ok(())
    }

    #[tokio::test]
    async fn delegated_issues_owner_scoped_nonrenewable_cert() -> TestResult {
        let (state, ca) = build()?;
        let orch = verified_cert(
            &ca,
            "orchestrator",
            vec!["pathways-orchestrator".into()],
            false,
            None,
        )
        .await?;
        let req = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/issue/tls/delegated")
            .header("content-type", "application/json")
            .header("x-pathward-verified-cert", &orch)
            .body(axum::body::Body::from(serde_json::to_vec(
                &serde_json::json!({
                    "owner": "alice",
                    "roles": ["viewer"],
                    "pathway_id": "pw-123"
                }),
            )?))?;
        let (status, body) = send(&state, req).await?;
        assert_eq!(status, StatusCode::OK);
        let resp: CertResp = serde_json::from_slice(&body)?;
        let parsed = pw_identity::parse_cert_der(&pw_ca::pem_to_der(&resp.cert_pem)?)?;
        // Attributed to the owner, scoped to exactly the requested roles.
        assert_eq!(parsed.identity.username, "alice");
        assert_eq!(parsed.identity.roles, vec!["viewer"]);
        // Non-renewable, no bot_name — cannot recurse into impersonation.
        assert!(!parsed.renewable, "delegated cert must be non-renewable");
        assert_eq!(parsed.bot_name, None, "must not carry bot_name");
        // Bound to the Pathway via route_to_app.
        let route = required(
            parsed.route_to_app,
            "pathway route in delegated certificate",
        )?;
        assert_eq!(route.name, "pathway/pw-123");

        Ok(())
    }

    #[tokio::test]
    async fn delegated_rejects_non_orchestrator_caller() -> TestResult {
        let (state, ca) = build()?;
        // An admin is privileged for locks/CA but NOT for delegation.
        let admin = verified_cert(&ca, "root", vec!["admin".into()], false, None).await?;
        let req = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/issue/tls/delegated")
            .header("content-type", "application/json")
            .header("x-pathward-verified-cert", &admin)
            .body(axum::body::Body::from(serde_json::to_vec(
                &serde_json::json!({
                    "owner": "alice", "roles": ["viewer"], "pathway_id": "pw-1"
                }),
            )?))?;
        let (status, _) = send(&state, req).await?;
        assert_eq!(status, StatusCode::FORBIDDEN);

        Ok(())
    }

    #[tokio::test]
    async fn delegated_refuses_privileged_roles() -> TestResult {
        let (state, ca) = build()?;
        let orch = verified_cert(
            &ca,
            "orchestrator",
            vec!["pathways-orchestrator".into()],
            false,
            None,
        )
        .await?;
        let req = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/issue/tls/delegated")
            .header("content-type", "application/json")
            .header("x-pathward-verified-cert", &orch)
            .body(axum::body::Body::from(serde_json::to_vec(
                &serde_json::json!({
                    "owner": "alice", "roles": ["admin"], "pathway_id": "pw-1"
                }),
            )?))?;
        let (status, _) = send(&state, req).await?;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "admin must not be delegatable"
        );

        Ok(())
    }

    #[tokio::test]
    async fn delegated_refuses_locked_owner() -> TestResult {
        let (state, ca) = build()?;
        state
            .locks
            .create(Lock {
                target: "alice".into(),
                reason: "test".into(),
                expires_at: None,
            })
            .await?;
        let orch = verified_cert(
            &ca,
            "orchestrator",
            vec!["pathways-orchestrator".into()],
            false,
            None,
        )
        .await?;
        let req = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/issue/tls/delegated")
            .header("content-type", "application/json")
            .header("x-pathward-verified-cert", &orch)
            .body(axum::body::Body::from(serde_json::to_vec(
                &serde_json::json!({
                    "owner": "alice", "roles": ["viewer"], "pathway_id": "pw-1"
                }),
            )?))?;
        let (status, _) = send(&state, req).await?;
        assert_eq!(status, StatusCode::FORBIDDEN);

        Ok(())
    }

    #[tokio::test]
    async fn issue_app_requires_impersonated_cert_and_embeds_route() -> TestResult {
        let (state, ca) = build()?;
        // Impersonated cert: non-bot, non-renewable.
        let auth = verified_cert(&ca, "ci-bot", vec!["viewer".into()], false, None).await?;
        let req = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/issue/tls/app")
            .header("content-type", "application/json")
            .header("x-pathward-verified-cert", &auth)
            .body(axum::body::Body::from(serde_json::to_vec(
                &serde_json::json!({"app_name": "grafana"}),
            )?))?;
        let (status, body) = send(&state, req).await?;
        assert_eq!(status, StatusCode::OK);
        let resp: CertResp = serde_json::from_slice(&body)?;
        let parsed = pw_identity::parse_cert_der(&pw_ca::pem_to_der(&resp.cert_pem)?)?;
        let route = required(parsed.route_to_app, "route in application certificate")?;
        assert_eq!(route.name, "grafana");

        Ok(())
    }

    #[tokio::test]
    async fn issue_app_rejects_bot_cert() -> TestResult {
        let (state, ca) = build()?;
        // A renewable bot cert must NOT be usable for app access directly.
        let auth = verified_cert(
            &ca,
            "ci-bot",
            vec!["bot".into()],
            true,
            Some("ci-bot".into()),
        )
        .await?;
        let req = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/issue/tls/app")
            .header("content-type", "application/json")
            .header("x-pathward-verified-cert", &auth)
            .body(axum::body::Body::from(serde_json::to_vec(
                &serde_json::json!({"app_name": "grafana"}),
            )?))?;
        let (status, _) = send(&state, req).await?;
        assert_eq!(status, StatusCode::FORBIDDEN);

        Ok(())
    }

    #[tokio::test]
    async fn webauthn_store_challenge_and_query() -> TestResult {
        let (state, ca) = build()?;
        let admin = verified_cert(&ca, "root", vec!["admin".into()], false, None).await?;
        // Admin stores a credential for alice.
        let store = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/webauthn/credentials")
            .header("content-type", "application/json")
            .header("x-pathward-verified-cert", &admin)
            .body(axum::body::Body::from(
                serde_json::to_vec(&serde_json::json!({
                    "username": "alice",
                    "credential": {"id": "cred1", "public_key_cose": [1,2,3], "sign_count": 0, "name": "yubikey"}
                }))
                ?,
            ))
            ?;
        assert_eq!(send(&state, store).await?.0, StatusCode::OK);

        // has_credentials -> true (admin-authorized; never an unauthenticated oracle, Req 3.4).
        let has = http::Request::builder()
            .uri("/auth/v1/webauthn/has_credentials/alice")
            .header("x-pathward-verified-cert", &admin)
            .body(axum::body::Body::empty())?;
        let (status, body) = send(&state, has).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(&body, b"true");

        // credential_ids returns id+name (no public key).
        let ids = http::Request::builder()
            .uri("/auth/v1/webauthn/credential_ids/alice")
            .header("x-pathward-verified-cert", &admin)
            .body(axum::body::Body::empty())?;
        let (_, body) = send(&state, ids).await?;
        let ids: Vec<pw_webauthn::CredId> = serde_json::from_slice(&body)?;
        assert_eq!(ids.len(), 1);
        assert_eq!(ids[0].name, "yubikey");

        // A challenge can be issued (admin-authorized).
        let chal = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/webauthn/challenges")
            .header("content-type", "application/json")
            .header("x-pathward-verified-cert", &admin)
            .body(axum::body::Body::from(serde_json::to_vec(
                &serde_json::json!({"username": "alice"}),
            )?))?;
        let (status, body) = send(&state, chal).await?;
        assert_eq!(status, StatusCode::OK);
        let challenge: pw_webauthn::Challenge = serde_json::from_slice(&body)?;
        assert_eq!(challenge.challenge.len(), 32);

        // Storing a credential requires admin.
        let user = verified_cert(&ca, "alice", vec!["viewer".into()], false, None).await?;
        let store2 = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/webauthn/credentials")
            .header("content-type", "application/json")
            .header("x-pathward-verified-cert", &user)
            .body(axum::body::Body::from(serde_json::to_vec(
                &serde_json::json!({
                    "username": "bob",
                    "credential": {"id": "c", "public_key_cose": [1], "sign_count": 0, "name": "k"}
                }),
            )?))?;
        assert_eq!(send(&state, store2).await?.0, StatusCode::FORBIDDEN);

        Ok(())
    }

    #[tokio::test]
    async fn web_session_merges_group_roles() -> TestResult {
        let (state, _ca) = build()?;
        // Put alice in the "engineering" group (bound to role "dev").
        send(
            &state,
            scim_req(
                "POST",
                "/scim/v2/Groups",
                Some(serde_json::json!({"name": "engineering", "members": ["alice"]})),
            )?,
        )
        .await?;
        // Issue a web session with base role [viewer]; group role [dev] is merged in.
        let (status, body) = send(
            &state,
            post(
                "/auth/v1/web_sessions",
                serde_json::json!({"username": "alice", "roles": ["viewer"]}),
            )?,
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        let resp: WebSessionResp = serde_json::from_slice(&body)?;
        let session = state.web_sessions.get_by_id(&resp.session_id).await?;
        let mut roles = session.roles.clone();
        roles.sort();
        assert_eq!(roles, vec!["dev", "viewer"]);

        Ok(())
    }

    #[tokio::test]
    async fn scim_user_crud() -> TestResult {
        let (state, _ca) = build()?;
        let create = scim_req(
            "POST",
            "/scim/v2/Users",
            Some(serde_json::json!({"userName": "alice", "displayName": "Alice"})),
        )?;
        assert_eq!(send(&state, create).await?.0, StatusCode::OK);
        let list = scim_req("GET", "/scim/v2/Users", None)?;
        let (status, body) = send(&state, list).await?;
        assert_eq!(status, StatusCode::OK);
        let users: Vec<pw_scim::ScimUser> = serde_json::from_slice(&body)?;
        assert_eq!(users.len(), 1);
        assert_eq!(users[0].name, "alice");
        assert!(users[0].active);

        Ok(())
    }

    #[tokio::test]
    async fn scim_group_crud() -> TestResult {
        let (state, _ca) = build()?;
        // Create.
        let create = scim_req(
            "POST",
            "/scim/v2/Groups",
            Some(serde_json::json!({"name": "engineering", "members": ["alice"]})),
        )?;
        assert_eq!(send(&state, create).await?.0, StatusCode::OK);
        // List shows it.
        let list = scim_req("GET", "/scim/v2/Groups", None)?;
        let (status, body) = send(&state, list).await?;
        assert_eq!(status, StatusCode::OK);
        let groups: Vec<pw_scim::UserGroup> = serde_json::from_slice(&body)?;
        assert_eq!(groups.len(), 1);
        assert!(groups[0].contains("alice"));
        // Delete.
        let del = scim_req("DELETE", "/scim/v2/Groups/engineering", None)?;
        assert_eq!(send(&state, del).await?.0, StatusCode::OK);
        let list2 = scim_req("GET", "/scim/v2/Groups", None)?;
        let (_, body) = send(&state, list2).await?;
        let groups: Vec<pw_scim::UserGroup> = serde_json::from_slice(&body)?;
        assert!(groups.is_empty());

        Ok(())
    }

    #[tokio::test]
    async fn scim_and_webauthn_require_authorization() -> TestResult {
        // Guardrail (Requirement 9.1): the SCIM and WebAuthn endpoints must not be reachable
        // unauthenticated — closing the role-escalation and 2FA-enumeration holes.
        let (state, ca) = build()?;

        // SCIM with no provisioning token -> 401 (deny-all).
        let no_tok = post("/scim/v2/Users", serde_json::json!({"userName": "x"}))?;
        assert_eq!(send(&state, no_tok).await?.0, StatusCode::UNAUTHORIZED);
        // SCIM with a wrong token -> 401.
        let wrong = http::Request::builder()
            .method("POST")
            .uri("/scim/v2/Users")
            .header("content-type", "application/json")
            .header("authorization", "Bearer nope")
            .body(axum::body::Body::from(serde_json::to_vec(
                &serde_json::json!({"userName": "x"}),
            )?))?;
        assert_eq!(send(&state, wrong).await?.0, StatusCode::UNAUTHORIZED);
        // SCIM with the correct token -> 200.
        let ok = scim_req(
            "POST",
            "/scim/v2/Users",
            Some(serde_json::json!({"userName": "x"})),
        )?;
        assert_eq!(send(&state, ok).await?.0, StatusCode::OK);

        // WebAuthn enumeration with no identity -> 401 (no unauthenticated oracle).
        let anon = http::Request::builder()
            .uri("/auth/v1/webauthn/has_credentials/alice")
            .body(axum::body::Body::empty())?;
        assert_eq!(send(&state, anon).await?.0, StatusCode::UNAUTHORIZED);
        // WebAuthn enumeration by a non-admin identity -> 403.
        let user = verified_cert(&ca, "alice", vec!["viewer".into()], false, None).await?;
        let by_user = http::Request::builder()
            .uri("/auth/v1/webauthn/has_credentials/alice")
            .header("x-pathward-verified-cert", &user)
            .body(axum::body::Body::empty())?;
        assert_eq!(send(&state, by_user).await?.0, StatusCode::FORBIDDEN);

        Ok(())
    }

    #[tokio::test]
    async fn web_session_issue_get_revoke() -> TestResult {
        let (state, _ca) = build()?;
        // Issue.
        let (status, body) = send(
            &state,
            post(
                "/auth/v1/web_sessions",
                serde_json::json!({"username": "alice", "roles": ["viewer"], "ttl_secs": 3600}),
            )?,
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        let resp: WebSessionResp = serde_json::from_slice(&body)?;
        assert!(!resp.token.is_empty());

        // Fetch the record.
        let get = http::Request::builder()
            .uri(format!("/auth/v1/web_sessions/{}", resp.session_id))
            .body(axum::body::Body::empty())?;
        assert_eq!(send(&state, get).await?.0, StatusCode::OK);

        // Revoke, then the record is gone.
        let del = http::Request::builder()
            .method("DELETE")
            .uri(format!("/auth/v1/web_sessions/{}", resp.session_id))
            .body(axum::body::Body::empty())?;
        assert_eq!(send(&state, del).await?.0, StatusCode::OK);
        let get2 = http::Request::builder()
            .uri(format!("/auth/v1/web_sessions/{}", resp.session_id))
            .body(axum::body::Body::empty())?;
        assert_eq!(send(&state, get2).await?.0, StatusCode::NOT_FOUND);

        Ok(())
    }

    #[tokio::test]
    async fn login_token_create_fulfill_consume() -> TestResult {
        let (state, _ca) = build()?;
        // Create.
        let create = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/login_tokens")
            .body(axum::body::Body::empty())?;
        let (status, body) = send(&state, create).await?;
        assert_eq!(status, StatusCode::OK);
        let lt: LoginTokenResp = serde_json::from_slice(&body)?;

        // Poll before fulfillment -> pending.
        let poll = http::Request::builder()
            .uri(format!("/auth/v1/login_tokens/{}", lt.token_id))
            .body(axum::body::Body::empty())?;
        let (_, body) = send(&state, poll).await?;
        let token: LoginToken = serde_json::from_slice(&body)?;
        assert_eq!(token.status, "pending");

        // Fulfill.
        let fulfill = post(
            &format!("/auth/v1/login_tokens/{}/fulfill", lt.token_id),
            serde_json::json!({"cert_pem": "C", "key_pem": "K", "ca_cert_pem": "A"}),
        )?;
        assert_eq!(send(&state, fulfill).await?.0, StatusCode::OK);

        // First fulfilled read returns creds...
        let poll2 = http::Request::builder()
            .uri(format!("/auth/v1/login_tokens/{}", lt.token_id))
            .body(axum::body::Body::empty())?;
        let (_, body) = send(&state, poll2).await?;
        let token: LoginToken = serde_json::from_slice(&body)?;
        assert_eq!(token.status, "fulfilled");
        assert_eq!(token.cert_pem.as_deref(), Some("C"));

        // ...and is consumed (deleted) afterward.
        let poll3 = http::Request::builder()
            .uri(format!("/auth/v1/login_tokens/{}", lt.token_id))
            .body(axum::body::Body::empty())?;
        assert_eq!(send(&state, poll3).await?.0, StatusCode::NOT_FOUND);

        Ok(())
    }

    #[tokio::test]
    async fn admin_can_create_and_delete_lock() -> TestResult {
        let (state, ca) = build()?;
        let admin = verified_cert(&ca, "root", vec!["admin".into()], false, None).await?;
        // Create a lock for alice.
        let req = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/locks")
            .header("content-type", "application/json")
            .header("x-pathward-verified-cert", &admin)
            .body(axum::body::Body::from(serde_json::to_vec(
                &serde_json::json!({"target": "alice", "reason": "incident"}),
            )?))?;
        assert_eq!(send(&state, req).await?.0, StatusCode::OK);
        // The lock now blocks alice.
        assert!(matches!(
            state.locks.check("alice").await,
            Err(pw_errs::Error::AccessDenied(_))
        ));
        // Delete it.
        let del = http::Request::builder()
            .method("DELETE")
            .uri("/auth/v1/locks/alice")
            .header("x-pathward-verified-cert", &admin)
            .body(axum::body::Body::empty())?;
        assert_eq!(send(&state, del).await?.0, StatusCode::OK);
        assert!(state.locks.check("alice").await.is_ok());

        Ok(())
    }

    #[tokio::test]
    async fn non_admin_cannot_create_lock() -> TestResult {
        let (state, ca) = build()?;
        let user = verified_cert(&ca, "alice", vec!["viewer".into()], false, None).await?;
        let req = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/locks")
            .header("content-type", "application/json")
            .header("x-pathward-verified-cert", &user)
            .body(axum::body::Body::from(serde_json::to_vec(
                &serde_json::json!({"target": "bob"}),
            )?))?;
        assert_eq!(send(&state, req).await?.0, StatusCode::FORBIDDEN);

        Ok(())
    }

    #[tokio::test]
    async fn admin_can_rotate_ca() -> TestResult {
        let (state, ca) = build()?;
        let admin = verified_cert(&ca, "root", vec!["admin".into()], false, None).await?;
        let req = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/ca/rotate")
            .header("content-type", "application/json")
            .header("x-pathward-verified-cert", &admin)
            .body(axum::body::Body::from(serde_json::to_vec(
                &serde_json::json!({"ca_type": "tls"}),
            )?))?;
        assert_eq!(send(&state, req).await?.0, StatusCode::OK);
        // Both old and new CA certs are now active.
        assert_eq!(ca.ca_certs(pw_ca::CaType::Tls).await?.len(), 2);

        Ok(())
    }

    #[tokio::test]
    async fn audit_search_returns_events_for_admin() -> TestResult {
        let (state, ca) = build()?;
        // Generate an audit event by joining.
        send(
            &state,
            post(
                "/auth/v1/join",
                serde_json::json!({"token": "nodetok", "node_name": "n1"}),
            )?,
        )
        .await?;
        let admin = verified_cert(&ca, "root", vec!["admin".into()], false, None).await?;
        let req = http::Request::builder()
            .uri("/auth/v1/audit?kind=cert.issued")
            .header("x-pathward-verified-cert", &admin)
            .body(axum::body::Body::empty())?;
        let (status, body) = send(&state, req).await?;
        assert_eq!(status, StatusCode::OK);
        let events: Vec<pw_audit::AuditEvent> = serde_json::from_slice(&body)?;
        assert!(events.iter().any(|e| e.kind == "cert.issued"));

        Ok(())
    }

    #[tokio::test]
    async fn remote_kube_relay_ships_audit_and_ingest_is_guarded() -> TestResult {
        let (state, ca) = build()?;
        let relay =
            verified_cert(&ca, "kube-relay-1", vec!["kube-relay".into()], false, None).await?;
        let user = verified_cert(&ca, "laptop", vec!["kube-user".into()], false, None).await?;

        let ship = |auth: &str, kind: &str| -> TestResult<_> {
            Ok(http::Request::builder()
                .method("POST")
                .uri("/auth/v1/audit")
                .header("x-pathward-verified-cert", auth)
                .header("content-type", "application/json")
                .body(axum::body::Body::from(serde_json::to_vec(
                    &serde_json::json!({
                        "type": kind,
                        "time": { "secs_since_epoch": 0, "nanos_since_epoch": 0 },
                        "fields": { "user": "laptop", "pod": "web-0" }
                    }),
                )?))?)
        };

        // A relay ships a kube exec event — accepted.
        let (status, _) = send(&state, ship(&relay, "kube.exec")?).await?;
        assert_eq!(status, StatusCode::ACCEPTED);

        // A non-relay identity may NOT ingest (audit is not user-writable).
        let (status, _) = send(&state, ship(&user, "kube.exec")?).await?;
        assert_eq!(status, StatusCode::FORBIDDEN);

        // A relay may not forge unrelated event kinds — only the kube exec/port-forward set.
        let (status, _) = send(&state, ship(&relay, "lock.created")?).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // The accepted event is persisted, tagged with the authenticated relay identity for provenance.
        let admin = verified_cert(&ca, "root", vec!["admin".into()], false, None).await?;
        let req = http::Request::builder()
            .uri("/auth/v1/audit?kind=kube.exec")
            .header("x-pathward-verified-cert", &admin)
            .body(axum::body::Body::empty())?;
        let (status, body) = send(&state, req).await?;
        assert_eq!(status, StatusCode::OK);
        let events: Vec<pw_audit::AuditEvent> = serde_json::from_slice(&body)?;
        let ev = required(
            events.iter().find(|event| event.kind == "kube.exec"),
            "shipped kube exec audit event",
        )?;
        assert_eq!(ev.fields.get("user").map(String::as_str), Some("laptop"));
        assert_eq!(ev.fields.get("pod").map(String::as_str), Some("web-0"));
        assert_eq!(
            ev.fields.get("relay").map(String::as_str),
            Some("kube-relay-1")
        );

        Ok(())
    }

    #[tokio::test]
    async fn get_bot_requires_matching_bot_cert() -> TestResult {
        let (state, ca) = build()?;
        // Seed a bot record.
        send(
            &state,
            post(
                "/auth/v1/join",
                serde_json::json!({"token": "bottok", "bot_name": "ci-bot"}),
            )?,
        )
        .await?;

        // Correct bot cert reads its own record.
        let auth = verified_cert(
            &ca,
            "ci-bot",
            vec!["bot".into()],
            true,
            Some("ci-bot".into()),
        )
        .await?;
        let req = http::Request::builder()
            .uri("/auth/v1/bots/ci-bot")
            .header("x-pathward-verified-cert", &auth)
            .body(axum::body::Body::empty())?;
        let (status, body) = send(&state, req).await?;
        assert_eq!(status, StatusCode::OK);
        let resp: BotResp = serde_json::from_slice(&body)?;
        assert_eq!(resp.permitted_roles, vec!["viewer"]);

        // A bot cert for a different name cannot read it.
        let other =
            verified_cert(&ca, "evil", vec!["bot".into()], true, Some("evil".into())).await?;
        let req2 = http::Request::builder()
            .uri("/auth/v1/bots/ci-bot")
            .header("x-pathward-verified-cert", &other)
            .body(axum::body::Body::empty())?;
        let (status2, _) = send(&state, req2).await?;
        assert_eq!(status2, StatusCode::FORBIDDEN);

        Ok(())
    }

    // --- trusted clusters (federation) ----------------------------------------------------------

    fn fed_join_req(
        leaf_name: &str,
        token: Option<&str>,
    ) -> TestResult<http::Request<axum::body::Body>> {
        let body = serde_json::json!({
            "leaf_name": leaf_name,
            "leaf_host_ca_pems": ["LEAF-HOST-CA"],
        });
        let mut b = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/federation/join")
            .header("content-type", "application/json");
        if let Some(t) = token {
            b = b.header("x-federation-token", t);
        }
        Ok(b.body(axum::body::Body::from(serde_json::to_vec(&body)?))?)
    }

    #[tokio::test]
    async fn federation_mint_token_requires_admin() -> TestResult {
        let (state, ca) = build()?;
        // Non-admin is forbidden.
        let user = verified_cert(&ca, "alice", vec!["viewer".into()], false, None).await?;
        let req = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/federation/tokens")
            .header("x-pathward-verified-cert", &user)
            .body(axum::body::Body::empty())?;
        let (status, _) = send(&state, req).await?;
        assert_eq!(status, StatusCode::FORBIDDEN);

        // Admin gets a token back.
        let admin = verified_cert(&ca, "root", vec!["admin".into()], false, None).await?;
        let req = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/federation/tokens")
            .header("x-pathward-verified-cert", &admin)
            .body(axum::body::Body::empty())?;
        let (status, body) = send(&state, req).await?;
        assert_eq!(status, StatusCode::OK);
        let resp: FederationTokenResp = serde_json::from_slice(&body)?;
        assert!(!resp.token.is_empty());
        // Enriched leaf-join coordinates accompany the token (Requirement 5.3).
        assert_eq!(resp.cluster_name, "test");
        assert_eq!(resp.root_addr, "proxy:443");
        assert_eq!(resp.tunnel_addr, "proxy:443");

        Ok(())
    }

    #[tokio::test]
    async fn federation_join_bad_token_persists_nothing() -> TestResult {
        let (state, _ca) = build()?;
        // No token header.
        let (status, _) = send(&state, fed_join_req("leaf1", None)?).await?;
        assert_eq!(status, StatusCode::FORBIDDEN);
        // Wrong token.
        let (status, _) = send(&state, fed_join_req("leaf1", Some("not-a-real-token"))?).await?;
        assert_eq!(status, StatusCode::FORBIDDEN);
        // Nothing was recorded on the root.
        assert!(state.trust.list_remote().await?.is_empty());

        Ok(())
    }

    #[tokio::test]
    async fn federation_mint_then_join_happy_path_single_use() -> TestResult {
        let (state, ca) = build()?;
        let admin = verified_cert(&ca, "root", vec!["admin".into()], false, None).await?;
        // Mint a token.
        let req = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/federation/tokens")
            .header("x-pathward-verified-cert", &admin)
            .body(axum::body::Body::empty())?;
        let (status, body) = send(&state, req).await?;
        assert_eq!(status, StatusCode::OK);
        let token = serde_json::from_slice::<FederationTokenResp>(&body)?.token;

        // Join with it: the leaf gets back the root's CA PEMs and the remote is recorded.
        let (status, body) = send(&state, fed_join_req("leaf-east", Some(&token))?).await?;
        assert_eq!(status, StatusCode::OK);
        let accepted: pw_federation::JoinAccepted = serde_json::from_slice(&body)?;
        assert!(!accepted.root_user_ca_pems.is_empty());
        assert!(!accepted.root_host_ca_pems.is_empty());
        let remotes = state.trust.list_remote().await?;
        assert_eq!(remotes.len(), 1);
        assert_eq!(remotes[0].name, "leaf-east");

        // The token is single-use: a second join with it is rejected.
        let (status, _) = send(&state, fed_join_req("leaf-west", Some(&token))?).await?;
        assert_eq!(status, StatusCode::FORBIDDEN);

        Ok(())
    }

    #[tokio::test]
    async fn federation_refused_when_ca_not_persistent() -> TestResult {
        // An ephemeral (dev) cluster must refuse to mint tokens or accept joins (Requirement 14.3).
        let (state, ca) = build_state(false)?;
        let admin = verified_cert(&ca, "root", vec!["admin".into()], false, None).await?;
        let req = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/federation/tokens")
            .header("x-pathward-verified-cert", &admin)
            .body(axum::body::Body::empty())?;
        let (status, _) = send(&state, req).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        // Join is refused too.
        let (status, _) = send(&state, fed_join_req("leaf1", Some("anything"))?).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        // The leaf-side create-trusted handler is also gated on a persistent CA (Requirement 2.8).
        let body = serde_json::json!({
            "name": "root1",
            "root_proxy_addr": "root:8443",
            "tunnel_addr": "root:8443",
            "token": "anything",
        });
        let req = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/federation/trusted")
            .header("x-pathward-verified-cert", &admin)
            .header("content-type", "application/json")
            .body(axum::body::Body::from(body.to_string()))?;
        let (status, _) = send(&state, req).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        Ok(())
    }

    #[tokio::test]
    async fn issue_tls_cluster_denied_without_gate_role() -> TestResult {
        // The default test checker grants nothing, so the root cluster gate denies routing.
        let (state, ca) = build()?;
        let user = verified_cert(&ca, "alice", vec!["viewer".into()], false, None).await?;
        let req = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/issue/tls/cluster")
            .header("x-pathward-verified-cert", &user)
            .header("content-type", "application/json")
            .body(axum::body::Body::from(serde_json::to_vec(
                &serde_json::json!({"cluster": "leaf-east"}),
            )?))?;
        let (status, _) = send(&state, req).await?;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "no Cluster-granting role -> denied"
        );

        Ok(())
    }

    #[tokio::test]
    async fn federation_list_and_delete_remote_admin_gated() -> TestResult {
        let (state, ca) = build()?;
        // Seed a remote directly.
        state
            .trust
            .create_remote(pw_federation::RemoteCluster {
                name: "leaf1".into(),
                leaf_host_ca_pems: vec!["CA".into()],
                enabled: true,
                created_at: SystemTime::UNIX_EPOCH,
            })
            .await?;
        let admin = verified_cert(&ca, "root", vec!["admin".into()], false, None).await?;
        let req = http::Request::builder()
            .uri("/auth/v1/federation/remote_clusters")
            .header("x-pathward-verified-cert", &admin)
            .body(axum::body::Body::empty())?;
        let (status, body) = send(&state, req).await?;
        assert_eq!(status, StatusCode::OK);
        let resp: RemoteClustersResp = serde_json::from_slice(&body)?;
        assert_eq!(resp.clusters.len(), 1);

        // Delete it.
        let req = http::Request::builder()
            .method("DELETE")
            .uri("/auth/v1/federation/remote_clusters/leaf1")
            .header("x-pathward-verified-cert", &admin)
            .body(axum::body::Body::empty())?;
        let (status, _) = send(&state, req).await?;
        assert_eq!(status, StatusCode::OK);
        assert!(state.trust.list_remote().await?.is_empty());

        // Non-admin cannot list.
        let user = verified_cert(&ca, "alice", vec!["viewer".into()], false, None).await?;
        let req = http::Request::builder()
            .uri("/auth/v1/federation/remote_clusters")
            .header("x-pathward-verified-cert", &user)
            .body(axum::body::Body::empty())?;
        let (status, _) = send(&state, req).await?;
        assert_eq!(status, StatusCode::FORBIDDEN);

        Ok(())
    }

    #[tokio::test]
    async fn provision_relay_cli_door_mints_token_and_yaml() -> TestResult {
        use pw_join::Validator;
        let (state, ca) = build()?;
        let admin = verified_cert(&ca, "admin", vec!["admin".into()], false, None).await?;
        let body = serde_json::json!({
            "node_name": "relay-1",
            "roles": ["node", "app", "proxy"],
            "apps": [{ "name": "echo", "uri": "tcp://127.0.0.1:9000" }],
            "ttl_secs": 3600
        });
        let req = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/relays")
            .header("x-pathward-verified-cert", &admin)
            .header("content-type", "application/json")
            .body(axum::body::Body::from(serde_json::to_vec(&body)?))?;
        let (status, bytes) = send(&state, req).await?;
        assert_eq!(status, StatusCode::OK);
        let v: serde_json::Value = serde_json::from_slice(&bytes)?;
        let token = required(v["token"].as_str(), "provisioned relay token")?;
        let yaml = required(v["yaml"].as_str(), "provisioned relay YAML")?;
        assert!(!token.is_empty());
        assert!(yaml.contains("relay-1"));
        assert!(yaml.contains("tcp://127.0.0.1:9000"));
        assert!(!yaml.contains(token), "token must never appear in the YAML");

        // The minted token is accepted at join (dynamic validator over the same backend).
        let validator =
            pw_join::TokenValidator::new(Vec::new(), state.backend.clone()).with_dynamic(true);
        let granted = validator
            .validate(pw_join::JoinCtx {
                token: token.to_string(),
                node_name: Some("relay-1".into()),
                ..Default::default()
            })
            .await?;
        assert_eq!(granted.roles, vec!["node", "app", "proxy"]);

        // Non-admin is rejected.
        let user = verified_cert(&ca, "alice", vec!["viewer".into()], false, None).await?;
        let req = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/relays")
            .header("x-pathward-verified-cert", &user)
            .header("content-type", "application/json")
            .body(axum::body::Body::from(serde_json::to_vec(&body)?))?;
        let (status, _) = send(&state, req).await?;
        assert_eq!(status, StatusCode::FORBIDDEN);

        Ok(())
    }

    #[tokio::test]
    async fn database_resource_cli_door_is_admin_gated_and_secret_free() -> TestResult {
        let (state, ca) = build()?;
        let admin = verified_cert(&ca, "admin", vec!["admin".into()], false, None).await?;
        let body = serde_json::json!({
            "name": "payments",
            "enabled": true,
            "protocol": "postgre_sql",
            "relay_selector": { "named": "relay-a" },
            "upstream": { "host": "postgres.internal", "port": 5432 },
            "tls": { "server_name": "postgres.internal", "ca_bundle_ref": "payments-ca" },
            "identity_mapping": { "fixed": "reader" },
            "database_policy": { "exact": ["payments"] },
            "credential_provider": "payments-client-ca",
            "session_policy": {
                "max_ttl_secs": 60,
                "terminate_existing_on_security_change": true
            },
            "capture_policy": { "enabled": false, "max_statement_bytes": 4096 }
        });
        let req = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/databases")
            .header("x-pathward-verified-cert", &admin)
            .header("content-type", "application/json")
            .body(axum::body::Body::from(serde_json::to_vec(&body)?))?;
        let (status, bytes) = send(&state, req).await?;
        assert_eq!(status, StatusCode::OK);
        let response: serde_json::Value = serde_json::from_slice(&bytes)?;
        assert_eq!(response["resource"]["name"], "payments");
        assert!(response["revision"].as_str().is_some());
        assert!(response.get("password").is_none());
        assert!(response.get("credential").is_none());
        let issued_before = SystemTime::now();
        let req = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/issue/database")
            .header("x-pathward-verified-cert", &admin)
            .header("content-type", "application/json")
            .body(axum::body::Body::from(
                serde_json::json!({ "resource": "payments", "session_id": "db-session" })
                    .to_string(),
            ))?;
        let (status, bytes) = send(&state, req).await?;
        assert_eq!(status, StatusCode::OK);
        let issued: serde_json::Value = serde_json::from_slice(&bytes)?;
        let der = pw_ca::pem_to_der(required(
            issued["cert_pem"].as_str(),
            "issued database certificate",
        )?)?;
        let identity = parse_cert_der(&der)?;
        assert!(identity.not_after > issued_before);
        assert!(identity.not_after <= issued_before + Duration::from_secs(61));
        assert_eq!(
            identity.route_to_database,
            Some(pw_identity::RouteToDatabase {
                resource: "payments".into(),
                protocol: "postgresql".into(),
                session_id: "db-session".into(),
            })
        );
        assert!(state
            .backend
            .get("/database_admissions/db-session")
            .await
            .is_ok());
        state
            .locks
            .create(Lock::new("admin", "database access revoked"))
            .await?;
        let req = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/issue/database")
            .header("x-pathward-verified-cert", &admin)
            .header("content-type", "application/json")
            .body(axum::body::Body::from(
                serde_json::json!({ "resource": "payments", "session_id": "locked-session" })
                    .to_string(),
            ))?;
        let (status, _) = send(&state, req).await?;
        assert_eq!(status, StatusCode::FORBIDDEN);

        let user = verified_cert(&ca, "alice", vec!["viewer".into()], false, None).await?;
        let req = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/issue/database")
            .header("x-pathward-verified-cert", &user)
            .header("content-type", "application/json")
            .body(axum::body::Body::from(
                serde_json::json!({ "resource": "payments" }).to_string(),
            ))?;
        let (status, _) = send(&state, req).await?;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let req = http::Request::builder()
            .method("GET")
            .uri("/auth/v1/databases")
            .header("x-pathward-verified-cert", &user)
            .body(axum::body::Body::empty())?;
        let (status, _) = send(&state, req).await?;
        assert_eq!(status, StatusCode::FORBIDDEN);

        Ok(())
    }

    #[tokio::test]
    async fn upgrade_endpoints_admin_gated_and_roundtrip() -> TestResult {
        let (state, ca) = build()?;
        let admin = verified_cert(&ca, "admin", vec!["admin".into()], false, None).await?;
        let agent = verified_cert(&ca, "relay1", vec!["relay".into()], false, None).await?;

        let set_req = |auth: &str| -> TestResult<_> {
            Ok(http::Request::builder()
                .method("POST")
                .uri("/auth/v1/upgrades/versions")
                .header("x-pathward-verified-cert", auth)
                .header("content-type", "application/json")
                .body(axum::body::Body::from(serde_json::to_vec(
                    &serde_json::json!({"kind":"relay","version":"1.2.0"}),
                )?))?)
        };
        // A non-admin (an agent) cannot advertise a target version.
        let (status, _) = send(&state, set_req(&agent)?).await?;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "non-admin cannot set version"
        );
        // Admin can.
        let (status, _) = send(&state, set_req(&admin)?).await?;
        assert_eq!(status, StatusCode::OK);

        // Any authenticated agent reads its target version.
        let get_req = http::Request::builder()
            .method("GET")
            .uri("/auth/v1/upgrades/versions/relay")
            .header("x-pathward-verified-cert", &agent)
            .body(axum::body::Body::empty())?;
        let (status, body) = send(&state, get_req).await?;
        assert_eq!(status, StatusCode::OK);
        let tv: Option<pw_upgrade::TargetVersion> = serde_json::from_slice(&body)?;
        assert_eq!(required(tv, "target upgrade version")?.version, "1.2.0");

        // Admin registers a signed artifact; the agent fetches it and verifies the cluster signature.
        let artifact = b"relay-v1.2.0-bytes";
        let art_req = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/upgrades/artifacts")
            .header("x-pathward-verified-cert", &admin)
            .header("content-type", "application/json")
            .body(axum::body::Body::from(serde_json::to_vec(
                &serde_json::json!({
                    "kind": "relay",
                    "version": "1.2.0",
                    "artifact_b64": base64::engine::general_purpose::STANDARD.encode(artifact),
                }),
            )?))?;
        let (status, _) = send(&state, art_req).await?;
        assert_eq!(status, StatusCode::OK);

        let get_art = http::Request::builder()
            .method("GET")
            .uri("/auth/v1/upgrades/artifacts/relay/1.2.0")
            .header("x-pathward-verified-cert", &agent)
            .body(axum::body::Body::empty())?;
        let (status, body) = send(&state, get_art).await?;
        assert_eq!(status, StatusCode::OK);
        let meta: Option<pw_upgrade::ArtifactMeta> = serde_json::from_slice(&body)?;
        let meta = required(meta, "registered upgrade artifact")?;
        let bytes = required(
            pw_adminops::upgrades::inline_bytes(&meta)?,
            "inline upgrade artifact bytes",
        )?;
        assert_eq!(bytes, artifact);
        let (_, pub_pems) = ca.jwt_signing_material()?;
        assert!(pw_upgrade::verify_artifact(&pub_pems, &bytes, &meta.signature).is_ok());

        Ok(())
    }
}
