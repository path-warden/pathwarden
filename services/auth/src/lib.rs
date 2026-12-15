//! Auth Service: HTTP/JSON API for join, certificate issuance, and resource CRUD
//! (design.md §3.10; Requirements 2, 3, 5, 6, 8, 10, 13).
//!
//! Exposed as an [`axum::Router`] over shared [`AuthState`]. The combined server dispatches from
//! possession-verifying TLS directly into this router with immutable transport provenance in a
//! request extension. No plaintext Auth listener or trusted-header identity path exists. Browser
//! session issuance consumes only a single-use grant from a completed server-side login flow.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

pub mod assignment_worker;
pub mod aws_assignment;
pub mod ca_recovery;
mod dto;
pub mod entra_workforce;
pub mod generic_scim;
mod handlers;
pub mod workload_enrollment;
mod workload_issuer;
mod workload_monitor;
mod workload_registry;
mod workload_svid;
pub use handlers::issue_app_for_egress;
mod scim;
pub use scim::ScimCredentials;

mod session_policy;
pub mod ssh_policy;
pub mod telemetry;
pub mod workforce;

pub use dto::*;
pub use session_policy::ControlPlaneSessionPolicy;

use pw_audit::Log;
use pw_backend::Backend;
use pw_credentials::CredentialAuthority;
use pw_inventory::Registry;
use pw_join::{RateLimiter, Validator};
use pw_locks::LockStore;
use std::sync::Arc;
use std::time::Duration;

/// Exact service certificates authorized for the internal assertion endpoint.
/// Renewal retains already-running peers only until their original source expiry.
#[derive(Default)]
pub struct ProxyAssertionPeers {
    peers: std::sync::RwLock<
        std::collections::BTreeMap<String, (std::time::SystemTime, std::time::Instant)>,
    >,
}

impl ProxyAssertionPeers {
    pub fn register(&self, der: &[u8]) -> pw_errs::Result<()> {
        let source = pw_identity::parse_cert_der(der)?;
        let now = std::time::SystemTime::now();
        let remaining = source
            .not_after
            .duration_since(now)
            .map_err(|_| pw_errs::Error::unauthenticated("proxy assertion source expired"))?;
        if remaining.is_zero()
            || source.identity.roles.len() != 1
            || source.identity.roles.first().map(String::as_str) != Some("proxy")
        {
            return Err(pw_errs::Error::access_denied(
                "proxy assertion service certificate required",
            ));
        }
        let clock = std::time::Instant::now();
        let deadline = clock
            .checked_add(remaining)
            .ok_or_else(|| pw_errs::Error::unavailable("proxy assertion deadline overflow"))?;
        let mut peers = self
            .peers
            .write()
            .map_err(|_| pw_errs::Error::unavailable("proxy assertion authority poisoned"))?;
        peers.retain(|_, (expires, end)| now < *expires && clock < *end);
        peers
            .entry(pw_identity::certificate_fingerprint(der))
            .and_modify(|(expires, end)| {
                *expires = (*expires).min(source.not_after);
                *end = (*end).min(deadline);
            })
            .or_insert((source.not_after, deadline));
        Ok(())
    }

    fn allows(&self, fingerprint: &str) -> pw_errs::Result<bool> {
        let peers = self
            .peers
            .read()
            .map_err(|_| pw_errs::Error::unavailable("proxy assertion authority poisoned"))?;
        Ok(peers.get(fingerprint).is_some_and(|(expires, deadline)| {
            std::time::SystemTime::now() < *expires && std::time::Instant::now() < *deadline
        }))
    }
}

/// The served Kubernetes target is not necessarily the name of the issuing Pathwarden cluster.
pub struct KubeEndpoint {
    pub cluster: String,
    pub public_addr: String,
}

/// Shared dependencies for all auth handlers.
pub struct AuthState {
    /// Kubernetes workload issuer profiles keyed by their exact enrollment binding.
    /// Empty when workload enrollment is disabled.
    pub workload_bot_profiles: std::collections::BTreeMap<String, Arc<pw_join::K8sBotProfile>>,
    /// Absent unless the operator has enabled and pinned a workload trust domain.
    pub workload_trust_domain: Option<String>,
    /// Whether this Auth process's local startup configuration permits workload signing.
    pub workload_issuer_requested: bool,
    pub ca: Arc<pw_ca::CertAuthority>,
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
    pub assignment_writers: std::sync::Arc<pw_adminops::okta::assignment::Writers>,
    pub workforce_readers: workforce::Readers,
    pub generic_workforce: generic_scim::Registrations,
    pub entra_workforce: entra_workforce::Readers,
    pub aws_assignments: aws_assignment::Registrations,
    /// Workforce SCIM credentials, each bound to one immutable tenant/integration enrollment.
    pub scim_credentials: ScimCredentials,
    /// Group name → roles granted by membership (SCIM group-to-role binding).
    pub group_role_bindings: std::collections::BTreeMap<String, Vec<String>>,
    pub cluster: String,
    pub sso_routing: Arc<pw_config::SsoRoutingConfig>,
    /// Exact enrolled proxy service certificates, including finite in-flight renewals.
    /// `None` disables the privileged proxy assertion endpoint.
    pub app_proxy_peers: Option<Arc<ProxyAssertionPeers>>,
    pub credentials: Arc<CredentialAuthority>,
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
    /// Provider registry used by candidate browser tests and guarded activation.
    pub providers: Arc<pw_sso::registry::ProviderRegistry>,
    pub trust: Arc<pw_federation::TrustStore>,
    /// Present when this Auth router serves a recovery TLS listener.
    pub recovery_peers: Option<Arc<dyn ca_recovery::RecoveryPeerPublisher>>,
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
    pub kube_endpoint: Option<KubeEndpoint>,
    /// The Kubernetes ServiceAccount delegated-join token, when configured (specs/kubernetes-
    /// serviceaccount-join). `None` means the Kubernetes join method is not offered — a request that
    /// declares it is denied (REQ-162). The secret-token path is unaffected either way.
    pub k8s_join: Option<Arc<pw_join::K8sJoinToken>>,
}

/// Ordinary HTTPS provisioning. Never mount the mTLS auth API or global legacy
/// provisioning endpoints on this listener.
pub fn workforce_scim_router(state: Arc<AuthState>) -> axum::Router {
    scim::router(state.clone()).merge(generic_scim::router(state))
}
// Issuer children and renewable parents have disjoint route allowlists. The handlers
// still validate their live authority; reaching this router is not authorization.
async fn enforce_workload_purpose(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Result<axum::response::Response, ApiError> {
    if let Some(cert) = request
        .extensions()
        .get::<pw_identity::TransportContext>()
        .and_then(|t| t.auth_context())
        .and_then(|c| c.certificate())
    {
        let path = request.uri().path();
        let bundle = request.method() == http::Method::GET
            && path
                .strip_prefix("/auth/v1/workload/bundles/")
                .is_some_and(|domain| !domain.is_empty() && !domain.contains('/'));
        let snapshot = request.method() == http::Method::POST
            && path
                .strip_prefix("/auth/v1/workload/snapshot/")
                .is_some_and(|domain| !domain.is_empty() && !domain.contains('/'))
            || path == "/auth/v1/workload/readiness"
            || (path == "/auth/v1/workload/observers/ack"
                && request.method() == http::Method::POST);
        if (cert.is_workload_issuer() && !bundle && !snapshot && path != "/auth/v1/workload/issue")
            || (cert.is_workload_parent()
                && !matches!(
                    path,
                    "/auth/v1/workload/renew" | "/auth/v1/workload/delegate"
                ))
        {
            return Err(pw_errs::Error::access_denied(
                "credential purpose does not permit this Auth route",
            )
            .into());
        }
    }
    Ok(next.run(request).await)
}


/// Build the auth API router.
pub fn router(state: Arc<AuthState>) -> axum::Router {
    use axum::routing::{delete, get, post, put};
    axum::Router::new()
        .route("/auth/v1/sso/health", get(handlers::sso_health))
        .route("/auth/v1/join", post(handlers::join))
        .route(
            "/auth/v1/workload/enroll",
            post(workload_enrollment::enroll),
        )
        .route("/auth/v1/workload/renew", post(workload_enrollment::renew))
        .route(
            "/auth/v1/workload/delegate",
            post(workload_issuer::delegate),
        )
        .route(
            "/auth/v1/workload/issue",
            post(workload_svid::issue).layer(axum::extract::DefaultBodyLimit::max(128 * 1024)),
        )
        .route(
            "/auth/v1/workload/bundles/:domain",
            get(workload_svid::bundle),
        )
        .route(
            "/auth/v1/workload/snapshot/:domain",
            post(workload_monitor::snapshot),
        )
        .route(
            "/auth/v1/workload/readiness",
            get(workload_monitor::readiness),
        )
        .route(
            "/auth/v1/workload/observers/ack",
            post(workload_monitor::acknowledge),
        )
        .route(
            "/auth/v1/workload/control",
            post(handlers::workload_control::apply)
                .layer(axum::extract::DefaultBodyLimit::max(8192)),
        )
        .route("/auth/v1/hosts/enroll", post(handlers::enroll_host))
        .route("/auth/v1/hosts/renew", post(handlers::renew_host))
        .route("/auth/v1/hosts/lease", post(handlers::renew_host_lease))
        .route("/auth/v1/join/status", post(handlers::join_status))
        .route(
            "/auth/v1/actions/native/start",
            post(handlers::native_action_start),
        )
        .route(
            "/auth/v1/actions/native/:id",
            get(handlers::native_action_status),
        )
        .route(
            "/auth/v1/actions/native/cancel",
            post(handlers::native_action_cancel),
        )
        .route(
            "/auth/v1/operations/status",
            post(handlers::operation_status),
        )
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
        .route(
            "/auth/v1/pathways/:id/egress",
            get(handlers::get_pathway_egress).put(handlers::update_pathway_egress),
        )
        .route("/auth/v1/issue/ssh", post(handlers::issue_ssh))
        .route(
            "/auth/v1/issue/jwt/app/proxy",
            post(handlers::issue_jwt_app_proxy),
        )
        .route("/auth/v1/issue/ssh/host", post(handlers::issue_ssh_host))
        .route("/auth/v1/issue/jwt/app", post(handlers::issue_jwt_app))
        .route("/kube/v1/kubeconfig", post(handlers::kube_kubeconfig))
        .route("/auth/v1/bots/:name", get(handlers::get_bot))
        .route("/auth/v1/bots", post(handlers::provision_workload_bot))
        .route(
            "/auth/v1/admin/bots/:name",
            get(handlers::inspect_workload_bot),
        )
        .route(
            "/auth/v1/admin/bots/:name/reenroll",
            post(handlers::reenroll_workload_bot),
        )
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
        .route("/auth/v1/connectors/:name/manage", post(handlers::candidate::manage))
        .route("/auth/v1/connectors/:name/candidate/handoff", post(handlers::candidate::handoff))
        .route("/auth/v1/workforce/:tenant/:id/status", get(handlers::workforce_admin::status))
        .route("/auth/v1/workforce/:tenant/:id/adopt", post(handlers::workforce_admin::adopt))
        .route("/auth/v1/workforce/:tenant/:id/disconnect", post(handlers::workforce_admin::disconnect))
        .route(
            "/auth/v1/aws/assignments/:tenant/:id",
            get(handlers::aws_assignment_admin::status).post(handlers::aws_assignment_admin::execute),
        )
        .route(
            "/auth/v1/aws/assignments/:tenant/:id/edges/:edge",
            get(handlers::aws_assignment_admin::observed),
        )
        .route(
            "/auth/v1/okta/:tenant/:id",
            get(handlers::okta_status).post(handlers::okta_enroll),
        )
        .route("/auth/v1/okta/:tenant/:id/candidate", put(handlers::okta_draft))
        .route("/auth/v1/okta/:tenant/:id/workforce", put(handlers::workforce::enable))
        .route("/auth/v1/okta/:tenant/:id/scan", post(handlers::workforce::scan))
        .route("/auth/v1/okta/:tenant/:id/governance/refresh", post(handlers::workforce::governance_refresh))
        .route("/auth/v1/okta/:tenant/:id/governance/:action", post(handlers::workforce::governance))
        .route("/auth/v1/okta/:tenant/:id/governance/writes", post(handlers::workforce::governance_writes))
        .route("/auth/v1/okta/:tenant/:id/lifecycle", post(handlers::workforce::lifecycle))
        .route("/auth/v1/okta/:tenant/:id/reactivate", post(handlers::workforce::reactivate))
        .route("/auth/v1/okta/:tenant/:id/publish", post(handlers::okta_publish))
        .route("/auth/v1/okta/:tenant/:id/rollback", post(handlers::okta_rollback))
        .route("/auth/v1/okta/:tenant/:id/default", post(handlers::okta_default))
        .route("/auth/v1/okta/:tenant/:id/candidate/test/handoff", post(handlers::okta_test_handoff))
        .route("/auth/v1/locks", post(handlers::create_lock))
        .route("/auth/v1/locks/:target", delete(handlers::delete_lock))
        .route(
            "/auth/v1/roles",
            post(handlers::create_role).get(handlers::list_roles),
        )
        .route("/auth/v1/roles/:name", delete(handlers::delete_role))
        .route(
            pw_authclient::workload::COLLECTION,
            get(workload_registry::list).post(workload_registry::create),
        )
        .route(
            "/auth/v1/workload/identities/:name",
            get(workload_registry::get)
                .put(workload_registry::update)
                .delete(workload_registry::delete),
        )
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
        .route("/auth/v1/ca/status", get(handlers::ca_status))
        .route(
            "/auth/v1/audit",
            get(handlers::search_audit).post(handlers::ingest_audit),
        )
        .route(
            "/auth/v1/audit/releases/check",
            post(handlers::audit_release_check),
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
        .layer(axum::middleware::from_fn(enforce_workload_purpose))
        .with_state(state)
}

/// Hex SHA-256 of a token's plaintext (returned to joiners to detect token rotation).
pub(crate) fn token_hash(token: &str) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, token.as_bytes());
    hex::encode(digest.as_ref())
}

#[cfg(test)]
mod tests {
    #[path = "../../../../test/okta/rust_fixture.rs"]
    pub(crate) mod fixture;
    use super::*;
    mod generic_workforce;
    mod workforce_acceptance;
    use base64::Engine;
    use pw_backend::MemoryBackend;
    use pw_ca::{CaType, CertAuthority, Encryptor, Issuer, TlsCertReq};
    use pw_credentials::{BotInstance, BotRecord, CredentialAuthorityDeps, TtlCaps};
    use pw_identity::parse_cert_der;
    use pw_inventory::BackendRegistry;
    use pw_join::{AllowedToken, TokenValidator};
    use pw_locks::BackendLockStore;
    use pw_test_support::{required, TestResult};
    use pw_websession::SessionManager;
    use std::time::SystemTime;
    const SCIM_TEST_TOKEN: &str = "scim-test-token";
    use tower::ServiceExt;

    mod accounts;
    mod app_action;
    mod direct_ssh;
    mod egress;
    mod headless;
    mod hosts;
    mod join;
    mod kube_action;
    mod mfa;
    mod workload_control;
    mod workload_enrollment;
    mod workload_live;
    mod workload_registry;
    mod workload_release;

    fn viewer_role() -> pw_rbac::Role {
        pw_rbac::Role {
            name: "viewer".into(),
            allow: vec![pw_rbac::Rule {
                resources: vec![pw_rbac::ResourceKind::App],
                actions: vec![pw_rbac::Action::Read],
                labels: pw_rbac::LabelSelector::default(),
            }],
            deny: Vec::new(),
            session_ttl: None,
            delegated_step_up: Vec::new(),
            require_mfa: false,
        }
    }

    pub(super) async fn build() -> TestResult<(Arc<AuthState>, Arc<CertAuthority>)> {
        build_state(true).await
    }

    pub(super) async fn build_app() -> TestResult<(Arc<AuthState>, Arc<CertAuthority>)> {
        let (state, ca) = build_state(true).await?;
        pw_adminops::relays::provision_relay(
            &state.backend,
            &state.audit,
            "fixture",
            pw_adminops::relays::ProvisionRelayReq {
                node_name: "grafana-relay".into(),
                roles: vec!["node".into()],
                apps: vec![pw_adminops::relays::AppEntryDto {
                    name: "grafana".into(),
                    uri: "http://127.0.0.1:3000".into(),
                    tcp_ports: Vec::new(),
                    tls_ca_pems: Vec::new(),
                    cluster_hostname: None,
                    required_roles: vec!["viewer".into()],
                }],
                ttl_secs: 3600,
            },
            &pw_adminops::relays::ProxyParams {
                proxy_addr: "proxy:443".into(),
                proxy_sni: "proxy".into(),
            },
            "app-fixture-relay",
            Vec::new(),
        )
        .await?;
        Ok((state, ca))
    }

    async fn build_state(persistent_ca: bool) -> TestResult<(Arc<AuthState>, Arc<CertAuthority>)> {
        build_state_webauthn(persistent_ca, None, None).await
    }

    /// As [`build_state`], but with an optional WebAuthn manager override so a test can inject a stub
    /// that isolates step-up issuance wiring from real WebAuthn crypto (which pw-webauthn tests), and
    /// an optional Kubernetes delegated-join token so a test can exercise the `kubernetes` join method.
    fn fixture_roles() -> Vec<pw_rbac::Role> {
        use pw_rbac::{Action, ResourceKind, Role, Rule};
        let app_read = Rule {
            resources: vec![ResourceKind::App],
            actions: vec![Action::Read],
            labels: pw_rbac::LabelSelector::default(),
        };
        [
            "app",
            "relay",
            "kube-user",
            "kube-relay",
            "pathway-user",
            "pathways-orchestrator",
        ]
        .into_iter()
        .map(|name| Role {
            name: name.into(),
            allow: if name == "app" {
                vec![app_read.clone()]
            } else {
                Vec::new()
            },
            deny: Vec::new(),
            session_ttl: None,
            delegated_step_up: Vec::new(),
            require_mfa: false,
        })
        .collect()
    }
    async fn build_state_webauthn_inner(
        backend: Arc<dyn Backend>,
        persistent_ca: bool,
        webauthn_override: Option<Arc<dyn pw_webauthn::Manager>>,
        k8s_join: Option<Arc<pw_join::K8sJoinToken>>,
    ) -> TestResult<(
        Arc<AuthState>,
        Arc<CertAuthority>,
        Arc<pw_websession::Manager>,
    )> {
        let audit: Arc<dyn pw_audit::Log> = Arc::new(pw_audit::BackendLog::new(backend.clone()));
        let k8s_join = match k8s_join {
            Some(token) => Some(Arc::new(
                token
                    .as_ref()
                    .clone()
                    .bind(
                        backend.clone(),
                        audit.clone(),
                        "auth-fixture-kubernetes",
                        "fixture",
                    )
                    .await?,
            )),
            None => {
                pw_join::K8sJoinToken::disable(
                    backend.clone(),
                    audit.clone(),
                    "auth-fixture-kubernetes-disabled",
                    "fixture",
                )
                .await?;
                None
            }
        };
        let ca = Arc::new(
            CertAuthority::load_or_init(
                "test",
                Encryptor::from_master(b"unit-key")?,
                backend.clone(),
                audit.clone(),
            )
            .await?,
        );
        let tokens = vec![
            AllowedToken::from_plaintext("nodetok", vec!["node".into()], 4)?
                .authorize(
                    backend.clone(),
                    audit.clone(),
                    "auth-fixture-node",
                    "fixture",
                )
                .await?,
            AllowedToken::from_plaintext("bottok", vec!["bot".into()], 4)?
                .with_impersonate(vec!["viewer".into()])
                .authorize(
                    backend.clone(),
                    audit.clone(),
                    "auth-fixture-bot",
                    "fixture",
                )
                .await?,
        ];
        let validator = Arc::new(TokenValidator::new(tokens, backend.clone()));
        let roles =
            pw_rbac::BackendRoleStore::new(backend.clone(), audit.clone(), fixture_roles()).await?;
        let editable_roles: Arc<dyn pw_rbac::RoleStore> = roles.clone();
        pw_adminops::roles::put(
            &editable_roles,
            &audit,
            "fixture",
            viewer_role(),
            "auth-fixture-viewer",
            Vec::new(),
        )
        .await?;
        let locks = Arc::new(BackendLockStore::new(backend.clone()).await?);
        let web_users = Arc::new(pw_webuser::WebUserStore::new(
            backend.clone(),
            4,
            audit.clone(),
        )?);
        let providers = Arc::new(pw_sso::registry::ProviderRegistry::new());
        let session_policy = Arc::new(ControlPlaneSessionPolicy {
            cluster: "test".into(),
            roles: roles.clone(),
            locks: locks.clone(),
            web_users: web_users.clone(),
            providers,
            connectors: pw_sso::registry::ConnectorStore::new(backend.clone(), audit.clone())?,
            scim: pw_scim::ScimStore::new(backend.clone(), audit.clone())?,
            static_connectors: Arc::new(Vec::new()),
            group_role_bindings: Default::default(),
            max_ttl: Duration::from_secs(12 * 3600),
        });
        let web_sessions = Arc::new(pw_websession::Manager::new(
            backend.clone(),
            ca.clone(),
            "test",
            audit.clone(),
            session_policy,
        )?);
        web_sessions.activate_remediation(None).await?;
        let checker = roles.checker();
        let trust = Arc::new(pw_federation::TrustStore::new(backend.clone()));
        let credentials = Arc::new(CredentialAuthority::new(CredentialAuthorityDeps {
            web_sessions: Some(web_sessions.clone()),
            ca: ca.clone(),
            backend: backend.clone(),
            audit: audit.clone(),
            locks: locks.clone(),
            roles: roles.clone(),
            checker: checker.clone(),
            trust: trust.clone(),
            cluster: "test".into(),
            caps: TtlCaps::default(),
        })?);
        let state = Arc::new(AuthState {
            workload_bot_profiles: std::collections::BTreeMap::new(),
            workload_trust_domain: None,
            workload_issuer_requested: false,
            ca: ca.clone(),
            trust,
            fed_tokens: Arc::new(pw_federation::FederationTokens::new(backend.clone())),
            persistent_ca,
            proxy_public_addr: "proxy:443".into(),
            proxy_sni: "proxy".into(),
            kube_endpoint: None,
            k8s_join,
            validator,
            rate: Arc::new(RateLimiter::new(0, Duration::from_secs(60))),
            locks: locks.clone(),
            providers: Arc::new(pw_sso::registry::ProviderRegistry::new()),
            workforce_readers: Default::default(),
            generic_workforce: Default::default(),
            entra_workforce: Default::default(),
            aws_assignments: Default::default(),
            assignment_writers: Arc::new(Default::default()),
            registry: Arc::new(BackendRegistry::new(backend.clone())),
            webauthn: webauthn_override.unwrap_or_else(|| {
                Arc::new(pw_webauthn::BackendManager::new(
                    backend.clone(),
                    "cluster.example.com",
                    audit.clone(),
                    pw_webauthn::UserVerification::Required,
                ))
            }),
            scim_token: Some(SCIM_TEST_TOKEN.into()),
            scim_credentials: Default::default(),
            backend,
            audit,
            web_sessions: web_sessions.clone(),
            group_role_bindings: {
                let mut m = std::collections::BTreeMap::new();
                m.insert("engineering".to_string(), vec!["dev".to_string()]);
                m
            },
            cluster: "test".into(),
            sso_routing: Arc::new(pw_config::SsoRoutingConfig::default()),
            app_proxy_peers: None,
            recovery_peers: None,
            credentials,
            join_cert_ttl: Duration::from_secs(12 * 3600),
            pathways: None,
            checker,
            roles,
        });
        Ok((state, ca, web_sessions))
    }
    async fn build_state_webauthn(
        persistent_ca: bool,
        webauthn_override: Option<Arc<dyn pw_webauthn::Manager>>,
        k8s_join: Option<Arc<pw_join::K8sJoinToken>>,
    ) -> TestResult<(Arc<AuthState>, Arc<CertAuthority>)> {
        let (state, ca, _) = build_state_webauthn_inner(
            MemoryBackend::new(),
            persistent_ca,
            webauthn_override,
            k8s_join,
        )
        .await?;
        Ok((state, ca))
    }

    async fn seed_web_user(
        state: &Arc<AuthState>,
        username: &str,
        roles: Vec<String>,
    ) -> TestResult<Arc<pw_webuser::WebUserStore>> {
        let users = Arc::new(pw_webuser::WebUserStore::new(
            state.backend.clone(),
            4,
            state.audit.clone(),
        )?);
        users
            .put(
                username,
                roles,
                "fixture-password",
                "fixture",
                &format!("auth-fixture-user-{username}"),
                Vec::new(),
            )
            .await?;
        Ok(users)
    }
    async fn make_sessions(
        backend: Arc<dyn pw_backend::Backend>,
        ca: Arc<CertAuthority>,
        audit: Arc<dyn pw_audit::Log>,
        roles: Arc<pw_rbac::BackendRoleStore>,
        locks: Arc<dyn pw_locks::LockStore>,
        providers: Arc<pw_sso::registry::ProviderRegistry>,
    ) -> TestResult<Arc<pw_websession::Manager>> {
        let policy = Arc::new(ControlPlaneSessionPolicy {
            cluster: "test".into(),
            roles,
            locks,
            web_users: Arc::new(pw_webuser::WebUserStore::new(
                backend.clone(),
                4,
                audit.clone(),
            )?),
            providers,
            connectors: pw_sso::registry::ConnectorStore::new(backend.clone(), audit.clone())?,
            scim: pw_scim::ScimStore::new(backend.clone(), audit.clone())?,
            static_connectors: Arc::new(Vec::new()),
            group_role_bindings: Default::default(),
            max_ttl: Duration::from_secs(12 * 3600),
        });
        let manager_backend = backend.clone();
        let sessions = Arc::new(pw_websession::Manager::new(
            manager_backend,
            ca,
            "test",
            audit,
            policy,
        )?);
        sessions.activate_remediation(None).await?;
        Ok(sessions)
    }

    /// Build an auth state with the Pathways orchestrator wired in (mock backend, immediate
    /// readiness). Shares the same backend/locks/CA as the rest of the auth state.
    async fn build_with_pathways() -> TestResult<(Arc<AuthState>, Arc<CertAuthority>)> {
        build_with_pathway_read_policy(false).await
    }

    async fn build_with_pathway_read_policy(protect: bool) -> TestResult<(Arc<AuthState>, Arc<CertAuthority>)> {
        use pw_pathways::{BackendRegistry as VmRegistry, MockBackend};
        use pw_pathways_svc::{
            ImmediateReadiness, Orchestrator, OrchestratorDeps, PathwayPolicy, PathwayStore,
        };

        let backend = MemoryBackend::new();
        let audit: Arc<dyn pw_audit::Log> = Arc::new(pw_audit::BackendLog::new(backend.clone()));
        let ca = Arc::new(
            CertAuthority::load_or_init(
                "test",
                Encryptor::from_master(b"unit-key")?,
                backend.clone(),
                audit.clone(),
            )
            .await?,
        );
        let locks = Arc::new(BackendLockStore::new(backend.clone()).await?);

        let mut vm_registry = VmRegistry::new();
        vm_registry.register(Arc::new(MockBackend::new("mock")));

        let mut role = pw_rbac::Role {
            name: "pathway-user".into(),
            allow: vec![
                pw_rbac::Rule {
                    resources: vec![pw_rbac::ResourceKind::Pathway],
                    actions: vec![
                        pw_rbac::Action::Create,
                        pw_rbac::Action::Read,
                        pw_rbac::Action::Write,
                        pw_rbac::Action::Delete,
                        pw_rbac::Action::List,
                    ],
                    labels: pw_rbac::LabelSelector({
                        let mut m = std::collections::BTreeMap::new();
                        m.insert("owner".into(), "{{internal.username}}".into());
                        m
                    }),
                },
                pw_rbac::Rule {
                    resources: vec![pw_rbac::ResourceKind::Database],
                    actions: vec![pw_rbac::Action::Connect],
                    labels: Default::default(),
                },
            ],
            deny: Vec::new(),
            session_ttl: None,
            delegated_step_up: if protect { vec![pw_rbac::Rule {
                resources: vec![pw_rbac::ResourceKind::Pathway],
                actions: vec![pw_rbac::Action::Read],
                labels: Default::default(),
            }] } else { vec![] },
            require_mfa: false,
        };
        if protect {
            use pw_rbac::{Action, ResourceKind, Rule};
            role.allow.push(Rule {
                resources: vec![ResourceKind::App, ResourceKind::KubeCluster],
                actions: vec![Action::Read], labels: Default::default(),
            });
            for (resource, action) in [(ResourceKind::Node, Action::Ssh), (ResourceKind::App, Action::Connect), (ResourceKind::KubeCluster, Action::Connect)] {
                let rule = Rule { resources: vec![resource], actions: vec![action], labels: Default::default() };
                role.allow.push(rule.clone());
                role.delegated_step_up.push(rule);
            }
            role.delegated_step_up.push(Rule {
                resources: vec![ResourceKind::Database],
                actions: vec![Action::Connect], labels: Default::default(),
            });
        }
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
        let roles =
            pw_rbac::BackendRoleStore::new(backend.clone(), audit.clone(), vec![role]).await?;
        let trust = Arc::new(pw_federation::TrustStore::new(backend.clone()));
        let providers = Arc::new(pw_sso::registry::ProviderRegistry::new());
        let web_sessions = make_sessions(
            backend.clone(),
            ca.clone(),
            audit.clone(),
            roles.clone(),
            locks.clone(),
            providers.clone(),
        )
        .await?;
        let credentials = Arc::new(CredentialAuthority::new(CredentialAuthorityDeps {
            web_sessions: Some(web_sessions.clone()),
            ca: ca.clone(),
            backend: backend.clone(),
            audit: audit.clone(),
            locks: locks.clone(),
            roles: roles.clone(),
            checker: roles.checker(),
            trust: trust.clone(),
            cluster: "test".into(),
            caps: TtlCaps::default(),
        })?);
        let orch = Arc::new(Orchestrator::new(OrchestratorDeps {
            admission: pw_pathways_svc::AdmissionPolicy::Development,
            profile_config_checks: Vec::new(),
            backends: vm_registry,
            store: PathwayStore::new(backend.clone(), audit.clone()),
            rbac: roles.checker(),
            locks: locks.clone(),
            audit: audit.clone(),
            delegator: credentials.clone(),
            readiness: Arc::new(ImmediateReadiness),
            policy: PathwayPolicy::from_config(&cfg)?,
            proxy_addr: "proxy:443".into(),
            proxy_sni: "proxy".into(),
            readiness_timeout: Duration::from_millis(200),
            default_backend: Some("mock".into()),
            config: None,
        }));

        let validator = Arc::new(TokenValidator::new(vec![], backend.clone()));
        let state = Arc::new(AuthState {
            workload_bot_profiles: std::collections::BTreeMap::new(),
            workload_trust_domain: None,
            workload_issuer_requested: false,
            ca: ca.clone(),
            trust,
            fed_tokens: Arc::new(pw_federation::FederationTokens::new(backend.clone())),
            persistent_ca: true,
            proxy_public_addr: "proxy:443".into(),
            proxy_sni: "proxy".into(),
            kube_endpoint: Some(KubeEndpoint { cluster: "workloads".into(), public_addr: "kube:443".into() }),
            k8s_join: None,
            validator,
            rate: Arc::new(RateLimiter::new(0, Duration::from_secs(60))),
            providers,
            workforce_readers: Default::default(),
            generic_workforce: Default::default(),
            entra_workforce: Default::default(),
            aws_assignments: Default::default(),
            assignment_writers: Arc::new(Default::default()),
            locks,
            registry: Arc::new(BackendRegistry::new(backend.clone())),
            webauthn: Arc::new(pw_webauthn::BackendManager::new(
                backend.clone(),
                "cluster.example.com",
                audit.clone(),
                pw_webauthn::UserVerification::Required,
            )),
            scim_token: Some(SCIM_TEST_TOKEN.into()),
            scim_credentials: Default::default(),
            backend,
            audit,
            web_sessions,
            group_role_bindings: Default::default(),
            cluster: "test".into(),
            sso_routing: Arc::new(pw_config::SsoRoutingConfig::default()),
            app_proxy_peers: None,
            recovery_peers: None,
            credentials,
            join_cert_ttl: Duration::from_secs(12 * 3600),
            pathways: Some(orch),
            checker: roles.checker(),
            roles,
        });
        Ok((state, ca))
    }

    async fn ssh_source(
        ca: &CertAuthority,
        username: &str,
        roles: Vec<String>,
        logins: Option<Vec<String>>,
    ) -> TestResult<pw_identity::TransportContext> {
        let traits = logins
            .map(|logins| [("logins".into(), logins)].into())
            .unwrap_or_default();
        let pair = ca
            .issue_tls(TlsCertReq {
                host_binding: None,
                operation_id: format!("ssh-source-{}", pw_adminops::random_token()?),
                actor: "system".into(),
                expires: None,
                username: username.into(),
                roles,
                traits,
                cluster: "test".into(),
                ttl: Duration::from_secs(120),
                renewable: false,
                bot_name: None,
                pinned_ip: None,
                route_to_app: None,
                route_to_database: None,
                route_to_cluster: None,
                bot_instance: None,
                generation: None,
                mfa_verified: false,
                checks: Vec::new(),
            })
            .await?;
        transport_from_pair(ca, &pair.cert_pem, &pair.key_pem).await
    }

    #[tokio::test]
    async fn ssh_user_principals_are_checked_deeply_and_bounded_by_parent() -> TestResult {
        let (state, ca) = build().await?;
        let source = ssh_source(
            &ca,
            "alice",
            vec!["viewer".into()],
            Some(vec!["alice".into(), "bob".into()]),
        )
        .await?;
        let context = required(source.auth_context().cloned(), "verified SSH source")?;
        let mut request = post("/auth/v1/issue/ssh", serde_json::json!({}))?;
        request.extensions_mut().insert(source);
        let (status, body) = send(&state, request).await?;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        let pair: serde_json::Value = serde_json::from_slice(&body)?;
        let certificate = ssh_key::Certificate::from_openssh(required(
            pair["cert"].as_str(),
            "SSH certificate",
        )?)?;
        assert_eq!(certificate.valid_principals(), ["alice"]);
        assert!(
            certificate.valid_before()
                <= context
                    .expires_at()
                    .duration_since(std::time::UNIX_EPOCH)?
                    .as_secs()
        );

        let authority = state.credentials.bind(&context)?;
        let request = |operation: &str, principals: Vec<String>| pw_ca::SshUserReq {
            operation_id: operation.into(),
            actor: "alice".into(),
            username: "alice".into(),
            principals,
            ttl: Duration::from_secs(86400),
            expires: None,
            checks: Vec::new(),
        };
        let alternate = authority
            .derive_ssh_user(request("allowed-alternate", vec!["bob".into()]))
            .await?;
        let certificate = ssh_key::Certificate::from_openssh(&alternate.cert_pem)?;
        assert_eq!(certificate.valid_principals(), ["bob"]);
        assert!(
            certificate.valid_before()
                <= context
                    .expires_at()
                    .duration_since(std::time::UNIX_EPOCH)?
                    .as_secs()
        );
        assert!(authority
            .derive_ssh_user(request(
                "mixed-escalation",
                vec!["alice".into(), "root".into()]
            ))
            .await
            .is_err());
        assert!(authority
            .derive_ssh_user(request("empty-principal", vec![String::new()]))
            .await
            .is_err());
        Ok(())
    }

    #[tokio::test]
    async fn ssh_user_missing_login_policy_cannot_default_into_authority() -> TestResult {
        let (state, ca) = build().await?;
        let source = ssh_source(&ca, "alice", vec!["viewer".into()], None).await?;
        let mut request = post("/auth/v1/issue/ssh", serde_json::json!({}))?;
        request.extensions_mut().insert(source);
        assert_eq!(send(&state, request).await?.0, StatusCode::FORBIDDEN);
        Ok(())
    }

    #[tokio::test]
    async fn ssh_host_principals_are_bound_to_the_verified_node() -> TestResult {
        let (state, ca) = build().await?;
        let source = ssh_source(&ca, "node-1", vec!["node".into()], None).await?;
        let context = required(source.auth_context().cloned(), "verified node")?;
        let request = |operation: &str, principals: Vec<String>| pw_ca::SshHostReq {
            operation_id: operation.into(),
            actor: "node-1".into(),
            node_name: "node-1".into(),
            principals,
            ttl: Duration::from_secs(86400),
            expires: None,
            checks: Vec::new(),
        };
        let pair = state
            .credentials
            .bind(&context)?
            .derive_ssh_host(request("reviewed-node", Vec::new()))
            .await?;
        let certificate = ssh_key::Certificate::from_openssh(&pair.cert_pem)?;
        assert_eq!(certificate.valid_principals(), ["node-1"]);
        assert!(
            certificate.valid_before()
                <= context
                    .expires_at()
                    .duration_since(std::time::UNIX_EPOCH)?
                    .as_secs()
        );
        assert!(state
            .credentials
            .bind(&context)?
            .derive_ssh_host(request(
                "foreign-node",
                vec!["node-1".into(), "node-2".into()]
            ))
            .await
            .is_err());
        let user_source = ssh_source(&ca, "node-1", vec!["viewer".into()], None).await?;
        let user_context = required(
            user_source.auth_context().cloned(),
            "verified ordinary user",
        )?;
        assert!(state
            .credentials
            .bind(&user_context)?
            .derive_ssh_host(request("user-as-host", Vec::new()))
            .await
            .is_err());
        let mut renamed = request("renamed-node", vec!["node-2".into()]);
        renamed.node_name = "node-2".into();
        assert!(state
            .credentials
            .bind(&context)?
            .derive_ssh_host(renamed)
            .await
            .is_err());
        assert!(state
            .credentials
            .bind(&context)?
            .derive_ssh_host(request("wildcard-node", vec!["*".into()]))
            .await
            .is_err());
        Ok(())
    }

    /// Issue a test cert and complete a real mTLS handshake, returning immutable transport proof.
    async fn verified_cert(
        ca: &CertAuthority,
        username: &str,
        roles: Vec<String>,
        renewable: bool,
        bot_name: Option<String>,
    ) -> TestResult<pw_identity::TransportContext> {
        let pair = ca
            .issue_tls(TlsCertReq {
                host_binding: None,
                operation_id: format!("test-cert-{}", pw_adminops::random_token()?),
                actor: "system".into(),
                expires: None,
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
                checks: vec![],
            })
            .await?;
        verified_identity(ca, &pair.cert_pem, &pair.key_pem).await
    }

    async fn verified_identity(
        ca: &CertAuthority,
        cert_pem: &str,
        key_pem: &str,
    ) -> TestResult<pw_identity::TransportContext> {
        let server = ca
            .issue_tls(TlsCertReq {
                host_binding: None,
                operation_id: format!("test-server-{}", pw_adminops::random_token()?),
                actor: "system".into(),
                expires: None,
                username: "proxy".into(),
                roles: vec!["proxy".into()],
                traits: Default::default(),
                cluster: "test".into(),
                ttl: Duration::from_secs(3600),
                renewable: false,
                bot_name: None,
                pinned_ip: None,
                route_to_app: None,
                route_to_cluster: None,
                bot_instance: None,
                generation: None,
                mfa_verified: false,
                route_to_database: None,
                checks: vec![],
            })
            .await?;
        let roots = ca.ca_certs(pw_ca::CaType::Tls).await?;
        let server_cfg =
            pw_tls::server_config(&server.cert_pem, &server.key_pem, &roots, &[b"http/1.1"])?;
        let client_cfg = pw_tls::client_config(&roots, Some((cert_pem, key_pem)), &[b"http/1.1"])?;
        pw_test_support::transport_context(
            server_cfg,
            client_cfg,
            "proxy",
            Some("127.0.0.1".parse()?),
        )
        .await
    }
    pub(super) async fn transport_from_pair(
        ca: &CertAuthority,
        cert_pem: &str,
        key_pem: &str,
    ) -> TestResult<pw_identity::TransportContext> {
        let server = ca
            .issue_tls(TlsCertReq {
                host_binding: None,
                operation_id: format!("test-server-{}", pw_adminops::random_token()?),
                actor: "system".into(),
                expires: None,
                username: "proxy".into(),
                roles: vec!["proxy".into()],
                traits: Default::default(),
                cluster: "test".into(),
                ttl: Duration::from_secs(3600),
                renewable: false,
                bot_name: None,
                pinned_ip: None,
                route_to_app: None,
                route_to_cluster: None,
                bot_instance: None,
                generation: None,
                mfa_verified: false,
                route_to_database: None,
                checks: vec![],
            })
            .await?;
        let roots = ca.ca_certs(pw_ca::CaType::Tls).await?;
        pw_test_support::transport_context(
            pw_tls::server_config(&server.cert_pem, &server.key_pem, &roots, &[b"http/1.1"])?,
            pw_tls::client_config(&roots, Some((cert_pem, key_pem)), &[b"http/1.1"])?,
            "proxy",
            Some("127.0.0.1".parse()?),
        )
        .await
    }

    fn request() -> TestResult<http::request::Builder> {
        Ok(http::Request::builder().header("idempotency-key", pw_adminops::random_token()?))
    }

    pub(super) fn post(uri: &str, body: serde_json::Value) -> TestResult<http::Request<axum::body::Body>> {
        Ok(request()?
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json")
            .body(axum::body::Body::from(serde_json::to_vec(&body)?))?)
    }
    fn scim_req(
        method: &str,
        uri: &str,
        body: Option<serde_json::Value>,
    ) -> TestResult<http::Request<axum::body::Body>> {
        Ok(request()?
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {SCIM_TEST_TOKEN}"))
            .header("content-type", "application/json")
            .body(match body {
                Some(body) => axum::body::Body::from(serde_json::to_vec(&body)?),
                None => axum::body::Body::empty(),
            })?)
    }
    fn post_with_key(
        uri: &str,
        key: &str,
        body: serde_json::Value,
    ) -> TestResult<http::Request<axum::body::Body>> {
        Ok(http::Request::builder()
            .method("POST")
            .uri(uri)
            .header("idempotency-key", key)
            .header("content-type", "application/json")
            .body(axum::body::Body::from(serde_json::to_vec(&body)?))?)
    }

    pub(super) async fn send(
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
    async fn raw_certificate_header_is_not_authority() -> TestResult {
        let (state, ca) = build().await?;
        let pair = ca
            .issue_tls(TlsCertReq {
                host_binding: None,
                operation_id: format!("raw-header-{}", pw_adminops::random_token()?),
                actor: "system".into(),
                expires: None,
                username: "admin".into(),
                roles: vec!["admin".into()],
                traits: Default::default(),
                cluster: "test".into(),
                ttl: Duration::from_secs(3600),
                renewable: false,
                bot_name: None,
                pinned_ip: None,
                route_to_app: None,
                route_to_cluster: None,
                bot_instance: None,
                generation: None,
                mfa_verified: false,
                route_to_database: None,
                checks: vec![],
            })
            .await?;
        let raw =
            base64::engine::general_purpose::STANDARD.encode(pw_ca::pem_to_der(&pair.cert_pem)?);
        let req = request()?
            .method("GET")
            .uri("/auth/v1/roles")
            .header("x-pathward-verified-cert", raw)
            .body(axum::body::Body::empty())?;
        assert_eq!(send(&state, req).await?.0, StatusCode::UNAUTHORIZED);
        Ok(())
    }

    #[tokio::test]
    async fn okta_enrollment_requires_scoped_cert_and_keeps_draft_inactive() -> TestResult {
        use serde_json::json;
        let (state, ca) = build().await?;
        let role = serde_json::from_value(json!({
            "name": "okta-enroll",
            "allow": [{"resources": ["okta_integration"], "actions": ["okta_publish", "okta_test"],
                       "labels": {"tenant": "offline", "integration": "workforce"}}]
        }))?;
        pw_adminops::roles::put(&state.roles, &state.audit, "fixture", role, "create-enroll-role", vec![]).await?;
        let scoped = verified_cert(&ca, "operator", vec!["okta-enroll".into()], false, None).await?;
        let admin = verified_cert(&ca, "admin", vec!["admin".into()], false, None).await?;
        let req = |cert: &pw_identity::TransportContext, method: &str, path: &str, body: &serde_json::Value, op: &str| -> TestResult<_> {
            Ok(request()?.method(method).uri(path).extension(cert.clone())
                .header("content-type", "application/json").header("idempotency-key", op)
                .body(axum::body::Body::from(serde_json::to_vec(body)?))?)
        };
        let path = "/auth/v1/okta/offline/workforce";
        let input = json!({"org_id":"org", "org_origin":"https://okta.test", "workforce_app_id":"app"});
        assert_eq!(send(&state, req(&admin, "POST", path, &input, "admin-denied")?).await?.0, StatusCode::FORBIDDEN);
        assert_eq!(send(&state, req(&scoped, "GET", "/auth/v1/okta/other/workforce", &json!(null), "other")?).await?.0, StatusCode::FORBIDDEN);
        let (code, body) = send(&state, req(&scoped, "POST", path, &input, "enroll")?).await?;
        assert_eq!(code, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        let created: pw_adminops::okta::Projection = serde_json::from_slice(&body)?;
        assert!(!created.enabled);
        let mut draft = json!({"expected_revision":created.revision, "resource":{
            "schema_version":1, "revision":0, "name":"workforce", "kind":"okta_oidc",
            "issuer":"https://okta.test", "client_id":"app", "client_secret":"inline-not-allowed",
            "redirect_uri":"https://proxy.test/web/sso/workforce/callback", "client_authentication":"client_secret_basic",
            "mappings":[{"claim":"groups","value":"operators","roles":["viewer"]}]
        }});
        let candidate = format!("{path}/candidate");
        assert_eq!(send(&state, req(&scoped, "PUT", &candidate, &draft, "inline")?).await?.0, StatusCode::BAD_REQUEST);
        draft["resource"]["client_secret"] = json!("env:WORKFORCE_SECRET");
        let (code, body) = send(&state, req(&scoped, "PUT", &candidate, &draft, "draft")?).await?;
        assert_eq!(code, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        assert_eq!(send(&state, req(&scoped, "PUT", &candidate, &draft, "stale")?).await?.0, StatusCode::CONFLICT);
        let (code, body) = send(&state, req(&scoped, "GET", path, &json!(null), "status")?).await?;
        assert_eq!(code, StatusCode::OK);
        assert!(!String::from_utf8_lossy(&body).contains("WORKFORCE_SECRET"));
        let status: pw_adminops::okta::Projection = serde_json::from_slice(&body)?;
        assert_eq!(status.candidate_revision, Some(created.revision + 1));
        assert!(status.active_revision.is_none() && !status.enabled && !status.default);
        Ok(())
    }

    #[tokio::test]
    async fn unsupported_role_restrictions_are_not_published() -> TestResult {
        let (state, ca) = build().await?;
        let admin = verified_cert(&ca, "admin", vec!["admin".into()], false, None).await?;
        let valid = serde_json::json!({
            "name": "restricted",
            "allow": [{"resources": ["node"], "actions": ["ssh"]}]
        });
        let mut with_option = valid.clone();
        with_option["options"] = serde_json::json!({"require_session_mfa": true});
        let mut with_predicate = valid;
        with_predicate["allow"][0]["where"] = serde_json::json!("restricted predicate");
        for body in [with_option, with_predicate] {
            let mut req = post("/auth/v1/roles", body)?;
            req.extensions_mut().insert(admin.clone());
            assert_eq!(send(&state, req).await?.0, StatusCode::UNPROCESSABLE_ENTITY);
        }
        let list = request()?.method("GET").uri("/auth/v1/roles").extension(admin)
            .body(axum::body::Body::empty())?;
        let (status, body) = send(&state, list).await?;
        assert_eq!(status, StatusCode::OK);
        assert!(!serde_json::from_slice::<Vec<pw_rbac::Role>>(&body)?
            .iter().any(|role| role.name == "restricted"));
        Ok(())
    }

    #[tokio::test]
    async fn role_endpoints_admin_gated_and_roundtrip() -> TestResult {
        let (state, ca) = build().await?;
        let admin = verified_cert(&ca, "admin", vec!["admin".into()], false, None).await?;
        let viewer = verified_cert(&ca, "joe", vec!["viewer".into()], false, None).await?;
        let role_json = serde_json::json!({
            "name": "echo-access",
            "allow": [{ "resources": ["app"], "actions": ["read"] }],
        });
        let role_req = |auth: &pw_identity::TransportContext| -> TestResult<_> {
            Ok(request()?
                .method("POST")
                .uri("/auth/v1/roles")
                .extension(auth.clone())
                .header("content-type", "application/json")
                .body(axum::body::Body::from(serde_json::to_vec(&role_json)?))?)
        };

        // Helpers to probe the list/delete routes with a chosen identity.
        let list_req = |auth: &pw_identity::TransportContext| -> TestResult<_> {
            Ok(request()?
                .method("GET")
                .uri("/auth/v1/roles")
                .extension(auth.clone())
                .body(axum::body::Body::empty())?)
        };
        let del_req = |auth: &pw_identity::TransportContext, name: &str| -> TestResult<_> {
            Ok(request()?
                .method("DELETE")
                .uri(format!("/auth/v1/roles/{name}"))
                .extension(auth.clone())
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
        let audit: Arc<dyn pw_audit::Log> = Arc::new(pw_audit::BackendLog::new(backend.clone()));
        let ca = Arc::new(
            CertAuthority::load_or_init(
                "test",
                Encryptor::from_master(b"unit-key")?,
                backend.clone(),
                audit.clone(),
            )
            .await?,
        );
        let store = pw_rbac::BackendRoleStore::new(backend.clone(), audit.clone(), vec![]).await?;
        let locks = Arc::new(BackendLockStore::new(backend.clone()).await?);
        let web_sessions = make_sessions(
            backend.clone(),
            ca.clone(),
            audit.clone(),
            store.clone(),
            locks.clone(),
            Arc::new(pw_sso::registry::ProviderRegistry::new()),
        )
        .await?;
        let trust = Arc::new(pw_federation::TrustStore::new(backend.clone()));
        let credentials = Arc::new(CredentialAuthority::new(CredentialAuthorityDeps {
            web_sessions: Some(web_sessions.clone()),
            ca: ca.clone(),
            backend: backend.clone(),
            audit: audit.clone(),
            locks: locks.clone(),
            roles: store.clone(),
            checker: store.checker(),
            trust: trust.clone(),
            cluster: "test".into(),
            caps: TtlCaps::default(),
        })?);
        let state = Arc::new(AuthState {
            workload_bot_profiles: std::collections::BTreeMap::new(),
            workload_trust_domain: None,
            workload_issuer_requested: false,
            ca: ca.clone(),
            trust,
            fed_tokens: Arc::new(pw_federation::FederationTokens::new(backend.clone())),
            persistent_ca: true,
            proxy_public_addr: "proxy:443".into(),
            proxy_sni: "proxy".into(),
            kube_endpoint: None,
            k8s_join: None,
            validator: Arc::new(TokenValidator::new(vec![], backend.clone())),
            rate: Arc::new(RateLimiter::new(0, Duration::from_secs(60))),
            providers: Arc::new(pw_sso::registry::ProviderRegistry::new()),
            workforce_readers: Default::default(),
            generic_workforce: Default::default(),
            entra_workforce: Default::default(),
            aws_assignments: Default::default(),
            assignment_writers: Arc::new(Default::default()),
            locks,
            registry: Arc::new(BackendRegistry::new(backend.clone())),
            webauthn: Arc::new(pw_webauthn::BackendManager::new(
                backend.clone(),
                "cluster.example.com",
                audit.clone(),
                pw_webauthn::UserVerification::Required,
            )),
            scim_token: Some(SCIM_TEST_TOKEN.into()),
            scim_credentials: Default::default(),
            backend,
            audit,
            web_sessions,
            group_role_bindings: Default::default(),
            cluster: "test".into(),
            sso_routing: Arc::new(pw_config::SsoRoutingConfig::default()),
            app_proxy_peers: None,
            recovery_peers: None,
            credentials,
            join_cert_ttl: Duration::from_secs(12 * 3600),
            pathways: None,
            checker: store.checker(),
            roles: store.clone(),
        });
        pw_adminops::relays::provision_relay(
            &state.backend,
            &state.audit,
            "fixture",
            pw_adminops::relays::ProvisionRelayReq {
                node_name: "grafana-relay".into(),
                roles: vec!["node".into()],
                apps: vec![pw_adminops::relays::AppEntryDto {
                    name: "grafana".into(),
                    uri: "http://127.0.0.1:3000".into(),
                    tcp_ports: Vec::new(),
                    tls_ca_pems: Vec::new(),
                    cluster_hostname: None,
                    required_roles: Vec::new(),
                }],
                ttl_secs: 3600,
            },
            &pw_adminops::relays::ProxyParams {
                proxy_addr: "proxy:443".into(),
                proxy_sni: "proxy".into(),
            },
            "app-rbac-fixture-relay",
            Vec::new(),
        )
        .await?;
        Ok((state, ca, store))
    }

    #[tokio::test]
    async fn app_access_reflects_store_role_edits_live() -> TestResult {
        use pw_rbac::{Action, LabelSelector, ResourceKind, Role, Rule};
        let (state, ca, _) = build_with_app_rbac().await?;
        let auth = verified_cert(&ca, "alice", vec!["appuser".to_string()], false, None).await?;
        let body = serde_json::json!({ "app_name": "grafana" });
        let req = || -> TestResult<_> {
            Ok(request()?
                .method("POST")
                .uri("/auth/v1/issue/tls/app")
                .header("content-type", "application/json")
                .extension(auth.clone().clone())
                .body(axum::body::Body::from(serde_json::to_vec(&body)?))?)
        };

        // No allow rule for `appuser` → app access denied.
        let (status, _) = send(&state, req()?).await?;
        assert_eq!(status, StatusCode::FORBIDDEN);

        // Grant App access to `appuser` through the shared store...
        pw_adminops::roles::put(
            &state.roles,
            &state.audit,
            "alice",
            Role {
                name: "appuser".into(),
                allow: vec![Rule {
                    resources: vec![ResourceKind::App],
                    actions: vec![Action::Read],
                    labels: LabelSelector::default(),
                }],
                deny: Vec::new(),
                session_ttl: None,
                delegated_step_up: Vec::new(),
                require_mfa: false,
            },
            "test:appuser-grant",
            Vec::new(),
        )
        .await?;

        // ...and the next issuance is authorized, with no restart.
        let (status, _) = send(&state, req()?).await?;
        assert_eq!(status, StatusCode::OK);

        // Revoking the role denies again, live.
        pw_adminops::roles::delete(
            &state.roles,
            &state.audit,
            "alice",
            "appuser",
            "test:appuser-revoke",
            Vec::new(),
        )
        .await?;
        let (status, _) = send(&state, req()?).await?;
        assert_eq!(status, StatusCode::FORBIDDEN);

        Ok(())
    }

    #[tokio::test]
    async fn join_with_valid_token_returns_cert_and_roles() -> TestResult {
        let (mut state, ca) = build().await?;
        Arc::get_mut(&mut state)
            .ok_or("shared fixture state")?
            .join_cert_ttl = Duration::from_secs(60);
        let (status, body) = send(
            &state,
            post(
                "/auth/v1/join",
                serde_json::json!({"token": "nodetok", "target": {"kind": "node", "name": "n1"}}),
            )?,
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        let resp: JoinResp = serde_json::from_slice(&body)?;
        assert_eq!(resp.roles, vec!["node"]);
        assert!(resp.cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(resp.trust.live_view("test", SystemTime::now()).is_ok());
        assert_eq!(resp.token_hash.len(), 64);
        let identity = parse_cert_der(&pw_ca::pem_to_der(&resp.cert_pem)?)?;
        assert!(identity.renewable);
        assert_eq!(identity.generation, Some(1));
        assert!(identity.bot_instance.is_some());
        let transport = transport_from_pair(&ca, &resp.cert_pem, &resp.key_pem).await?;
        let (renew_status, renew_body) = send(&state, renew_req(&transport)?).await?;
        assert_eq!(renew_status, StatusCode::OK);
        let renewed: CertResp = serde_json::from_slice(&renew_body)?;
        assert_eq!(
            parse_cert_der(&pw_ca::pem_to_der(&renewed.cert_pem)?)?.generation,
            Some(2)
        );
        let renewed_identity = parse_cert_der(&pw_ca::pem_to_der(&renewed.cert_pem)?)?;
        assert!(
            renewed_identity.not_after > identity.not_after,
            "generation-authorized renewable renewal may extend the source expiry",
        );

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
        let req = request()?
            .uri(format!("/auth/v1/audit?kind={kind}"))
            .extension(admin.clone())
            .body(axum::body::Body::empty())?;
        let (status, body) = send(state, req).await?;
        assert_eq!(status, StatusCode::OK);
        Ok(serde_json::from_slice(&body)?)
    }

    #[tokio::test]
    async fn k8s_join_with_valid_jwt_grants_roles_and_audits() -> TestResult {
        let (k8s, signer) = k8s_token_and_signer(&["pathwarden:agent"], &["node", "app"])?;
        let (state, ca) = build_state_webauthn(true, None, Some(k8s)).await?;
        let jwt = sign_sa_jwt(&signer, "system:serviceaccount:pathwarden:agent")?;
        // Without an explicit relay binding the JWT authorizes only its own ServiceAccount.
        let (other, _) = send(&state, post("/auth/v1/join", serde_json::json!({
            "token": jwt, "method": "kubernetes",
            "target": {"kind": "kubernetes_service_account", "name": "agent-1"}
        }))?).await?;
        assert_eq!(other, StatusCode::FORBIDDEN);
        let (status, body) = send(
            &state,
            post(
                "/auth/v1/join",
                serde_json::json!({"token": jwt, "method": "kubernetes", "target": {"kind": "kubernetes_service_account", "name": "pathwarden:agent"}}),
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
        let (state, _ca) = build().await?;
        let (status, _) = send(
            &state,
            post(
                "/auth/v1/join",
                serde_json::json!({"token": "irrelevant", "method": "kubernetes", "target": {"kind": "kubernetes_service_account", "name": "agent-1"}}),
            )?,
        )
        .await?;
        assert_eq!(status, StatusCode::FORBIDDEN);

        Ok(())
    }

    #[tokio::test]
    async fn k8s_join_bad_jwt_denied_and_audit_omits_jwt() -> TestResult {
        let (k8s, _signer) = k8s_token_and_signer(&["pathwarden:agent"], &["node"])?;
        let (state, ca) = build_state_webauthn(true, None, Some(k8s)).await?;
        let garbage = "not.a.valid.jwt";
        let (status, _) = send(
            &state,
            post(
                "/auth/v1/join",
                serde_json::json!({"token": garbage, "method": "kubernetes", "target": {"kind": "kubernetes_service_account", "name": "agent-1"}}),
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
        let (state, _ca) = build_state_webauthn(true, None, Some(k8s)).await?;
        let (status, body) = send(
            &state,
            post(
                "/auth/v1/join",
                serde_json::json!({"token": "nodetok", "target": {"kind": "node", "name": "n1"}}),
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
        let (state, _ca) = build().await?;
        let (status, _body) = send(
            &state,
            post(
                "/auth/v1/join",
                serde_json::json!({"token": "bottok", "target": {"kind": "bot", "name": "ci-bot"}}),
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
        let (state, _ca) = build().await?;
        let (status, body) = send(
            &state,
            post(
                "/auth/v1/join",
                serde_json::json!({"token": "bottok", "target": {"kind": "bot", "name": "ci-bot"}}),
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
            .get(&pw_credentials::bot_instance_key("ci-bot", &instance))
            .await?;
        let rec: BotInstance = serde_json::from_slice(&item.value)?;
        assert_eq!(rec.generation, 1);
        assert_eq!(rec.bot_name, "ci-bot");

        Ok(())
    }
    async fn join_bot_cert(state: &Arc<AuthState>) -> TestResult<pw_identity::TransportContext> {
        let (status, body) = send(
            state,
            post(
                "/auth/v1/join",
                serde_json::json!({"token": "bottok", "target": {"kind": "bot", "name": "ci-bot"}}),
            )?,
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        let resp: JoinResp = serde_json::from_slice(&body)?;
        let server = state
            .ca
            .issue_tls(TlsCertReq {
                host_binding: None,
                operation_id: format!("test-server-{}", pw_adminops::random_token()?),
                actor: "system".into(),
                expires: None,
                username: "proxy".into(),
                roles: vec!["proxy".into()],
                traits: Default::default(),
                cluster: "test".into(),
                ttl: Duration::from_secs(3600),
                renewable: false,
                bot_name: None,
                pinned_ip: None,
                route_to_app: None,
                route_to_cluster: None,
                bot_instance: None,
                generation: None,
                mfa_verified: false,
                route_to_database: None,
                checks: vec![],
            })
            .await?;
        let roots = state.ca.ca_certs(pw_ca::CaType::Tls).await?;
        pw_test_support::transport_context(
            pw_tls::server_config(&server.cert_pem, &server.key_pem, &roots, &[b"http/1.1"])?,
            pw_tls::client_config(
                &roots,
                Some((&resp.cert_pem, &resp.key_pem)),
                &[b"http/1.1"],
            )?,
            "proxy",
            Some("127.0.0.1".parse()?),
        )
        .await
    }

    fn renew_req(
        context: &pw_identity::TransportContext,
    ) -> TestResult<http::Request<axum::body::Body>> {
        let mut req = request()?
            .method("POST")
            .uri("/auth/v1/issue/tls")
            .header("content-type", "application/json")
            .body(axum::body::Body::from(serde_json::to_vec(
                &serde_json::json!({"renew": true}),
            )?))?;
        req.extensions_mut().insert(context.clone());
        Ok(req)
    }
    fn renew_req_with_key(
        context: &pw_identity::TransportContext,
        key: &str,
    ) -> TestResult<http::Request<axum::body::Body>> {
        let mut req = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/issue/tls")
            .header("idempotency-key", key)
            .header("content-type", "application/json")
            .body(axum::body::Body::from(serde_json::to_vec(
                &serde_json::json!({"renew": true}),
            )?))?;
        req.extensions_mut().insert(context.clone());
        Ok(req)
    }
    #[tokio::test]
    async fn renew_advances_generation() -> TestResult {
        let (state, _ca) = build().await?;
        let cert_gen1 = join_bot_cert(&state).await?;
        let (status, body) = send(&state, renew_req(&cert_gen1)?).await?;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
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
        let (state, _ca) = build().await?;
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
        let (state, _ca) = build().await?;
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
        let (state, ca) = build().await?;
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
        let (state, _ca) = build().await?;
        let (status, _) = send(
            &state,
            post(
                "/auth/v1/join",
                serde_json::json!({"token": "wrong", "target": {"kind": "node", "name": "n1"}}),
            )?,
        )
        .await?;
        assert_eq!(status, StatusCode::FORBIDDEN);

        Ok(())
    }

    #[tokio::test]
    async fn ca_certs_returns_active_certs() -> TestResult {
        let (state, _ca) = build().await?;
        let req = request()?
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
        let (state, _ca) = build().await?;
        let (status, _) = send(&state, post("/auth/v1/issue/tls", serde_json::json!({}))?).await?;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        Ok(())
    }

    #[tokio::test]
    async fn renew_requires_renewable_cert() -> TestResult {
        let (state, ca) = build().await?;
        // Renewable, bot-instance-bound cert -> renew succeeds (a renewable cert must be instance-bound
        // for the generation counter, teleport-parity-hardening Req 1.2).
        let auth = join_bot_cert(&state).await?;
        let req = request()?
            .method("POST")
            .uri("/auth/v1/issue/tls")
            .header("content-type", "application/json")
            .extension(auth.clone())
            .body(axum::body::Body::from("{\"renew\":true}"))?;
        let (status, _) = send(&state, req).await?;
        assert_eq!(status, StatusCode::OK);

        // Non-renewable cert -> renew rejected.
        let auth2 = verified_cert(&ca, "alice", vec!["viewer".into()], false, None).await?;
        let req2 = request()?
            .method("POST")
            .uri("/auth/v1/issue/tls")
            .header("content-type", "application/json")
            .extension(auth2.clone())
            .body(axum::body::Body::from("{\"renew\":true}"))?;
        let (status2, _) = send(&state, req2).await?;
        assert_eq!(status2, StatusCode::FORBIDDEN);

        Ok(())
    }

    #[tokio::test]
    async fn locked_user_is_denied_issuance() -> TestResult {
        let (state, ca) = build().await?;
        pw_adminops::locks::create(
            &state.locks,
            &state.audit,
            "fixture",
            "alice",
            "incident",
            0,
            pw_adminops::OperationContext {
                operation_id: "test:lock-alice".to_owned(),
                checks: Vec::new(),
            },
        )
        .await?;
        let auth = verified_cert(&ca, "alice", vec!["viewer".into()], true, None).await?;
        let req = request()?
            .method("POST")
            .uri("/auth/v1/issue/tls")
            .header("content-type", "application/json")
            .extension(auth.clone())
            .body(axum::body::Body::from("{}"))?;
        let (status, _) = send(&state, req).await?;
        assert_eq!(status, StatusCode::FORBIDDEN);

        Ok(())
    }

    #[tokio::test]
    async fn ttl_is_capped_silently() -> TestResult {
        let (state, ca) = build().await?;
        // Non-renewable cert: TTL capping applies to all issuance and avoids the generation path.
        let auth = verified_cert(&ca, "alice", vec!["viewer".into()], false, None).await?;
        // Request 1000h; cap is 12h. Response is 200 (cap is silent), cert respects the cap.
        let req = request()?
            .method("POST")
            .uri("/auth/v1/issue/tls")
            .header("content-type", "application/json")
            .extension(auth.clone())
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
        let (state, ca) = build().await?;
        let admin = verified_cert(&ca, "root", vec!["admin".into()], false, None).await?;
        let req = request()?
            .method("POST")
            .uri("/auth/v1/roles")
            .extension(admin.clone())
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
        let (state, ca) = build().await?;
        pw_adminops::roles::put(
            &state.roles,
            &state.audit,
            "alice",
            pw_rbac::Role {
                name: "shortsess".into(),
                allow: Vec::new(),
                deny: Vec::new(),
                session_ttl: Some(300),
                delegated_step_up: Vec::new(),
                require_mfa: false,
            },
            "test:shortsess",
            Vec::new(),
        )
        .await?;
        let auth = verified_cert(&ca, "alice", vec!["shortsess".into()], false, None).await?;
        let req = request()?
            .method("POST")
            .uri("/auth/v1/issue/tls")
            .extension(auth.clone())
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
    async fn mfa_step_up_denied_on_bad_assertion() -> TestResult {
        // REQ-134/148: a failed assertion denies issuance (no MFA cert) and audits an auth.failure.
        let (state, ca) = build().await?; // real BackendManager: an unknown challenge fails verification.
        let auth = verified_cert(&ca, "alice", vec!["viewer".into()], false, None).await?;
        let req = request()?
            .method("POST")
            .uri("/auth/v1/issue/mfa")
            .extension(auth.clone())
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
        let (state, ca) = build_app().await?;
        let auth = verified_cert(&ca, "alice", vec!["viewer".into()], false, None).await?;
        let mut issue = post(
            "/auth/v1/issue/tls/app",
            serde_json::json!({"app_name": "grafana", "session_id": "app-session"}),
        )?;
        issue.extensions_mut().insert(auth);
        let (status, body) = send(&state, issue).await?;
        assert_eq!(status, StatusCode::OK);
        let certificate: CertResp = serde_json::from_slice(&body)?;
        let source = pw_identity::parse_cert_der(&pw_ca::pem_to_der(&certificate.cert_pem)?)?;
        let auth = transport_from_pair(&ca, &certificate.cert_pem, &certificate.key_pem).await?;
        let req = request()?
            .method("POST")
            .uri("/auth/v1/issue/jwt/app")
            .header("content-type", "application/json")
            .extension(auth.clone())
            .body(axum::body::Body::from(serde_json::to_vec(
                &serde_json::json!({"app_name": "grafana", "session_id": "app-session"}),
            )?))?;
        let (status, body) = send(&state, req).await?;
        assert_eq!(status, StatusCode::OK);
        let resp: JwtResp = serde_json::from_slice(&body)?;
        let verifier = ca.jwt_signer().await?;
        let (claims, _) = verifier
            .verify::<serde_json::Value>(&resp.token, "grafana")
            .await?;
        assert_eq!(claims["sub"], "alice");
        assert_eq!(claims["session_id"], "app-session");
        assert!(SystemTime::UNIX_EPOCH + Duration::from_secs(resp.expires_at) <= source.not_after);
        assert!(verifier
            .verify::<serde_json::Value>(&resp.token, "other-app")
            .await
            .is_err());

        Ok(())
    }

    #[tokio::test]
    async fn proxy_app_assertions_require_pinned_peer_and_verified_scoped_source() -> TestResult {
        let (mut state, ca) = build_app().await?;
        let user = verified_cert(&ca, "alice", vec!["viewer".into()], false, None).await?;
        let mut issue = post(
            "/auth/v1/issue/tls/app",
            serde_json::json!({"app_name": "grafana", "session_id": "app-session"}),
        )?;
        issue.extensions_mut().insert(user.clone());
        let (status, body) = send(&state, issue).await?;
        assert_eq!(status, StatusCode::OK);
        let certificate: CertResp = serde_json::from_slice(&body)?;
        let der = pw_ca::pem_to_der(&certificate.cert_pem)?;
        let source = pw_identity::parse_cert_der(&der)?;
        let proxy = verified_cert(&ca, "proxy", vec!["proxy".into()], false, None).await?;
        let peers = Arc::new(ProxyAssertionPeers::default());
        peers.register(pw_test_support::required(
            proxy.peer_certificate_der(),
            "verified proxy DER",
        )?)?;
        pw_test_support::required(Arc::get_mut(&mut state), "unshared fixture state")?
            .app_proxy_peers = Some(peers);
        let expiry = (SystemTime::now() + Duration::from_secs(60))
            .duration_since(SystemTime::UNIX_EPOCH)?
            .as_secs();
        let payload = serde_json::json!({
            "user_der": &der, "source_ip": "127.0.0.1",
            "route_to_app": &source.route_to_app, "expires_at": expiry,
        });
        let other_proxy = verified_cert(&ca, "proxy", vec!["proxy".into()], false, None).await?;
        let mut wrong_route = payload.clone();
        wrong_route["route_to_app"]["name"] = serde_json::json!("other-app");
        let mut forged_der = der.clone();
        *pw_test_support::required(forged_der.last_mut(), "certificate signature")? ^= 1;
        let mut forged_source = payload.clone();
        forged_source["user_der"] = serde_json::json!(forged_der);
        for (peer, payload, expected) in [
            (user, payload.clone(), StatusCode::FORBIDDEN),
            (other_proxy, payload.clone(), StatusCode::FORBIDDEN),
            (proxy.clone(), wrong_route, StatusCode::FORBIDDEN),
            (proxy.clone(), forged_source, StatusCode::UNAUTHORIZED),
        ] {
            let mut request = post("/auth/v1/issue/jwt/app/proxy", payload)?;
            request
                .headers_mut()
                .insert("x-pathward-user", "proxy".parse()?);
            request.extensions_mut().insert(peer);
            let (status, _) = send(&state, request).await?;
            assert_eq!(status, expected);
        }
        let verifier = ca.jwt_signer().await?;
        let mut previous_jti = None;
        for _ in 0..2 {
            let mut request = post("/auth/v1/issue/jwt/app/proxy", payload.clone())?;
            request.extensions_mut().insert(proxy.clone());
            let (status, body) = send(&state, request).await?;
            assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
            let response: JwtResp = serde_json::from_slice(&body)?;
            let (claims, _) = verifier
                .verify::<serde_json::Value>(&response.token, "grafana")
                .await?;
            assert_eq!(claims["sub"], "alice");
            assert_eq!(claims["app_name"], "grafana");
            assert_eq!(claims["session_id"], "app-session");
            assert!(response.expires_at <= expiry);
            assert!(
                SystemTime::UNIX_EPOCH + Duration::from_secs(response.expires_at)
                    <= source.not_after
            );
            assert!(verifier
                .verify::<serde_json::Value>(&response.token, "other-app")
                .await
                .is_err());
            if let Some(previous) = previous_jti {
                assert_ne!(
                    claims["jti"], previous,
                    "each request needs a fresh assertion"
                );
            }
            previous_jti = Some(claims["jti"].clone());
        }
        Ok(())
    }

    #[tokio::test]
    async fn impersonate_issues_nonrenewable_cert_for_permitted_roles() -> TestResult {
        let (state, ca) = build().await?;
        // Seed the bot record (permitted: viewer) via a bot join.
        let (_, join_body) = send(
            &state,
            post(
                "/auth/v1/join",
                serde_json::json!({"token": "bottok", "target": {"kind": "bot", "name": "ci-bot"}}),
            )?,
        )
        .await?;
        let joined: JoinResp = serde_json::from_slice(&join_body)?;
        let auth = transport_from_pair(&ca, &joined.cert_pem, &joined.key_pem).await?;
        let req = request()?
            .method("POST")
            .uri("/auth/v1/issue/tls/impersonate")
            .header("content-type", "application/json")
            .extension(auth.clone())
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
        let (state, ca) = build().await?;
        let auth = verified_cert(&ca, "alice", vec!["viewer".into()], false, None).await?;
        let req = request()?
            .method("POST")
            .uri("/auth/v1/issue/tls/impersonate")
            .header("content-type", "application/json")
            .extension(auth.clone())
            .body(axum::body::Body::from(serde_json::to_vec(
                &serde_json::json!({"roles": ["viewer"]}),
            )?))?;
        let (status, _) = send(&state, req).await?;
        assert_eq!(status, StatusCode::FORBIDDEN);

        Ok(())
    }

    #[tokio::test]
    async fn impersonate_rejects_roles_outside_permitted_set() -> TestResult {
        let (state, ca) = build().await?;
        let (_, join_body) = send(
            &state,
            post(
                "/auth/v1/join",
                serde_json::json!({"token": "bottok", "target": {"kind": "bot", "name": "ci-bot"}}),
            )?,
        )
        .await?;
        let joined: JoinResp = serde_json::from_slice(&join_body)?;
        let auth = transport_from_pair(&ca, &joined.cert_pem, &joined.key_pem).await?;
        let req = request()?
            .method("POST")
            .uri("/auth/v1/issue/tls/impersonate")
            .header("content-type", "application/json")
            .extension(auth.clone())
            .body(axum::body::Body::from(serde_json::to_vec(
                &serde_json::json!({"roles": ["admin"]}),
            )?))?;
        let (status, _) = send(&state, req).await?;
        assert_eq!(status, StatusCode::FORBIDDEN);

        Ok(())
    }

    #[tokio::test]
    async fn pathways_routes_404_when_disabled() -> TestResult {
        let (state, ca) = build().await?;
        let auth = verified_cert(&ca, "alice", vec!["pathway-user".into()], false, None).await?;
        let req = request()?
            .method("GET")
            .uri("/auth/v1/pathways")
            .extension(auth.clone())
            .body(axum::body::Body::empty())?;
        let (status, _) = send(&state, req).await?;
        assert_eq!(status, StatusCode::NOT_FOUND);

        Ok(())
    }

    #[tokio::test]
    async fn pathways_create_get_list_delete_roundtrip() -> TestResult {
        let (state, ca) = build_with_pathways().await?;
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
        let create = request()?
            .method("POST")
            .uri("/auth/v1/pathways")
            .header("content-type", "application/json")
            .header("idempotency-key", "test-pathway-create")
            .extension(auth.clone())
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
        let get = request()?
            .method("GET")
            .uri(format!("/auth/v1/pathways/{}", created.id))
            .extension(auth.clone())
            .body(axum::body::Body::empty())?;
        let (status, _) = send(&state, get).await?;
        assert_eq!(status, StatusCode::OK);

        // Non-owner GET is a generic denial (403), no existence disclosure (Requirement 1.6).
        let bob = verified_cert(&ca, "bob", vec!["pathway-user".into()], false, None).await?;
        let get_bob = request()?
            .method("GET")
            .uri(format!("/auth/v1/pathways/{}", created.id))
            .extension(bob.clone())
            .body(axum::body::Body::empty())?;
        let (status, _) = send(&state, get_bob).await?;
        assert_eq!(status, StatusCode::FORBIDDEN);

        let policy_uri = format!("/auth/v1/pathways/{}/egress", created.id);
        let get_policy = request()?
            .method("GET")
            .uri(&policy_uri)
            .extension(auth.clone())
            .body(axum::body::Body::empty())?;
        let (status, bytes) = send(&state, get_policy).await?;
        assert_eq!(status, StatusCode::OK);
        let initial: pw_pathways_svc::EgressPolicyView = serde_json::from_slice(&bytes)?;
        let update = pw_pathways_svc::UpdateEgressReq {
            expected_revision: initial.revision.clone(),
            policy: pw_pathways::EgressPolicy::restricted(Vec::new()),
        };
        let non_owner = http::Request::builder()
            .method("PUT")
            .uri(&policy_uri)
            .header("content-type", "application/json")
            .header("idempotency-key", "policy-update")
            .extension(bob)
            .body(axum::body::Body::from(serde_json::to_vec(&update)?))?;
        assert_eq!(send(&state, non_owner).await?.0, StatusCode::FORBIDDEN);
        let no_operation = http::Request::builder()
            .method("PUT")
            .uri(&policy_uri)
            .header("content-type", "application/json")
            .extension(auth.clone())
            .body(axum::body::Body::from(serde_json::to_vec(&update)?))?;
        assert_eq!(send(&state, no_operation).await?.0, StatusCode::BAD_REQUEST);
        let apply = http::Request::builder()
            .method("PUT")
            .uri(&policy_uri)
            .header("content-type", "application/json")
            .header("idempotency-key", "policy-update")
            .extension(auth.clone())
            .body(axum::body::Body::from(serde_json::to_vec(&update)?))?;
        assert_eq!(
            send(&state, apply).await?.0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        let get_policy = request()?
            .method("GET")
            .uri(&policy_uri)
            .extension(auth.clone())
            .body(axum::body::Body::empty())?;
        let (status, bytes) = send(&state, get_policy).await?;
        assert_eq!(status, StatusCode::OK);
        let accepted: pw_pathways_svc::EgressPolicyView = serde_json::from_slice(&bytes)?;
        assert_eq!(accepted.policy, update.policy);
        assert_ne!(accepted.revision, initial.revision);

        let del = request()?
            .method("DELETE")
            .uri(format!("/auth/v1/pathways/{}", created.id))
            .header("idempotency-key", "test-pathway-delete")
            .extension(auth.clone())
            .body(axum::body::Body::empty())?;
        let (status, _) = send(&state, del).await?;
        assert_eq!(status, StatusCode::OK);

        Ok(())
    }

    async fn accepted_pathway_grant(
        state: &AuthState,
        ca: &CertAuthority,
        pathway_id: &str,
    ) -> TestResult {
        use pw_pathways::Delegator;
        let owner = verified_cert(ca, "alice", vec!["viewer".into()], false, None).await?;
        state
            .credentials
            .delegate(
                required(owner.auth_context(), "accepted Pathway owner")?,
                vec!["viewer".into()],
                pathway_id,
                Duration::from_secs(600),
                &format!("grant-fixture-{pathway_id}"),
                Vec::new(),
            )
            .await?;
        Ok(())
    }

    #[tokio::test]
    async fn delegated_issues_owner_scoped_nonrenewable_cert() -> TestResult {
        let (state, ca) = build().await?;
        accepted_pathway_grant(&state, &ca, "pw-123").await?;
        let orch = verified_cert(
            &ca,
            "orchestrator",
            vec!["pathways-orchestrator".into()],
            false,
            None,
        )
        .await?;
        let req = request()?
            .method("POST")
            .uri("/auth/v1/issue/tls/delegated")
            .header("content-type", "application/json")
            .extension(orch.clone())
            .body(axum::body::Body::from(serde_json::to_vec(
                &serde_json::json!({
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

        let guest = verified_identity(&ca, &resp.cert_pem, &resp.key_pem).await?;
        let mint = request()?
            .method("POST")
            .uri("/auth/v1/issue/tls/app")
            .header("content-type", "application/json")
            .extension(guest)
            .body(axum::body::Body::from(serde_json::to_vec(
                &serde_json::json!({
                    "app_name": route.name,
                    "session_id": route.session_id,
                    "target_port": route.target_port,
                    "ttl_secs": 30
                }),
            )?))?;
        assert_eq!(send(&state, mint).await?.0, StatusCode::FORBIDDEN);

        Ok(())
    }

    #[tokio::test]
    async fn delegated_rejects_non_orchestrator_caller() -> TestResult {
        let (state, ca) = build().await?;
        // An admin is privileged for locks/CA but NOT for delegation.
        let admin = verified_cert(&ca, "root", vec!["admin".into()], false, None).await?;
        let req = request()?
            .method("POST")
            .uri("/auth/v1/issue/tls/delegated")
            .header("content-type", "application/json")
            .extension(admin.clone())
            .body(axum::body::Body::from(serde_json::to_vec(
                &serde_json::json!({
                    "pathway_id": "pw-1"
                }),
            )?))?;
        let (status, _) = send(&state, req).await?;
        assert_eq!(status, StatusCode::FORBIDDEN);

        Ok(())
    }

    #[tokio::test]
    async fn delegated_rejects_caller_supplied_owner_and_roles() -> TestResult {
        let (state, ca) = build().await?;
        accepted_pathway_grant(&state, &ca, "pw-1").await?;
        let orch = verified_cert(
            &ca,
            "orchestrator",
            vec!["pathways-orchestrator".into()],
            false,
            None,
        )
        .await?;
        let req = request()?
            .method("POST")
            .uri("/auth/v1/issue/tls/delegated")
            .header("content-type", "application/json")
            .extension(orch.clone())
            .body(axum::body::Body::from(serde_json::to_vec(
                &serde_json::json!({
                    "owner": "mallory", "roles": ["admin"], "pathway_id": "pw-1"
                }),
            )?))?;
        let (status, _) = send(&state, req).await?;
        assert_eq!(
            status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "owner and roles must come from the accepted grant, never the caller"
        );

        Ok(())
    }

    #[tokio::test]
    async fn delegated_refuses_locked_owner() -> TestResult {
        let (state, ca) = build().await?;
        accepted_pathway_grant(&state, &ca, "pw-1").await?;
        pw_adminops::locks::create(
            &state.locks,
            &state.audit,
            "fixture",
            "alice",
            "test",
            0,
            pw_adminops::OperationContext {
                operation_id: "test:lock-alice".to_owned(),
                checks: Vec::new(),
            },
        )
        .await?;
        let orch = verified_cert(
            &ca,
            "orchestrator",
            vec!["pathways-orchestrator".into()],
            false,
            None,
        )
        .await?;
        let req = request()?
            .method("POST")
            .uri("/auth/v1/issue/tls/delegated")
            .header("content-type", "application/json")
            .extension(orch.clone())
            .body(axum::body::Body::from(serde_json::to_vec(
                &serde_json::json!({
                    "pathway_id": "pw-1"
                }),
            )?))?;
        let (status, _) = send(&state, req).await?;
        assert_eq!(status, StatusCode::FORBIDDEN);

        Ok(())
    }

    #[tokio::test]
    async fn ordinary_tls_reissue_preserves_scope_and_rechecks_app_access() -> TestResult {
        let (state, ca) = build_app().await?;
        // Impersonated cert: non-bot, non-renewable.
        let auth = verified_cert(&ca, "ci-bot", vec!["viewer".into()], false, None).await?;
        let req = request()?
            .method("POST")
            .uri("/auth/v1/issue/tls/app")
            .header("content-type", "application/json")
            .extension(auth.clone())
            .body(axum::body::Body::from(serde_json::to_vec(
                &serde_json::json!({"app_name": "grafana"}),
            )?))?;
        let (status, body) = send(&state, req).await?;
        assert_eq!(status, StatusCode::OK);
        let resp: CertResp = serde_json::from_slice(&body)?;
        let parsed = pw_identity::parse_cert_der(&pw_ca::pem_to_der(&resp.cert_pem)?)?;
        let route = required(parsed.route_to_app, "route in application certificate")?;
        assert_eq!(route.name, "grafana");
        let scoped = transport_from_pair(&ca, &resp.cert_pem, &resp.key_pem).await?;
        let reissue = request()?
            .method("POST")
            .uri("/auth/v1/issue/tls")
            .header("content-type", "application/json")
            .extension(scoped.clone())
            .body(axum::body::Body::from(serde_json::to_vec(
                &serde_json::json!({"renew": false, "ttl_secs": 86400}),
            )?))?;
        let (status, body) = send(&state, reissue).await?;
        assert_eq!(status, StatusCode::OK);
        let child: CertResp = serde_json::from_slice(&body)?;
        let child = pw_identity::parse_cert_der(&pw_ca::pem_to_der(&child.cert_pem)?)?;
        assert_eq!(child.route_to_app, Some(route));
        assert!(!child.renewable);
        assert!(child.not_after <= parsed.not_after);
        pw_adminops::roles::put(
            &state.roles,
            &state.audit,
            "admin",
            pw_rbac::Role {
                name: "viewer".into(),
                allow: Vec::new(),
                deny: Vec::new(),
                session_ttl: None,
                delegated_step_up: Vec::new(),
                require_mfa: false,
            },
            "remove-app-access",
            Vec::new(),
        )
        .await?;
        let mut reissue = post("/auth/v1/issue/tls", serde_json::json!({"renew": false}))?;
        reissue.extensions_mut().insert(scoped);
        assert_eq!(send(&state, reissue).await?.0, StatusCode::FORBIDDEN);

        Ok(())
    }

    #[tokio::test]
    async fn issuance_status_requires_the_original_source_credential() -> TestResult {
        let (state, ca) = build_app().await?;
        let original = verified_cert(&ca, "alice", vec!["viewer".into()], false, None).await?;
        let other = verified_cert(&ca, "alice", vec!["viewer".into()], false, None).await?;
        let issue = http::Request::builder()
            .method("POST")
            .uri("/auth/v1/issue/tls")
            .header("idempotency-key", "source-bound-issuance")
            .extension(original.clone())
            .body(axum::body::Body::empty())?;
        assert_eq!(send(&state, issue).await?.0, StatusCode::OK);
        for (source, expected) in [(original, StatusCode::OK), (other, StatusCode::NOT_FOUND)] {
            let status = http::Request::builder()
                .method("POST")
                .uri("/auth/v1/operations/status")
                .header("idempotency-key", "source-bound-issuance")
                .header("content-type", "application/json")
                .extension(source)
                .body(axum::body::Body::from(r#"{"action":"issue_tls"}"#))?;
            assert_eq!(send(&state, status).await?.0, expected);
        }
        Ok(())
    }

    #[tokio::test]
    async fn issue_app_rejects_bot_cert() -> TestResult {
        let (state, ca) = build().await?;
        // A renewable bot cert must NOT be usable for app access directly.
        let auth = verified_cert(
            &ca,
            "ci-bot",
            vec!["bot".into()],
            true,
            Some("ci-bot".into()),
        )
        .await?;
        let req = request()?
            .method("POST")
            .uri("/auth/v1/issue/tls/app")
            .header("content-type", "application/json")
            .extension(auth.clone())
            .body(axum::body::Body::from(serde_json::to_vec(
                &serde_json::json!({"app_name": "grafana"}),
            )?))?;
        let (status, _) = send(&state, req).await?;
        assert_eq!(status, StatusCode::FORBIDDEN);

        Ok(())
    }

    #[tokio::test]
    async fn webauthn_store_challenge_and_query() -> TestResult {
        let (state, ca) = build().await?;
        let admin = verified_cert(&ca, "root", vec!["admin".into()], false, None).await?;
        // Admin stores a credential for alice.
        let store = request()?

            .method("POST")
            .uri("/auth/v1/webauthn/credentials")
            .header("content-type", "application/json").extension(admin.clone())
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
        let has = request()?
            .uri("/auth/v1/webauthn/has_credentials/alice")
            .extension(admin.clone())
            .body(axum::body::Body::empty())?;
        let (status, body) = send(&state, has).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(&body, b"true");

        // credential_ids returns id+name (no public key).
        let ids = request()?
            .uri("/auth/v1/webauthn/credential_ids/alice")
            .extension(admin.clone())
            .body(axum::body::Body::empty())?;
        let (_, body) = send(&state, ids).await?;
        let ids: Vec<pw_webauthn::CredId> = serde_json::from_slice(&body)?;
        assert_eq!(ids.len(), 1);
        assert_eq!(ids[0].name, "yubikey");

        // Even an administrator can create only its authenticated subject's challenge.
        let chal = request()?
            .method("POST")
            .uri("/auth/v1/webauthn/challenges")
            .header("content-type", "application/json")
            .extension(admin.clone())
            .body(axum::body::Body::from(serde_json::to_vec(
                &serde_json::json!({}),
            )?))?;
        let (status, body) = send(&state, chal).await?;
        let spoofed_chal = request()?
            .method("POST")
            .uri("/auth/v1/webauthn/challenges")
            .header("content-type", "application/json")
            .extension(admin.clone())
            .body(axum::body::Body::from(serde_json::to_vec(
                &serde_json::json!({"username": "alice"}),
            )?))?;
        assert!(send(&state, spoofed_chal).await?.0.is_client_error());
        assert_eq!(status, StatusCode::OK);
        let challenge: pw_webauthn::Challenge = serde_json::from_slice(&body)?;
        assert_eq!(challenge.username, "root");

        // Storing a credential requires admin.
        let user = verified_cert(&ca, "alice", vec!["viewer".into()], false, None).await?;
        let store2 = request()?
            .method("POST")
            .uri("/auth/v1/webauthn/credentials")
            .header("content-type", "application/json")
            .extension(user.clone())
            .body(axum::body::Body::from(serde_json::to_vec(
                &serde_json::json!({
                    "username": "bob",
                    "credential": {"id": "c", "public_key_cose": [1], "sign_count": 0, "name": "k"}
                }),
            )?))?;
        assert_eq!(send(&state, store2).await?.0, StatusCode::FORBIDDEN);
        let self_chal = request()?
            .method("POST")
            .uri("/auth/v1/webauthn/challenges")
            .header("content-type", "application/json")
            .extension(user.clone())
            .body(axum::body::Body::from(serde_json::to_vec(
                &serde_json::json!({}),
            )?))?;
        let (status, body) = send(&state, self_chal).await?;
        assert_eq!(status, StatusCode::OK);
        let challenge: pw_webauthn::Challenge = serde_json::from_slice(&body)?;
        assert_eq!(challenge.username, "alice");

        Ok(())
    }
    #[tokio::test]
    async fn app_scoped_credential_cannot_cross_resource_or_audience_boundaries() -> TestResult {
        let (mut state, ca) = build_app().await?;
        Arc::get_mut(&mut state)
            .ok_or("shared fixture state")?
            .kube_endpoint = Some(KubeEndpoint { cluster: "test".into(), public_addr: "https://kube.example.test".into() });
        let parent = verified_cert(&ca, "alice", vec!["viewer".into()], false, None).await?;
        let mut issue = post(
            "/auth/v1/issue/tls/app",
            serde_json::json!({"app_name": "grafana"}),
        )?;
        issue.extensions_mut().insert(parent);
        let (status, body) = send(&state, issue).await?;
        assert_eq!(status, StatusCode::OK);
        let app = serde_json::from_slice::<CertResp>(&body)?;
        let scoped = transport_from_pair(&ca, &app.cert_pem, &app.key_pem).await?;

        let attempt = |uri: &str, body: serde_json::Value| -> TestResult<_> {
            let mut req = post(uri, body)?;
            req.extensions_mut().insert(scoped.clone());
            Ok(req)
        };
        assert_eq!(
            send(
                &state,
                attempt(
                    "/auth/v1/issue/tls/app",
                    serde_json::json!({"app_name": "other-app"}),
                )?,
            )
            .await?
            .0,
            StatusCode::FORBIDDEN,
            "an app certificate cannot derive another app",
        );
        assert_eq!(
            send(
                &state,
                attempt(
                    "/auth/v1/issue/tls/app",
                    serde_json::json!({
                        "app_name": "grafana", "session_id": "other-session"
                    }),
                )?,
            )
            .await?
            .0,
            StatusCode::FORBIDDEN,
            "signed target and session scope cannot be widened",
        );
        assert_eq!(
            send(
                &state,
                attempt(
                    "/auth/v1/issue/ssh",
                    serde_json::json!({"principals": ["alice"]})
                )?,
            )
            .await?
            .0,
            StatusCode::FORBIDDEN,
            "an app certificate cannot derive SSH authority",
        );
        assert_eq!(
            send(
                &state,
                attempt("/kube/v1/kubeconfig", serde_json::json!({"ttl_secs": 60}))?,
            )
            .await?
            .0,
            StatusCode::FORBIDDEN,
            "an app certificate cannot derive Kubernetes authority",
        );
        assert_eq!(
            send(
                &state,
                attempt(
                    "/auth/v1/issue/tls",
                    serde_json::json!({"renew": true, "ttl_secs": 3600}),
                )?,
            )
            .await?
            .0,
            StatusCode::FORBIDDEN,
            "non-renewable app credentials cannot become renewable",
        );
        assert_eq!(
            send(
                &state,
                attempt(
                    "/auth/v1/issue/jwt/app",
                    serde_json::json!({
                        "app_name": "other-app", "session_id": "other-session", "audience": "other-app"
                    }),
                )?,
            )
            .await?
            .0,
            StatusCode::FORBIDDEN,
            "JWT app and audience must match the signed app scope",
        );
        Ok(())
    }

    #[tokio::test]
    async fn web_session_body_claims_cannot_mint() -> TestResult {
        let (state, _ca) = build().await?;
        let request = post(
            "/auth/v1/web_sessions",
            serde_json::json!({"username": "alice", "roles": ["viewer"]}),
        )?;
        assert_eq!(
            send(&state, request).await?.0,
            StatusCode::UNPROCESSABLE_ENTITY
        );
        Ok(())
    }

    #[tokio::test]
    async fn scim_user_crud() -> TestResult {
        let (state, _ca) = build().await?;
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
        let (state, _ca) = build().await?;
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
        let (state, ca) = build().await?;

        // SCIM with no provisioning token -> 401 (deny-all).
        let no_tok = post("/scim/v2/Users", serde_json::json!({"userName": "x"}))?;
        assert_eq!(send(&state, no_tok).await?.0, StatusCode::UNAUTHORIZED);
        // SCIM with a wrong token -> 401.
        let wrong = request()?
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
        let anon = request()?
            .uri("/auth/v1/webauthn/has_credentials/alice")
            .body(axum::body::Body::empty())?;
        assert_eq!(send(&state, anon).await?.0, StatusCode::UNAUTHORIZED);
        // WebAuthn enumeration by a non-admin identity -> 403.
        let user = verified_cert(&ca, "alice", vec!["viewer".into()], false, None).await?;
        let by_user = request()?
            .uri("/auth/v1/webauthn/has_credentials/alice")
            .extension(user.clone())
            .body(axum::body::Body::empty())?;
        assert_eq!(send(&state, by_user).await?.0, StatusCode::FORBIDDEN);

        Ok(())
    }

    #[tokio::test]
    async fn web_session_issue_get_revoke() -> TestResult {
        let (state, _ca) = build().await?;
        let issue = post(
            "/auth/v1/web_sessions",
            serde_json::json!({"username": "alice", "roles": ["viewer"], "ttl_secs": 3600}),
        )?;
        assert_eq!(
            send(&state, issue).await?.0,
            StatusCode::UNPROCESSABLE_ENTITY
        );
        let get = request()?
            .uri("/auth/v1/web_sessions/session")
            .body(axum::body::Body::empty())?;
        assert_eq!(send(&state, get).await?.0, StatusCode::UNAUTHORIZED);
        let del = request()?
            .method("DELETE")
            .uri("/auth/v1/web_sessions/session")
            .body(axum::body::Body::empty())?;
        assert_eq!(send(&state, del).await?.0, StatusCode::UNAUTHORIZED);
        Ok(())
    }

    #[tokio::test]
    async fn login_token_legacy_fulfill_is_rejected() -> TestResult {
        let (state, _ca) = build().await?;
        let create = request()?
            .method("POST")
            .uri("/auth/v1/login_tokens")
            .header("Content-Type", "application/json")
            .body(axum::body::Body::from("{}"))?;
        let (status, body) = send(&state, create).await?;
        assert_eq!(status, StatusCode::OK);
        let lt: pw_websession::device_login::PendingLogin = serde_json::from_slice(&body)?;
        let public = request()?
            .uri(format!("/auth/v1/login_tokens/{}", lt.token_id))
            .body(axum::body::Body::empty())?;
        assert_eq!(send(&state, public).await?.0, StatusCode::UNAUTHORIZED);
        let poll = request()?
            .uri(format!("/auth/v1/login_tokens/{}", lt.token_id))
            .header("Authorization", format!("Bearer {}", lt.poll_secret))
            .body(axum::body::Body::empty())?;
        let (_, body) = send(&state, poll).await?;
        let token: pw_websession::device_login::LoginToken = serde_json::from_slice(&body)?;
        assert_eq!(token.status, "pending");
        let fulfill = post(
            &format!("/auth/v1/login_tokens/{}/fulfill", lt.token_id),
            serde_json::json!({"cert_pem": "C", "key_pem": "K", "ca_cert_pem": "A"}),
        )?;
        assert_eq!(send(&state, fulfill).await?.0, StatusCode::NOT_FOUND);
        Ok(())
    }

    #[tokio::test]
    async fn admin_can_create_and_delete_lock() -> TestResult {
        let (state, ca) = build().await?;
        let admin = verified_cert(&ca, "root", vec!["admin".into()], false, None).await?;
        // Create a lock for alice.
        let req = request()?
            .method("POST")
            .uri("/auth/v1/locks")
            .header("content-type", "application/json")
            .extension(admin.clone())
            .body(axum::body::Body::from(serde_json::to_vec(
                &serde_json::json!({"target": "alice", "reason": "incident"}),
            )?))?;
        assert_eq!(send(&state, req).await?.0, StatusCode::OK);
        // The lock now blocks alice.
        assert!(matches!(
            state.locks.check_guarded("alice").await,
            Err(pw_errs::Error::AccessDenied(_))
        ));
        // Delete it.
        let del = request()?
            .method("DELETE")
            .uri("/auth/v1/locks/alice")
            .extension(admin.clone())
            .body(axum::body::Body::empty())?;
        assert_eq!(send(&state, del).await?.0, StatusCode::OK);
        assert!(state.locks.check_guarded("alice").await.is_ok());

        Ok(())
    }

    #[tokio::test]
    async fn non_admin_cannot_create_lock() -> TestResult {
        let (state, ca) = build().await?;
        let user = verified_cert(&ca, "alice", vec!["viewer".into()], false, None).await?;
        let req = request()?
            .method("POST")
            .uri("/auth/v1/locks")
            .header("content-type", "application/json")
            .extension(user.clone())
            .body(axum::body::Body::from(serde_json::to_vec(
                &serde_json::json!({"target": "bob"}),
            )?))?;
        assert_eq!(send(&state, req).await?.0, StatusCode::FORBIDDEN);

        Ok(())
    }

    #[tokio::test]
    async fn admin_can_rotate_ca() -> TestResult {
        let (state, ca) = build().await?;
        let admin = verified_cert(&ca, "root", vec!["admin".into()], false, None).await?;
        let req = request()?
            .method("POST")
            .uri("/auth/v1/ca/rotate")
            .header("content-type", "application/json")
            .extension(admin.clone())
            .body(axum::body::Body::from(serde_json::to_vec(
                &serde_json::json!({"ca_type": "tls"}),
            )?))?;
        assert_eq!(send(&state, req).await?.0, StatusCode::OK);
        let status = ca.rotation_status(CaType::Tls).await?;
        assert_eq!(status.phase, pw_ca::RotationPhase::Prepared);
        assert_eq!(status.prepared_generation, status.generation.checked_add(1));

        Ok(())
    }

    #[tokio::test]
    async fn audit_search_returns_events_for_admin() -> TestResult {
        let (state, ca) = build().await?;
        // Generate an audit event by joining.
        send(
            &state,
            post(
                "/auth/v1/join",
                serde_json::json!({"token": "nodetok", "target": {"kind": "node", "name": "n1"}}),
            )?,
        )
        .await?;
        let admin = verified_cert(&ca, "root", vec!["admin".into()], false, None).await?;
        let req = request()?
            .uri("/auth/v1/audit?kind=cert.issued")
            .extension(admin.clone())
            .body(axum::body::Body::empty())?;
        let (status, body) = send(&state, req).await?;
        assert_eq!(status, StatusCode::OK);
        let events: Vec<pw_audit::AuditEvent> = serde_json::from_slice(&body)?;
        assert!(events.iter().any(|e| e.kind == "cert.issued"));

        Ok(())
    }

    #[tokio::test]
    async fn remote_kube_relay_ships_audit_and_ingest_is_guarded() -> TestResult {
        let (state, ca) = build().await?;
        let relay =
            verified_cert(&ca, "kube-relay-1", vec!["kube-relay".into()], false, None).await?;
        let user = verified_cert(&ca, "laptop", vec!["kube-user".into()], false, None).await?;

        let ship =
            |auth: &pw_identity::TransportContext, event: &pw_audit::AuditEvent| -> TestResult<_> {
                Ok(request()?
                    .method("POST")
                    .uri("/auth/v1/audit")
                    .extension(auth.clone())
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(serde_json::to_vec(event)?))?)
            };

        // A relay receives durable evidence, not an asynchronous enqueue acknowledgement.
        let event = pw_audit::AuditEvent::new("kube.exec")
            .with("user", "laptop")
            .with("pod", "web-0");
        let (status, body) = send(&state, ship(&relay, &event)?).await?;
        assert_eq!(status, StatusCode::OK);
        let receipt: pw_audit::AuditReceipt = serde_json::from_slice(&body)?;
        assert_eq!(receipt.event_id, event.event_id);
        assert_eq!(receipt.operation_id, event.operation_id);
        assert_eq!(receipt.phase, event.phase);

        let (status, body) = send(&state, ship(&relay, &event)?).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            serde_json::from_slice::<pw_audit::AuditReceipt>(&body)?,
            receipt
        );

        // A non-relay identity may NOT ingest (audit is not user-writable).
        let (status, _) = send(&state, ship(&user, &event)?).await?;
        assert_eq!(status, StatusCode::FORBIDDEN);

        // A relay may not forge unrelated event kinds — only the kube exec/port-forward set.
        let (status, _) = send(
            &state,
            ship(&relay, &pw_audit::AuditEvent::new("lock.created"))?,
        )
        .await?;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // The accepted event is persisted, tagged with the authenticated relay identity for provenance.
        let admin = verified_cert(&ca, "root", vec!["admin".into()], false, None).await?;
        let req = request()?
            .uri("/auth/v1/audit?kind=kube.exec")
            .extension(admin.clone())
            .body(axum::body::Body::empty())?;
        let (status, body) = send(&state, req).await?;
        assert_eq!(status, StatusCode::OK);
        let events: Vec<pw_audit::AuditEvent> = serde_json::from_slice(&body)?;
        assert_eq!(
            events.len(),
            1,
            "replayed receipt must not duplicate the event"
        );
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
        let (state, ca) = build().await?;
        // Seed a bot record.
        send(
            &state,
            post(
                "/auth/v1/join",
                serde_json::json!({"token": "bottok", "target": {"kind": "bot", "name": "ci-bot"}}),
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
        let req = request()?
            .uri("/auth/v1/bots/ci-bot")
            .extension(auth.clone())
            .body(axum::body::Body::empty())?;
        let (status, body) = send(&state, req).await?;
        assert_eq!(status, StatusCode::OK);
        let resp: BotResp = serde_json::from_slice(&body)?;
        assert_eq!(resp.permitted_roles, vec!["viewer"]);

        // A bot cert for a different name cannot read it.
        let other =
            verified_cert(&ca, "evil", vec!["bot".into()], true, Some("evil".into())).await?;
        let req2 = request()?
            .uri("/auth/v1/bots/ci-bot")
            .extension(other.clone())
            .body(axum::body::Body::empty())?;
        let (status2, _) = send(&state, req2).await?;
        assert_eq!(status2, StatusCode::FORBIDDEN);

        Ok(())
    }

    // --- trusted clusters (federation) ----------------------------------------------------------

    async fn fed_join_req(
        leaf_name: &str,
        token: Option<&str>,
    ) -> TestResult<http::Request<axum::body::Body>> {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let audit = Arc::new(pw_audit::BackendLog::new(backend.clone()));
        let ca = CertAuthority::load_or_init(
            leaf_name,
            Encryptor::from_master(leaf_name.as_bytes())?,
            backend,
            audit,
        )
        .await?;
        let leaf_trust = ca.trust_view(CaType::Tls).await?;
        let leaf_recovery_ca_pem = ca.recovery_anchor().await?;
        let body = serde_json::json!({
            "leaf_name": leaf_name,
            "leaf_trust": leaf_trust.into_signed(),
            "leaf_recovery_ca_pem": leaf_recovery_ca_pem,
        });
        let mut b = request()?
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
        let (state, ca) = build().await?;
        // Non-admin is forbidden.
        let user = verified_cert(&ca, "alice", vec!["viewer".into()], false, None).await?;
        let req = request()?
            .method("POST")
            .uri("/auth/v1/federation/tokens")
            .extension(user.clone())
            .body(axum::body::Body::empty())?;
        let (status, _) = send(&state, req).await?;
        assert_eq!(status, StatusCode::FORBIDDEN);

        // Admin gets a token back.
        let admin = verified_cert(&ca, "root", vec!["admin".into()], false, None).await?;
        let req = request()?
            .method("POST")
            .uri("/auth/v1/federation/tokens")
            .extension(admin.clone())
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
        let (state, _ca) = build().await?;
        // No token header.
        let (status, _) = send(&state, fed_join_req("leaf1", None).await?).await?;
        assert_eq!(status, StatusCode::FORBIDDEN);
        // Wrong token.
        let (status, _) = send(
            &state,
            fed_join_req("leaf1", Some("not-a-real-token")).await?,
        )
        .await?;
        assert_eq!(status, StatusCode::FORBIDDEN);
        // Nothing was recorded on the root.
        assert!(state.trust.list_remote().await?.is_empty());

        Ok(())
    }

    #[tokio::test]
    async fn federation_mint_then_join_happy_path_single_use() -> TestResult {
        let (state, ca) = build().await?;
        let admin = verified_cert(&ca, "root", vec!["admin".into()], false, None).await?;
        // Mint a token.
        let req = request()?
            .method("POST")
            .uri("/auth/v1/federation/tokens")
            .extension(admin.clone())
            .body(axum::body::Body::empty())?;
        let (status, body) = send(&state, req).await?;
        assert_eq!(status, StatusCode::OK);
        let token = serde_json::from_slice::<FederationTokenResp>(&body)?.token;

        // Join with it: the leaf gets back a signed finite root view and recovery anchor.
        let (status, body) = send(&state, fed_join_req("leaf-east", Some(&token)).await?).await?;
        assert_eq!(status, StatusCode::OK);
        let accepted: pw_federation::JoinAccepted = serde_json::from_slice(&body)?;
        accepted.root_trust.clone().verify(
            &accepted.root_recovery_ca_pem,
            "test",
            CaType::Tls,
            SystemTime::now(),
        )?;
        let remotes = state.trust.list_remote().await?;
        assert_eq!(remotes.len(), 1);
        assert_eq!(remotes[0].name, "leaf-east");

        // The token is single-use: a second join with it is rejected.
        let (status, _) = send(&state, fed_join_req("leaf-west", Some(&token)).await?).await?;
        assert_eq!(status, StatusCode::FORBIDDEN);

        Ok(())
    }

    #[tokio::test]
    async fn federation_refused_when_ca_not_persistent() -> TestResult {
        // An ephemeral (dev) cluster must refuse to mint tokens or accept joins (Requirement 14.3).
        let (state, ca) = build_state(false).await?;
        let admin = verified_cert(&ca, "root", vec!["admin".into()], false, None).await?;
        let req = request()?
            .method("POST")
            .uri("/auth/v1/federation/tokens")
            .extension(admin.clone())
            .body(axum::body::Body::empty())?;
        let (status, _) = send(&state, req).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        // Join is refused too.
        let (status, _) = send(&state, fed_join_req("leaf1", Some("anything")).await?).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        // The leaf-side create-trusted handler is also gated on a persistent CA (Requirement 2.8).
        let body = serde_json::json!({
            "name": "root1",
            "root_proxy_addr": "root:8443",
            "root_ca_pem": "configured-anchor",
            "root_recovery_ca_pem": "configured-recovery-anchor",
            "tunnel_addr": "root:8443",
            "token": "unused-dev-enrollment",
        });
        let req = request()?
            .method("POST")
            .uri("/auth/v1/federation/trusted")
            .extension(admin.clone())
            .header("content-type", "application/json")
            .body(axum::body::Body::from(body.to_string()))?;
        let (status, _) = send(&state, req).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        Ok(())
    }

    #[tokio::test]
    async fn issue_tls_cluster_denied_without_gate_role() -> TestResult {
        // The default test checker grants nothing, so the root cluster gate denies routing.
        let (state, ca) = build().await?;
        let user = verified_cert(&ca, "alice", vec!["viewer".into()], false, None).await?;
        let req = request()?
            .method("POST")
            .uri("/auth/v1/issue/tls/cluster")
            .extension(user.clone())
            .header("content-type", "application/json")
            .body(axum::body::Body::from(serde_json::to_vec(
                &serde_json::json!({"cluster": "leaf-east", "app": "finance"}),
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
        let (state, ca) = build().await?;
        let leaf_trust = ca.trust_view(CaType::Tls).await?;
        let leaf_recovery_ca_pem = ca.recovery_anchor().await?;
        state
            .trust
            .create_remote(pw_federation::RemoteCluster {
                name: "leaf1".into(),
                leaf_trust: leaf_trust.into_signed(),
                leaf_recovery_ca_pem,
                enabled: true,
                created_at: SystemTime::UNIX_EPOCH,
            })
            .await?;
        let admin = verified_cert(&ca, "root", vec!["admin".into()], false, None).await?;
        let req = request()?
            .uri("/auth/v1/federation/remote_clusters")
            .extension(admin.clone())
            .body(axum::body::Body::empty())?;
        let (status, body) = send(&state, req).await?;
        assert_eq!(status, StatusCode::OK);
        let resp: RemoteClustersResp = serde_json::from_slice(&body)?;
        assert_eq!(resp.clusters.len(), 1);

        // Delete it.
        let req = request()?
            .method("DELETE")
            .uri("/auth/v1/federation/remote_clusters/leaf1")
            .extension(admin.clone())
            .body(axum::body::Body::empty())?;
        let (status, _) = send(&state, req).await?;
        assert_eq!(status, StatusCode::OK);
        assert!(state.trust.list_remote().await?.is_empty());

        // Non-admin cannot list.
        let user = verified_cert(&ca, "alice", vec!["viewer".into()], false, None).await?;
        let req = request()?
            .uri("/auth/v1/federation/remote_clusters")
            .extension(user.clone())
            .body(axum::body::Body::empty())?;
        let (status, _) = send(&state, req).await?;
        assert_eq!(status, StatusCode::FORBIDDEN);

        Ok(())
    }

    #[tokio::test]
    async fn provision_relay_cli_door_mints_token_and_yaml() -> TestResult {
        use pw_join::Validator;
        let (state, ca) = build().await?;
        let admin = verified_cert(&ca, "admin", vec!["admin".into()], false, None).await?;
        let body = serde_json::json!({
            "node_name": "relay-1",
            "roles": ["node", "app", "proxy"],
            "apps": [{ "name": "echo", "uri": "tcp://127.0.0.1:9000" }],
            "ttl_secs": 3600
        });
        let req = request()?
            .method("POST")
            .uri("/auth/v1/relays")
            .extension(admin.clone())
            .header("content-type", "application/json")
            .body(axum::body::Body::from(serde_json::to_vec(&body)?))?;
        let (status, bytes) = send(&state, req).await?;
        assert_eq!(status, StatusCode::OK);
        let v: serde_json::Value = serde_json::from_slice(&bytes)?;
        let token = required(v["token"].as_str(), "provisioned relay token")?;
        let yaml = required(v["yaml"].as_str(), "provisioned relay YAML")?;
        assert!(yaml.contains("relay-1"));
        assert!(yaml.contains("tcp://127.0.0.1:9000"));
        assert!(!yaml.contains(token), "token must never appear in the YAML");
        for item in state.backend.get_range("/", "0", 0).await? {
            assert!(
                !item
                    .value
                    .windows(token.len())
                    .any(|value| value == token.as_bytes()),
                "raw join token persisted at {}",
                item.key,
            );
        }

        // The minted token is accepted at join (dynamic validator over the same backend).
        let validator =
            pw_join::TokenValidator::new(Vec::new(), state.backend.clone()).with_dynamic(true);
        let ctx = pw_join::JoinCtx {
            token: token.to_string(),
            target: pw_join::JoinTarget::Relay("relay-1".into()),
            method: pw_join::JoinMethod::Token,
        };
        let operations =
            pw_join::JoinOperationStore::new(state.backend.clone(), state.audit.clone())?;
        let operation = operations
            .begin(
                "provision-relay-consume",
                &ctx,
                validator.prepare(&ctx).await?,
                Duration::from_secs(60),
            )
            .await?;
        let consumed = operations.consume(&operation).await?;
        assert_eq!(consumed.granted().roles, vec!["node", "app", "proxy"]);

        // Non-admin is rejected.
        let user = verified_cert(&ca, "alice", vec!["viewer".into()], false, None).await?;
        let req = request()?
            .method("POST")
            .uri("/auth/v1/relays")
            .extension(user.clone())
            .header("content-type", "application/json")
            .body(axum::body::Body::from(serde_json::to_vec(&body)?))?;
        let (status, _) = send(&state, req).await?;
        assert_eq!(status, StatusCode::FORBIDDEN);

        Ok(())
    }

    fn database_resource_fixture() -> serde_json::Value {
        serde_json::json!({
            "name": "payments", "enabled": true, "protocol": "postgre_sql",
            "relay_selector": { "named": "relay-a" },
            "upstream": { "host": "postgres.internal", "port": 5432 },
            "tls": { "server_name": "postgres.internal", "ca_bundle_ref": "payments-ca" },
            "identity_mapping": { "fixed": "reader" },
            "database_policy": { "exact": ["payments"] },
            "credential_provider": "payments-client-ca",
            "session_policy": { "max_ttl_secs": 60, "terminate_existing_on_security_change": true },
            "capture_policy": { "enabled": false, "max_statement_bytes": 4096 }
        })
    }

    #[tokio::test]
    async fn database_resource_cli_door_is_admin_gated_and_secret_free() -> TestResult {
        let (state, ca) = build().await?;
        let admin = verified_cert(&ca, "admin", vec!["admin".into()], false, None).await?;
        let body = database_resource_fixture();
        let req = request()?
            .method("POST")
            .uri("/auth/v1/databases")
            .extension(admin.clone())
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
        let req = request()?
            .method("POST")
            .uri("/auth/v1/issue/database")
            .extension(admin.clone())
            .header("content-type", "application/json")
            .body(axum::body::Body::from(
                serde_json::json!({ "resource": "payments", "session_id": "db-session" })
                    .to_string(),
            ))?;
        let (status, bytes) = send(&state, req).await?;
        assert_eq!(
            status,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&bytes)
        );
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
        // A second independent admission is available to the proxy, while replaying the
        // single-use session is rejected.
        let req = request()?
            .method("POST")
            .uri("/auth/v1/issue/database")
            .extension(admin.clone())
            .header("content-type", "application/json")
            .body(axum::body::Body::from(
                serde_json::json!({ "resource": "payments", "session_id": "db-session-2" })
                    .to_string(),
            ))?;
        let (status, _) = send(&state, req).await?;
        assert_eq!(status, StatusCode::OK);
        assert!(state
            .backend
            .get("/database_admissions/db-session-2")
            .await
            .is_ok());
        let req = request()?
            .method("POST")
            .uri("/auth/v1/issue/database")
            .extension(admin.clone())
            .header("content-type", "application/json")
            .body(axum::body::Body::from(
                serde_json::json!({ "resource": "payments", "session_id": "db-session" })
                    .to_string(),
            ))?;
        let (status, _) = send(&state, req).await?;
        assert_eq!(status, StatusCode::CONFLICT);
        pw_adminops::locks::create(
            &state.locks,
            &state.audit,
            "fixture",
            "admin",
            "database access revoked",
            0,
            pw_adminops::OperationContext {
                operation_id: "test:lock-admin".to_owned(),
                checks: Vec::new(),
            },
        )
        .await?;
        let req = request()?
            .method("POST")
            .uri("/auth/v1/issue/database")
            .extension(admin.clone())
            .header("content-type", "application/json")
            .body(axum::body::Body::from(
                serde_json::json!({ "resource": "payments", "session_id": "locked-session" })
                    .to_string(),
            ))?;
        let (status, _) = send(&state, req).await?;
        assert_eq!(status, StatusCode::FORBIDDEN);

        let user = verified_cert(&ca, "alice", vec!["viewer".into()], false, None).await?;
        let req = request()?
            .method("POST")
            .uri("/auth/v1/issue/database")
            .extension(user.clone())
            .header("content-type", "application/json")
            .body(axum::body::Body::from(
                serde_json::json!({ "resource": "payments" }).to_string(),
            ))?;
        let (status, _) = send(&state, req).await?;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let req = request()?
            .method("GET")
            .uri("/auth/v1/databases")
            .extension(user.clone())
            .body(axum::body::Body::empty())?;
        let (status, _) = send(&state, req).await?;
        assert_eq!(status, StatusCode::FORBIDDEN);

        Ok(())
    }

    #[tokio::test]
    async fn database_scoped_tls_reissue_rechecks_enabled_resource() -> TestResult {
        let (state, ca) = build().await?;
        let admin = verified_cert(&ca, "admin", vec!["admin".into()], false, None).await?;
        let mut create = post("/auth/v1/databases", database_resource_fixture())?;
        create.extensions_mut().insert(admin.clone());
        let (status, body) = send(&state, create).await?;
        assert_eq!(status, StatusCode::OK);
        let resource: serde_json::Value = serde_json::from_slice(&body)?;
        let mut issue = post(
            "/auth/v1/issue/database",
            serde_json::json!({"resource": "payments"}),
        )?;
        issue.extensions_mut().insert(admin.clone());
        let (status, body) = send(&state, issue).await?;
        assert_eq!(status, StatusCode::OK);
        let certificate: CertResp = serde_json::from_slice(&body)?;
        let scoped = transport_from_pair(&ca, &certificate.cert_pem, &certificate.key_pem).await?;
        let reissue = || -> TestResult<_> {
            let mut request = post("/auth/v1/issue/tls", serde_json::json!({"ttl_secs": 600}))?;
            request.extensions_mut().insert(scoped.clone());
            Ok(request)
        };
        assert_eq!(send(&state, reissue()?).await?.0, StatusCode::OK);
        let mut disable = post(
            "/auth/v1/databases/payments/disable",
            serde_json::json!({"revision": resource["revision"]}),
        )?;
        disable.extensions_mut().insert(admin);
        assert_eq!(send(&state, disable).await?.0, StatusCode::OK);
        assert_eq!(send(&state, reissue()?).await?.0, StatusCode::FORBIDDEN);
        Ok(())
    }

    #[tokio::test]
    async fn upgrade_endpoints_admin_gated_and_roundtrip() -> TestResult {
        let (state, ca) = build().await?;
        let admin = verified_cert(&ca, "admin", vec!["admin".into()], false, None).await?;
        let agent = verified_cert(&ca, "relay1", vec!["relay".into()], false, None).await?;

        let set_req = |auth: &pw_identity::TransportContext| -> TestResult<_> {
            Ok(request()?
                .method("POST")
                .uri("/auth/v1/upgrades/versions")
                .extension(auth.clone())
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
        let get_req = request()?
            .method("GET")
            .uri("/auth/v1/upgrades/versions/relay")
            .extension(agent.clone())
            .body(axum::body::Body::empty())?;
        let (status, body) = send(&state, get_req).await?;
        assert_eq!(status, StatusCode::OK);
        let tv: Option<pw_upgrade::TargetVersion> = serde_json::from_slice(&body)?;
        assert_eq!(required(tv, "target upgrade version")?.version, "1.2.0");

        // Admin registers a signed artifact; the agent fetches it and verifies the cluster signature.
        let artifact = b"relay-v1.2.0-bytes";
        let art_req = request()?
            .method("POST")
            .uri("/auth/v1/upgrades/artifacts")
            .extension(admin.clone())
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

        let get_art = request()?
            .method("GET")
            .uri("/auth/v1/upgrades/artifacts/relay/1.2.0")
            .extension(agent.clone())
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
        let pub_pems = ca.ca_certs(pw_ca::CaType::Jwt).await?;
        assert!(pw_upgrade::verify_artifact(&pub_pems, &bytes, &meta.signature).is_ok());

        Ok(())
    }
    #[tokio::test]
    async fn join_same_operation_recovers_public_status_and_rejects_rebinding() -> TestResult {
        let (state, _ca) = build().await?;
        let key = "join-recovery-stable-id";
        let body = serde_json::json!({"token": "nodetok", "target": {"kind": "node", "name": "recoverable"}});
        let (status, first_body) =
            send(&state, post_with_key("/auth/v1/join", key, body.clone())?).await?;
        assert_eq!(status, StatusCode::OK);
        let first: JoinResp = serde_json::from_slice(&first_body)?;
        let operation_id = first.operation_id.clone();
        assert!(operation_id.starts_with("auth:"));
        let (retry_status, retry_body) =
            send(&state, post_with_key("/auth/v1/join", key, body.clone())?).await?;
        assert_eq!(retry_status, StatusCode::CONFLICT);
        let retry: serde_json::Value = serde_json::from_slice(&retry_body)?;
        assert_eq!(retry["code"], "operation_indeterminate");
        assert_eq!(retry["operation_id"], operation_id);

        let (status_status, status_body) = send(
            &state,
            post_with_key("/auth/v1/join/status", key, body.clone())?,
        )
        .await?;
        assert_eq!(status_status, StatusCode::OK);
        let public: JoinStatusResp = serde_json::from_slice(&status_body)?;
        assert_eq!(public.operation_id, operation_id);
        assert_eq!(public.state, pw_join::JoinOperationState::Committed);
        assert_eq!(public.cert_pem.as_deref(), Some(first.cert_pem.as_str()));
        let public_json = String::from_utf8(status_body)?;
        assert!(!public_json.contains(&first.key_pem));
        assert!(!public_json.contains("nodetok"));

        let changed = serde_json::json!({"token": "nodetok", "target": {"kind": "node", "name": "different"}});
        assert_eq!(
            send(&state, post_with_key("/auth/v1/join", key, changed)?)
                .await?
                .0,
            StatusCode::CONFLICT
        );
        let wrong = serde_json::json!({"token": "wrong", "target": {"kind": "node", "name": "recoverable"}});
        assert_ne!(
            send(&state, post_with_key("/auth/v1/join/status", key, wrong)?)
                .await?
                .0,
            StatusCode::OK
        );
        Ok(())
    }

    #[tokio::test]
    async fn renewal_same_operation_does_not_advance_twice_or_lock_clone() -> TestResult {
        let (state, ca) = build().await?;
        let predecessor = join_bot_cert(&state).await?;
        let key = "renewal-recovery-stable-id";
        let (status, body) = send(&state, renew_req_with_key(&predecessor, key)?).await?;
        assert_eq!(status, StatusCode::OK);
        let first: CertResp = serde_json::from_slice(&body)?;
        assert_eq!(
            parse_cert_der(&pw_ca::pem_to_der(&first.cert_pem)?)?.generation,
            Some(2)
        );
        let (retry_status, retry_body) =
            send(&state, renew_req_with_key(&predecessor, key)?).await?;
        assert!(retry_status == StatusCode::OK || retry_status == StatusCode::CONFLICT);
        let successor_context = if retry_status == StatusCode::OK {
            let successor: CertResp = serde_json::from_slice(&retry_body)?;
            transport_from_pair(&ca, &successor.cert_pem, &successor.key_pem).await?
        } else {
            transport_from_pair(&ca, &first.cert_pem, &first.key_pem).await?
        };
        let later = send(
            &state,
            renew_req_with_key(&successor_context, "renewal-successor-operation")?,
        )
        .await?;
        assert_eq!(
            later.0,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&later.1)
        );
        let later: CertResp = serde_json::from_slice(&later.1)?;
        assert_eq!(
            parse_cert_der(&pw_ca::pem_to_der(&later.cert_pem)?)?.generation,
            Some(3)
        );
        Ok(())
    }

    #[tokio::test]
    async fn app_default_session_is_stable_across_same_operation_retry() -> TestResult {
        let (state, ca) = build_app().await?;
        let auth = verified_cert(&ca, "ci-bot", vec!["viewer".into()], false, None).await?;
        let key = "app-recovery-stable-id";
        let make = || -> TestResult<_> {
            let mut req = post_with_key(
                "/auth/v1/issue/tls/app",
                key,
                serde_json::json!({"app_name": "grafana"}),
            )?;
            req.extensions_mut().insert(auth.clone());
            Ok(req)
        };
        let (status, body) = send(&state, make()?).await?;
        assert_eq!(status, StatusCode::OK);
        let cert = serde_json::from_slice::<CertResp>(&body)?;
        let first_route = required(
            parse_cert_der(&pw_ca::pem_to_der(&cert.cert_pem)?)?.route_to_app,
            "application route",
        )?;
        let retry = send(&state, make()?).await?;
        assert_eq!(retry.0, StatusCode::CONFLICT);
        assert!(
            !retry.1.windows(key.len()).any(|window| window == key.as_bytes())
        );
        assert_eq!(first_route.name, "grafana");
        assert!(!first_route.session_id.is_empty());
        Ok(())
    }
    #[tokio::test]
    async fn inventory_requires_transport_and_default_namespace() -> TestResult {
        let (state, ca) = build().await?;
        let admin = verified_cert(&ca, "admin", vec!["admin".into()], false, None).await?;
        let raw = request()?
            .method("PUT")
            .uri("/auth/v1/resources/app/default/demo")
            .body(axum::body::Body::empty())?;
        assert_eq!(send(&state, raw).await?.0, StatusCode::UNAUTHORIZED);
        let admin_req = request()?
            .method("PUT")
            .uri("/auth/v1/resources/app/default/demo")
            .extension(admin.clone())
            .body(axum::body::Body::empty())?;
        assert_eq!(send(&state, admin_req).await?.0, StatusCode::OK);
        let bad_ns = request()?
            .method("GET")
            .uri("/auth/v1/resources/app/private")
            .extension(admin)
            .body(axum::body::Body::empty())?;
        assert_eq!(send(&state, bad_ns).await?.0, StatusCode::BAD_REQUEST);
        Ok(())
    }
    #[tokio::test]
    async fn accepted_grant_session_issue_get_revoke_is_source_bound() -> TestResult {
        let (state, ca) = build().await?;
        pw_adminops::roles::put(
            &state.roles,
            &state.audit,
            "fixture",
            pw_rbac::Role {
                name: "viewer".into(),
                allow: vec![],
                deny: vec![],
                session_ttl: None,
                delegated_step_up: Vec::new(),
                require_mfa: false,
            },
            "session-fixture-role-viewer",
            Vec::new(),
        )
        .await?;
        let transport = verified_cert(&ca, "alice", vec!["viewer".into()], false, None).await?;
        let users = seed_web_user(&state, "alice", vec!["viewer".into()]).await?;
        let authority = required(
            users.verify_authority("alice", "fixture-password").await?,
            "accepted account",
        )?;
        let scim = pw_scim::ScimStore::new(state.backend.clone(), state.audit.clone())?;
        let mut engineering = pw_scim::UserGroup::new("engineering");
        engineering.members.push("alice".into());
        scim.put_group(engineering, "fixture", "session-scim-group", Vec::new())
            .await?;
        scim.put_binding(
            "engineering",
            vec!["admin".into()],
            "fixture",
            "session-scim-binding",
            Vec::new(),
        )
        .await?;
        let auth = required(transport.auth_context(), "transport auth context")?;
        let login = pw_websession::CompletedLogin {
            identity: auth.identity().clone(),
            connector_id: "local".into(),
            connector_revision: None,
            authentication_methods: vec!["password".into()],
            oidc_subject_binding: None,
            saml_subject_binding: None,
            saml_logout: None,
            source_binding: transport.source_binding().into(),
            source_ip: transport.source_ip(),
            credential_expires_at: auth.expires_at(),
            flow_id: "fixture-flow".into(),
            checks: vec![authority.check],
            login_token_id: None,
        };
        let context = state
            .web_sessions
            .complete_login("fixture-flow", login)
            .await?;
        let grant = required(context.grant_id().map(str::to_owned), "grant handle")?;
        let wrong_transport = verified_cert(&ca, "bob", vec!["viewer".into()], false, None).await?;
        let mut stolen = post(
            "/auth/v1/web_sessions",
            serde_json::json!({"grant": &grant}),
        )?;
        stolen.extensions_mut().insert(wrong_transport);
        assert!(send(&state, stolen).await?.0.is_client_error());
        let mut issue = post(
            "/auth/v1/web_sessions",
            serde_json::json!({"grant": &grant}),
        )?;
        issue.extensions_mut().insert(transport.clone());
        let (status, body) = send(&state, issue).await?;
        assert_eq!(status, StatusCode::OK);
        let session: WebSessionResp = serde_json::from_slice(&body)?;
        let accepted = state.web_sessions.validate(&session.token).await?;
        assert!(accepted.context.identity().roles.contains(&"viewer".into()));
        assert!(accepted.context.identity().roles.contains(&"admin".into()));
        let mut replay = post("/auth/v1/web_sessions", serde_json::json!({"grant": grant}))?;
        replay.extensions_mut().insert(transport.clone());
        assert!(send(&state, replay).await?.0.is_client_error());
        let mut get = request()?
            .method("GET")
            .uri(format!("/auth/v1/web_sessions/{}", session.session_id))
            .body(axum::body::Body::empty())?;
        get.extensions_mut().insert(transport.clone());
        assert_eq!(send(&state, get).await?.0, StatusCode::OK);
        let mut delete = request()?
            .method("DELETE")
            .uri(format!("/auth/v1/web_sessions/{}", session.session_id))
            .body(axum::body::Body::empty())?;
        delete.extensions_mut().insert(transport);
        assert_eq!(send(&state, delete).await?.0, StatusCode::OK);
        Ok(())
    }
}
