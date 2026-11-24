//! Shared state for the admin console API, assembled once in `pathward-server` and injected into the
//! router. Spans proxy-side state (relays) and auth-side state (orchestrator, audit, sessions, KV)
//! because both run in one binary (specs/admin-web-ui §Architecture).

use crate::health::HealthSource;
use pw_audit::Log;
use pw_backend::Backend;
use pw_config::ConfigHandle;
use pw_locks::LockStore;
use pw_metrics::Metrics;
use pw_pathways_remote::HostRegistry;
use pw_pathways_svc::Orchestrator;
use pw_rbac::{Checker, RoleStore};
use pw_recording::RecordingStore;
use pw_tunnel::RelayPool;
use pw_websession::SessionManager;
use std::sync::Arc;

/// Everything the admin API handlers need. All handles are shared (`Arc`) with the running services.
pub struct AdminState {
    pub sessions: Arc<dyn SessionManager>,
    pub checker: Arc<dyn Checker>,
    pub roles: Arc<dyn RoleStore>,
    pub relays: Arc<RelayPool>,
    pub hosts: Arc<HostRegistry>,
    pub pathways: Option<Arc<Orchestrator>>,
    pub providers: Arc<pw_sso::registry::ProviderRegistry>,
    pub config: Arc<ConfigHandle>,
    pub metrics: Arc<Metrics>,
    pub audit: Arc<dyn Log>,
    pub backend: Arc<dyn Backend>,
    /// Read-side access to durable session recordings (specs/session-recording; REQ-024).
    pub recordings: Arc<RecordingStore>,
    pub locks: Arc<dyn LockStore>,
    /// Local web-user store for console login + management (specs/admin-console-completion).
    pub assignment_writers: std::sync::Arc<pw_adminops::okta::assignment::Writers>,
    pub web_users: Arc<pw_webuser::WebUserStore>,
    /// Live service-health source for the dashboard overview (Requirement 8).
    pub health: Arc<dyn HealthSource>,
    pub cluster: String,
    /// Whether the CA is durable; trusted-cluster token minting is refused when false
    /// (specs/trusted-clusters; Requirement 14.3).
    pub persistent_ca: bool,
    /// The proxy's public address (`host:port`) and SNI, baked into generated relay YAML and the
    /// federation leaf-join config (specs/resources-console; Requirement 4, 5).
    pub proxy_public_addr: String,
    pub proxy_sni: String,
}
