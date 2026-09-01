//! Role-based access control (design.md §3.4; Requirement 4).
//!
//! Evaluation is **deny-by-default** and **deny-precedence**: a request is allowed only if some
//! allow rule on the identity's roles matches and no deny rule matches. Label selectors interpolate
//! identity traits (`{{internal.logins}}`, `{{external.*}}`).
//!
//! This crate is intentionally free of an audit dependency: [`Checker`] returns a `Result`, and the
//! calling service emits the `access.denied` audit event on `Err` (Requirement 4.5). This avoids a
//! crate cycle (`rbac` -> `audit` -> ... ) and keeps RBAC a pure decision function.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use arc_swap::ArcSwap;
use async_trait::async_trait;
use pw_backend::{Backend, Item};
use pw_errs::{Error, Result};
use pw_identity::{Identity, Traits};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;

/// Resource labels.
pub type Labels = BTreeMap<String, String>;

/// Resource kinds RBAC can gate. `CertAuthority` deliberately serializes without a `ResourceKind`
/// prefix in the wider system; here all variants serialize to their snake_case string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceKind {
    Node,
    App,
    KubeCluster,
    Role,
    User,
    Token,
    Lock,
    AccessRequest,
    CertAuthority,
    /// An ephemeral Pathways runtime (specs/pathways; Requirement 11.1). Gated with owner-scoped
    /// label selectors so a non-admin can act only on the Pathways they own.
    Pathway,
    /// A trusted (leaf) cluster, used by the root-side gate that decides whether a user may route to
    /// a given leaf before any cross-cluster cert/tunnel work (specs/trusted-clusters; Requirement 8).
    Cluster,
    /// A durable session recording (specs/session-recording; REQ-031). A distinct, default-deny
    /// permission: reading transcripts (which may contain secrets) is never implied by access to the
    /// underlying resource or by the ability to create sessions — an operator must grant it via a
    /// role rule (`Recording` + `Read`/`List`).
    Recording,
    /// A reviewed database resource. Access is distinct from database session recording.
    Database,
}

/// Operations an identity may attempt on a resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Read,
    Write,
    List,
    Create,
    Delete,
    Ssh,
    Exec,
    /// Establish a protocol session to a resource. Default-deny unless explicitly granted.
    Connect,
}

/// A label selector. An empty selector matches every resource of the rule's kind. The special
/// entry `"*": "*"` matches everything. A value of `"*"` requires the key to be present with any
/// value. Otherwise the (interpolated) pattern must equal the resource's label value.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct LabelSelector(pub BTreeMap<String, String>);

/// A single allow/deny rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub resources: Vec<ResourceKind>,
    pub actions: Vec<Action>,
    #[serde(default)]
    pub labels: LabelSelector,
}

/// A named role: allow and deny rule sets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Role {
    pub name: String,
    #[serde(default)]
    pub allow: Vec<Rule>,
    #[serde(default)]
    pub deny: Vec<Rule>,
    /// Maximum session lifetime (seconds) this role imposes on issued credentials. `None` means the
    /// role adds no cap beyond the global `TtlCaps` (specs/per-session-mfa-and-ttl; REQ-123/124). The
    /// effective cap for a caller is the minimum over all their roles' `session_ttl`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_ttl: Option<u64>,
    /// When true, holders are denied access unless their certificate proves a fresh per-session MFA
    /// step-up (REQ-140/142). Default false keeps pre-feature roles unchanged (REQ-141).
    #[serde(default, skip_serializing_if = "is_false")]
    pub require_mfa: bool,
}

/// serde `skip_serializing_if` predicate: omit a `false` bool so pre-feature role docs are unchanged.
fn is_false(b: &bool) -> bool {
    !*b
}

impl Role {
    /// Validate a role's own fields (independent of the catalog). A `session_ttl` of `Some(0)` is
    /// rejected — zero would issue a credential that is already expired, and must not be read as
    /// "uncapped" (REQ-126).
    pub fn validate(&self) -> Result<()> {
        if self.session_ttl == Some(0) {
            return Err(Error::bad_parameter(format!(
                "role {}: session_ttl must be greater than zero",
                self.name
            )));
        }
        Ok(())
    }
}

/// Minimal resource views used by the convenience check methods.
#[derive(Debug, Clone)]
pub struct Node {
    pub name: String,
    pub labels: Labels,
}
#[derive(Debug, Clone)]
pub struct App {
    pub name: String,
    pub labels: Labels,
}
#[derive(Debug, Clone)]
pub struct KubeCluster {
    pub name: String,
    pub labels: Labels,
}

/// Anything carrying labels, for [`Checker::filter_resources`].
pub trait Labeled {
    fn labels(&self) -> &Labels;
}
impl Labeled for Node {
    fn labels(&self) -> &Labels {
        &self.labels
    }
}
impl Labeled for App {
    fn labels(&self) -> &Labels {
        &self.labels
    }
}
impl Labeled for KubeCluster {
    fn labels(&self) -> &Labels {
        &self.labels
    }
}

/// The RBAC decision contract. Only [`check_access`](Checker::check_access) is required; the
/// convenience checks default to it so every implementation shares one decision algorithm. The
/// generic [`filter_resources`](Checker::filter_resources) carries `where Self: Sized` so the trait
/// stays object-safe (`Arc<dyn Checker>`), which the admin console relies on (specs/admin-web-ui).
pub trait Checker: Send + Sync {
    fn check_access(
        &self,
        id: &Identity,
        kind: ResourceKind,
        action: Action,
        labels: &Labels,
    ) -> Result<()>;

    fn check_login(&self, id: &Identity, node: &Node, login: &str) -> Result<()> {
        self.check_access(id, ResourceKind::Node, Action::Ssh, &node.labels)?;
        let logins = id.traits.get("logins").cloned().unwrap_or_default();
        if logins.iter().any(|l| l == login) {
            Ok(())
        } else {
            Err(Error::access_denied(format!(
                "login {login} not permitted for {}",
                id.username
            )))
        }
    }

    fn check_kube_access(
        &self,
        id: &Identity,
        cluster: &KubeCluster,
        _groups: &[String],
    ) -> Result<()> {
        self.check_access(id, ResourceKind::KubeCluster, Action::Read, &cluster.labels)
    }

    fn check_app_access(&self, id: &Identity, app: &App) -> Result<()> {
        self.check_access(id, ResourceKind::App, Action::Read, &app.labels)
    }

    fn filter_resources<'a, T: Labeled>(
        &self,
        id: &Identity,
        kind: ResourceKind,
        rs: &'a [T],
    ) -> Vec<&'a T>
    where
        Self: Sized,
    {
        rs.iter()
            .filter(|r| {
                self.check_access(id, kind, Action::Read, r.labels())
                    .is_ok()
            })
            .collect()
    }
}

/// The core decision over a role catalog: **deny-by-default, deny-precedence**. Shared by every
/// [`Checker`] so [`RoleChecker`] (static) and [`DynamicChecker`] (hot-swappable) decide identically.
fn decide_access(
    roles: &BTreeMap<String, Role>,
    id: &Identity,
    kind: ResourceKind,
    action: Action,
    labels: &Labels,
) -> Result<()> {
    // Per-session MFA precondition (REQ-142): if the caller holds any resolvable role that requires
    // MFA and the certificate does not prove a fresh step-up, deny with a distinct MfaRequired error
    // (auditable apart from an ordinary authorization denial, REQ-147) before evaluating rules.
    if !id.mfa_verified {
        for role_name in &id.roles {
            if let Some(role) = roles.get(role_name) {
                if role.require_mfa {
                    return Err(Error::mfa_required(format!(
                        "role {role_name} requires per-session MFA"
                    )));
                }
            }
        }
    }
    let mut allow = Vec::new();
    let mut deny = Vec::new();
    for role_name in &id.roles {
        if let Some(role) = roles.get(role_name) {
            allow.extend(role.allow.iter());
            deny.extend(role.deny.iter());
        }
    }
    // Deny precedence: any matching deny rule wins.
    if deny
        .iter()
        .any(|r| rule_matches(r, kind, action, labels, &id.traits))
    {
        return Err(Error::access_denied(format!(
            "denied by deny rule: {action:?} on {kind:?}"
        )));
    }
    if allow
        .iter()
        .any(|r| rule_matches(r, kind, action, labels, &id.traits))
    {
        return Ok(());
    }
    Err(Error::access_denied(format!(
        "no allow rule grants {action:?} on {kind:?}"
    )))
}

/// A [`Checker`] backed by a fixed role catalog.
pub struct RoleChecker {
    roles: BTreeMap<String, Role>,
}

impl RoleChecker {
    /// Build from a role catalog (later definitions win on name collision).
    pub fn new(roles: Vec<Role>) -> Self {
        RoleChecker {
            roles: into_catalog(roles),
        }
    }
}

impl Checker for RoleChecker {
    fn check_access(
        &self,
        id: &Identity,
        kind: ResourceKind,
        action: Action,
        labels: &Labels,
    ) -> Result<()> {
        decide_access(&self.roles, id, kind, action, labels)
    }
}

/// Collapse a role list into a name-keyed catalog (later definitions win on name collision).
fn into_catalog(roles: Vec<Role>) -> BTreeMap<String, Role> {
    let mut map = BTreeMap::new();
    for r in roles {
        map.insert(r.name.clone(), r);
    }
    map
}

fn rule_matches(
    rule: &Rule,
    kind: ResourceKind,
    action: Action,
    labels: &Labels,
    traits: &Traits,
) -> bool {
    rule.resources.contains(&kind)
        && rule.actions.contains(&action)
        && selector_matches(&rule.labels, labels, traits)
}

fn selector_matches(sel: &LabelSelector, labels: &Labels, traits: &Traits) -> bool {
    for (k, pat) in &sel.0 {
        if k == "*" && pat == "*" {
            return true;
        }
        match labels.get(k) {
            None => return false,
            Some(_) if pat == "*" => continue,
            Some(v) => {
                let allowed = expand_pattern(pat, traits);
                if !allowed.iter().any(|a| a == v) {
                    return false;
                }
            }
        }
    }
    true
}

/// Expand a selector pattern. `{{internal.X}}` / `{{external.X}}` expand to the identity's trait
/// `X` values; any other string is a literal.
fn expand_pattern(pat: &str, traits: &Traits) -> Vec<String> {
    if let Some(inner) = pat.strip_prefix("{{").and_then(|s| s.strip_suffix("}}")) {
        let key = inner.trim().rsplit('.').next().unwrap_or("").trim();
        return traits.get(key).cloned().unwrap_or_default();
    }
    vec![pat.to_string()]
}

/// The default built-in roles (Requirement 4.6). `bot` may read CAs; the rest grant nothing.
pub fn builtin_roles() -> Vec<Role> {
    let bot = Role {
        name: "bot".to_string(),
        allow: vec![Rule {
            resources: vec![ResourceKind::CertAuthority],
            actions: vec![Action::Read],
            labels: LabelSelector::default(),
        }],
        deny: Vec::new(),
        session_ttl: None,
        require_mfa: false,
    };
    let empty = |name: &str| Role {
        name: name.to_string(),
        allow: Vec::new(),
        deny: Vec::new(),
        session_ttl: None,
        require_mfa: false,
    };
    vec![bot, empty("app"), empty("proxy"), empty("node")]
}

/// Built-in roles followed by operator roles (operator definitions override built-ins by name).
pub fn assemble_roles(operator: Vec<Role>) -> Vec<Role> {
    let mut roles = builtin_roles();
    roles.extend(operator);
    roles
}

// --- Runtime-editable role catalog (specs/admin-web-ui; Requirements 7, 8) --------------------

/// Where a role originates, which governs whether the admin console may edit it. Built-in and
/// config-derived roles are immutable; only `Editable` roles (created through the console and
/// persisted in the backend) may be changed or deleted at runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoleOrigin {
    Builtin,
    Config,
    Editable,
}

impl RoleOrigin {
    /// Whether a role of this origin may be mutated at runtime.
    pub fn editable(self) -> bool {
        matches!(self, RoleOrigin::Editable)
    }
}

/// A role together with its origin, as surfaced to the admin console.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredRole {
    pub role: Role,
    pub origin: RoleOrigin,
}

/// The runtime-editable role catalog contract. `list`/`get` expose every role (immutable and
/// editable); `put`/`delete` affect only editable roles and reject any attempt to shadow or mutate
/// an immutable one.
#[async_trait]
pub trait RoleStore: Send + Sync {
    async fn list(&self) -> Result<Vec<StoredRole>>;
    async fn get(&self, name: &str) -> Result<Option<StoredRole>>;
    async fn put(&self, role: Role) -> Result<()>;
    async fn delete(&self, name: &str) -> Result<()>;
}

/// The effective session-lifetime cap for a caller holding `roles`: the minimum of `global_cap` and
/// every `session_ttl` declared on the caller's roles (specs/per-session-mfa-and-ttl; REQ-127/128).
/// Roles that omit `session_ttl` contribute nothing (REQ-129); a role absent from the catalog is
/// resolved to "not present" and likewise contributes nothing. **Fail-closed (REQ-132):** a store
/// lookup error propagates as `Err`, so the caller denies issuance rather than issuing an
/// over-long-lived credential on incomplete policy.
pub async fn effective_session_cap(
    roles: &[String],
    store: &dyn RoleStore,
    global_cap: std::time::Duration,
) -> Result<std::time::Duration> {
    let mut cap = global_cap;
    for name in roles {
        if let Some(stored) = store.get(name).await? {
            if let Some(secs) = stored.role.session_ttl {
                cap = cap.min(std::time::Duration::from_secs(secs));
            }
        }
    }
    Ok(cap)
}

/// A [`Checker`] whose role catalog can be swapped atomically at runtime. Decisions read a lock-free
/// `ArcSwap` snapshot, so the hot path matches [`RoleChecker`]; a `replace` after an edit makes every
/// subsequent decision see the new catalog with no restart.
pub struct DynamicChecker {
    snapshot: ArcSwap<BTreeMap<String, Role>>,
}

impl DynamicChecker {
    /// Build from an initial role catalog (later definitions win on name collision).
    pub fn new(roles: Vec<Role>) -> Self {
        DynamicChecker {
            snapshot: ArcSwap::from_pointee(into_catalog(roles)),
        }
    }

    /// Atomically replace the catalog; subsequent `check_access` calls see the new roles.
    pub fn replace(&self, roles: Vec<Role>) {
        self.snapshot.store(Arc::new(into_catalog(roles)));
    }

    /// Snapshot the current role names (for tests/inspection).
    pub fn role_names(&self) -> Vec<String> {
        self.snapshot.load().keys().cloned().collect()
    }
}

impl Checker for DynamicChecker {
    fn check_access(
        &self,
        id: &Identity,
        kind: ResourceKind,
        action: Action,
        labels: &Labels,
    ) -> Result<()> {
        let snapshot = self.snapshot.load();
        decide_access(&snapshot, id, kind, action, labels)
    }
}

/// Backend-prefix under which editable roles are persisted.
const ROLE_PREFIX: &str = "/roles/";

fn role_key(name: &str) -> String {
    format!("{ROLE_PREFIX}{name}")
}

/// The half-open `[start, end)` range covering every editable-role key.
fn role_range() -> (String, String) {
    let mut end = ROLE_PREFIX.as_bytes().to_vec();
    if let Some(last) = end.last_mut() {
        *last = last.saturating_add(1);
    }
    (
        ROLE_PREFIX.to_string(),
        String::from_utf8(end).unwrap_or_else(|_| format!("{ROLE_PREFIX}\u{7f}")),
    )
}

/// Validate a role name is safe to use as a backend key and well-formed (Requirement 8.2). Rejects
/// empty names and any character outside `[A-Za-z0-9_-]` so a name can never escape `ROLE_PREFIX`.
fn validate_role_name(name: &str) -> Result<()> {
    if name.is_empty() {
        return Err(Error::bad_parameter("role name must not be empty"));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(Error::bad_parameter(format!(
            "role name '{name}' has invalid characters (allowed: A-Z a-z 0-9 - _)"
        )));
    }
    Ok(())
}

/// A [`RoleStore`] backed by the key-value [`Backend`]. Built-in and config-derived roles are seeded
/// immutably in memory; editable roles live under [`ROLE_PREFIX`]. Every successful `put`/`delete`
/// refreshes an owned [`DynamicChecker`] so authorization decisions reflect the change immediately.
pub struct BackendRoleStore {
    backend: Arc<dyn Backend>,
    /// Built-in ∪ config roles, keyed by name. These cannot be edited or shadowed.
    immutable: BTreeMap<String, StoredRole>,
    checker: Arc<DynamicChecker>,
}

impl BackendRoleStore {
    /// Seed the immutable catalog (built-ins overridden by `config_roles` on name) and load any
    /// persisted editable roles, building the initial checker snapshot.
    pub async fn new(backend: Arc<dyn Backend>, config_roles: Vec<Role>) -> Result<Arc<Self>> {
        let mut immutable = BTreeMap::new();
        for r in builtin_roles() {
            immutable.insert(
                r.name.clone(),
                StoredRole {
                    role: r,
                    origin: RoleOrigin::Builtin,
                },
            );
        }
        for r in config_roles {
            immutable.insert(
                r.name.clone(),
                StoredRole {
                    role: r,
                    origin: RoleOrigin::Config,
                },
            );
        }
        let store = Arc::new(BackendRoleStore {
            backend,
            immutable,
            checker: Arc::new(DynamicChecker::new(Vec::new())),
        });
        store.refresh().await?;
        Ok(store)
    }

    /// The owned checker, whose catalog tracks this store. Share this as the cluster's `Checker`.
    pub fn checker(&self) -> Arc<DynamicChecker> {
        self.checker.clone()
    }

    /// Load the persisted editable roles.
    async fn load_editable(&self) -> Result<Vec<StoredRole>> {
        let (start, end) = role_range();
        let items = self.backend.get_range(&start, &end, 0).await?;
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            let role: Role = serde_json::from_slice(&item.value)
                .map_err(|e| Error::internal(format!("role decode: {e}")))?;
            out.push(StoredRole {
                role,
                origin: RoleOrigin::Editable,
            });
        }
        Ok(out)
    }

    /// Rebuild the checker snapshot from immutable ∪ editable roles.
    async fn refresh(&self) -> Result<()> {
        let mut catalog: Vec<Role> = self.immutable.values().map(|s| s.role.clone()).collect();
        for sr in self.load_editable().await? {
            catalog.push(sr.role);
        }
        self.checker.replace(catalog);
        Ok(())
    }
}

#[async_trait]
impl RoleStore for BackendRoleStore {
    async fn list(&self) -> Result<Vec<StoredRole>> {
        let mut out: Vec<StoredRole> = self.immutable.values().cloned().collect();
        out.extend(self.load_editable().await?);
        out.sort_by(|a, b| a.role.name.cmp(&b.role.name));
        Ok(out)
    }

    async fn get(&self, name: &str) -> Result<Option<StoredRole>> {
        if let Some(sr) = self.immutable.get(name) {
            return Ok(Some(sr.clone()));
        }
        match self.backend.get(&role_key(name)).await {
            Ok(item) => {
                let role: Role = serde_json::from_slice(&item.value)
                    .map_err(|e| Error::internal(format!("role decode: {e}")))?;
                Ok(Some(StoredRole {
                    role,
                    origin: RoleOrigin::Editable,
                }))
            }
            Err(Error::NotFound(_)) => Ok(None),
            Err(e) => Err(e),
        }
    }

    async fn put(&self, role: Role) -> Result<()> {
        validate_role_name(&role.name)?;
        // An editable role may not shadow a built-in/config role (Requirement 8.3).
        if self.immutable.contains_key(&role.name) {
            return Err(Error::already_exists(format!(
                "role '{}' is built-in or config-derived and cannot be overridden",
                role.name
            )));
        }
        let value =
            serde_json::to_vec(&role).map_err(|e| Error::internal(format!("role encode: {e}")))?;
        self.backend
            .put(Item::new(role_key(&role.name), value))
            .await?;
        self.refresh().await
    }

    async fn delete(&self, name: &str) -> Result<()> {
        // Built-in/config roles are immutable (Requirement 8.3).
        if self.immutable.contains_key(name) {
            return Err(Error::bad_parameter(format!(
                "role '{name}' is built-in or config-derived and cannot be deleted"
            )));
        }
        self.backend.delete(&role_key(name)).await?;
        self.refresh().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_test_support::{required, TestResult};
    use std::time::Duration;

    fn ident(roles: &[&str]) -> Identity {
        Identity {
            username: "alice".into(),
            roles: roles.iter().map(|s| s.to_string()).collect(),
            traits: Traits::new(),
            mfa_verified: false,
        }
    }

    fn labels(pairs: &[(&str, &str)]) -> Labels {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn viewer() -> Role {
        Role {
            name: "viewer".into(),
            allow: vec![Rule {
                resources: vec![ResourceKind::App],
                actions: vec![Action::Read],
                labels: LabelSelector::default(),
            }],
            deny: Vec::new(),
            session_ttl: None,
            require_mfa: false,
        }
    }

    #[test]
    fn allow_rule_grants_access() {
        let c = RoleChecker::new(vec![viewer()]);
        assert!(c
            .check_access(
                &ident(&["viewer"]),
                ResourceKind::App,
                Action::Read,
                &Labels::new()
            )
            .is_ok());
    }

    #[test]
    fn deny_by_default_when_no_rule() {
        let c = RoleChecker::new(vec![viewer()]);
        assert!(matches!(
            c.check_access(
                &ident(&["viewer"]),
                ResourceKind::Node,
                Action::Ssh,
                &Labels::new()
            ),
            Err(Error::AccessDenied(_))
        ));
    }

    #[test]
    fn deny_rule_beats_allow_rule() {
        let mut role = viewer();
        role.deny = vec![Rule {
            resources: vec![ResourceKind::App],
            actions: vec![Action::Read],
            labels: LabelSelector({
                let mut m = BTreeMap::new();
                m.insert("env".into(), "prod".into());
                m
            }),
        }];
        let c = RoleChecker::new(vec![role]);
        // Allowed in general, but denied for env=prod specifically.
        assert!(c
            .check_access(
                &ident(&["viewer"]),
                ResourceKind::App,
                Action::Read,
                &labels(&[("env", "dev")])
            )
            .is_ok());
        assert!(matches!(
            c.check_access(
                &ident(&["viewer"]),
                ResourceKind::App,
                Action::Read,
                &labels(&[("env", "prod")])
            ),
            Err(Error::AccessDenied(_))
        ));
    }

    #[test]
    fn label_selector_must_match() {
        let role = Role {
            name: "prod-only".into(),
            allow: vec![Rule {
                resources: vec![ResourceKind::App],
                actions: vec![Action::Read],
                labels: LabelSelector({
                    let mut m = BTreeMap::new();
                    m.insert("env".into(), "prod".into());
                    m
                }),
            }],
            deny: Vec::new(),
            session_ttl: None,
            require_mfa: false,
        };
        let c = RoleChecker::new(vec![role]);
        let id = ident(&["prod-only"]);
        assert!(c
            .check_access(
                &id,
                ResourceKind::App,
                Action::Read,
                &labels(&[("env", "prod")])
            )
            .is_ok());
        assert!(c
            .check_access(
                &id,
                ResourceKind::App,
                Action::Read,
                &labels(&[("env", "dev")])
            )
            .is_err());
    }

    #[test]
    fn trait_interpolation_matches_label() {
        let role = Role {
            name: "team".into(),
            allow: vec![Rule {
                resources: vec![ResourceKind::App],
                actions: vec![Action::Read],
                labels: LabelSelector({
                    let mut m = BTreeMap::new();
                    m.insert("team".into(), "{{internal.teams}}".into());
                    m
                }),
            }],
            deny: Vec::new(),
            session_ttl: None,
            require_mfa: false,
        };
        let c = RoleChecker::new(vec![role]);
        let mut id = ident(&["team"]);
        id.traits
            .insert("teams".into(), vec!["payments".into(), "infra".into()]);
        assert!(c
            .check_access(
                &id,
                ResourceKind::App,
                Action::Read,
                &labels(&[("team", "payments")])
            )
            .is_ok());
        assert!(c
            .check_access(
                &id,
                ResourceKind::App,
                Action::Read,
                &labels(&[("team", "marketing")])
            )
            .is_err());
    }

    #[test]
    fn builtin_bot_allows_only_cert_authority_read() {
        let c = RoleChecker::new(builtin_roles());
        let bot = ident(&["bot"]);
        assert!(c
            .check_access(
                &bot,
                ResourceKind::CertAuthority,
                Action::Read,
                &Labels::new()
            )
            .is_ok());
        assert!(c
            .check_access(&bot, ResourceKind::App, Action::Read, &Labels::new())
            .is_err());
    }

    #[test]
    fn check_login_requires_login_in_traits() {
        let role = Role {
            name: "ssh".into(),
            allow: vec![Rule {
                resources: vec![ResourceKind::Node],
                actions: vec![Action::Ssh],
                labels: LabelSelector::default(),
            }],
            deny: Vec::new(),
            session_ttl: None,
            require_mfa: false,
        };
        let c = RoleChecker::new(vec![role]);
        let mut id = ident(&["ssh"]);
        id.traits.insert("logins".into(), vec!["alice".into()]);
        let node = Node {
            name: "n1".into(),
            labels: Labels::new(),
        };
        assert!(c.check_login(&id, &node, "alice").is_ok());
        assert!(matches!(
            c.check_login(&id, &node, "root"),
            Err(Error::AccessDenied(_))
        ));
    }

    #[test]
    fn assemble_appends_operator_roles() {
        let roles = assemble_roles(vec![viewer()]);
        assert!(roles.iter().any(|r| r.name == "bot"));
        assert!(roles.iter().any(|r| r.name == "viewer"));
    }

    #[test]
    fn resource_kind_serializes_snake_case() -> TestResult {
        let json = serde_json::to_string(&ResourceKind::KubeCluster)?;
        assert_eq!(json, "\"kube_cluster\"");
        let ca = serde_json::to_string(&ResourceKind::CertAuthority)?;
        assert_eq!(ca, "\"cert_authority\"");
        let pw = serde_json::to_string(&ResourceKind::Pathway)?;
        assert_eq!(pw, "\"pathway\"");
        let rec = serde_json::to_string(&ResourceKind::Recording)?;
        assert_eq!(rec, "\"recording\"");
        Ok(())
    }

    /// Recording read is denied by default when no role grants it (REQ-032).
    #[test]
    fn recording_access_denied_by_default() {
        let c = RoleChecker::new(vec![viewer()]);
        assert!(matches!(
            c.check_access(
                &ident(&["viewer"]),
                ResourceKind::Recording,
                Action::List,
                &Labels::new()
            ),
            Err(Error::AccessDenied(_))
        ));
        assert!(matches!(
            c.check_access(
                &ident(&["viewer"]),
                ResourceKind::Recording,
                Action::Read,
                &Labels::new()
            ),
            Err(Error::AccessDenied(_))
        ));
    }

    /// A role granting broad Node/App access does NOT imply Recording access — the permission is
    /// distinct (REQ-031). `viewer` grants App:Read; an SSH role grants Node:Ssh; neither reads
    /// recordings.
    #[test]
    fn recording_not_implied_by_other_resource_access() {
        let ssh_role = Role {
            name: "ssh".into(),
            allow: vec![Rule {
                resources: vec![ResourceKind::Node, ResourceKind::App],
                actions: vec![Action::Ssh, Action::Read, Action::List, Action::Exec],
                labels: LabelSelector::default(),
            }],
            deny: Vec::new(),
            session_ttl: None,
            require_mfa: false,
        };
        let c = RoleChecker::new(vec![ssh_role]);
        let id = ident(&["ssh"]);
        // Has node/app access...
        assert!(c
            .check_access(&id, ResourceKind::App, Action::Read, &Labels::new())
            .is_ok());
        // ...but recording read/list is still denied.
        assert!(c
            .check_access(&id, ResourceKind::Recording, Action::Read, &Labels::new())
            .is_err());
        assert!(c
            .check_access(&id, ResourceKind::Recording, Action::List, &Labels::new())
            .is_err());
    }

    /// An explicit Recording rule grants read/list access (the permission an operator's admin role
    /// carries).
    #[test]
    fn recording_read_granted_by_explicit_rule() {
        let auditor = Role {
            name: "auditor".into(),
            allow: vec![Rule {
                resources: vec![ResourceKind::Recording],
                actions: vec![Action::Read, Action::List],
                labels: LabelSelector::default(),
            }],
            deny: Vec::new(),
            session_ttl: None,
            require_mfa: false,
        };
        let c = RoleChecker::new(vec![auditor]);
        let id = ident(&["auditor"]);
        assert!(c
            .check_access(&id, ResourceKind::Recording, Action::Read, &Labels::new())
            .is_ok());
        assert!(c
            .check_access(&id, ResourceKind::Recording, Action::List, &Labels::new())
            .is_ok());
        // But it does not leak into other resources.
        assert!(c
            .check_access(&id, ResourceKind::Node, Action::Ssh, &Labels::new())
            .is_err());
    }

    #[test]
    fn database_connect_requires_explicit_grant_and_honors_deny() {
        let mut operator = Role {
            name: "database-operator".into(),
            allow: vec![Rule {
                resources: vec![ResourceKind::Database],
                actions: vec![Action::Connect],
                labels: LabelSelector::default(),
            }],
            deny: vec![Rule {
                resources: vec![ResourceKind::Database],
                actions: vec![Action::Connect],
                labels: LabelSelector(labels(&[("environment", "production")])),
            }],
            session_ttl: None,
            require_mfa: false,
        };
        let checker = RoleChecker::new(vec![operator.clone()]);
        let identity = ident(&["database-operator"]);
        assert!(checker
            .check_access(
                &identity,
                ResourceKind::Database,
                Action::Connect,
                &Labels::new()
            )
            .is_ok());
        assert!(matches!(
            checker.check_access(
                &identity,
                ResourceKind::Database,
                Action::Connect,
                &labels(&[("environment", "production")]),
            ),
            Err(Error::AccessDenied(_))
        ));
        operator.allow.clear();
        let checker = RoleChecker::new(vec![operator]);
        assert!(checker
            .check_access(
                &identity,
                ResourceKind::Database,
                Action::Connect,
                &Labels::new()
            )
            .is_err());
    }

    #[test]
    fn database_connect_honors_per_session_mfa() {
        let checker = RoleChecker::new(vec![Role {
            name: "database-mfa".into(),
            allow: vec![Rule {
                resources: vec![ResourceKind::Database],
                actions: vec![Action::Connect],
                labels: LabelSelector::default(),
            }],
            deny: vec![],
            session_ttl: None,
            require_mfa: true,
        }]);
        let mut identity = ident(&["database-mfa"]);
        assert!(matches!(
            checker.check_access(
                &identity,
                ResourceKind::Database,
                Action::Connect,
                &Labels::new()
            ),
            Err(Error::MfaRequired(_))
        ));
        identity.mfa_verified = true;
        assert!(checker
            .check_access(
                &identity,
                ResourceKind::Database,
                Action::Connect,
                &Labels::new()
            )
            .is_ok());
    }

    /// A role granting Pathway create/delete scoped to `owner: {{internal.username}}` lets an owner
    /// act on their own Pathway but not on another user's (Requirement 11.1).
    #[test]
    fn pathway_owner_label_scopes_access() {
        let role = Role {
            name: "pathway-user".into(),
            allow: vec![Rule {
                resources: vec![ResourceKind::Pathway],
                actions: vec![Action::Create, Action::Read, Action::Delete],
                labels: LabelSelector({
                    let mut m = BTreeMap::new();
                    m.insert("owner".into(), "{{internal.username}}".into());
                    m
                }),
            }],
            deny: Vec::new(),
            session_ttl: None,
            require_mfa: false,
        };
        let c = RoleChecker::new(vec![role]);
        let mut id = ident(&["pathway-user"]);
        id.traits.insert("username".into(), vec!["alice".into()]);

        // Alice may act on a Pathway she owns...
        assert!(c
            .check_access(
                &id,
                ResourceKind::Pathway,
                Action::Read,
                &labels(&[("owner", "alice")])
            )
            .is_ok());
        // ...but not on one owned by someone else.
        assert!(matches!(
            c.check_access(
                &id,
                ResourceKind::Pathway,
                Action::Delete,
                &labels(&[("owner", "bob")])
            ),
            Err(Error::AccessDenied(_))
        ));
    }

    /// Without a Pathway-granting role, creation is denied by default (Requirement 11.2).
    #[test]
    fn pathway_create_denied_by_default() {
        let c = RoleChecker::new(vec![viewer()]);
        assert!(matches!(
            c.check_access(
                &ident(&["viewer"]),
                ResourceKind::Pathway,
                Action::Create,
                &Labels::new()
            ),
            Err(Error::AccessDenied(_))
        ));
    }

    // --- DynamicChecker parity + live refresh -----------------------------------------------

    /// The dynamic checker must decide identically to the static one over the same catalog
    /// (Requirement 8.1 must not change authorization semantics).
    #[test]
    fn dynamic_checker_matches_role_checker() {
        let mut denying = viewer();
        denying.deny = vec![Rule {
            resources: vec![ResourceKind::App],
            actions: vec![Action::Read],
            labels: LabelSelector({
                let mut m = BTreeMap::new();
                m.insert("env".into(), "prod".into());
                m
            }),
        }];
        let roles = vec![denying, pathway_user()];
        let stat = RoleChecker::new(roles.clone());
        let dync = DynamicChecker::new(roles);

        let ids = [
            ident(&["viewer"]),
            pathway_user_ident("alice"),
            ident(&["nobody"]),
        ];
        let cases = [
            (ResourceKind::App, Action::Read, labels(&[("env", "dev")])),
            (ResourceKind::App, Action::Read, labels(&[("env", "prod")])),
            (
                ResourceKind::Pathway,
                Action::Create,
                labels(&[("owner", "alice")]),
            ),
            (
                ResourceKind::Pathway,
                Action::Delete,
                labels(&[("owner", "bob")]),
            ),
            (ResourceKind::Node, Action::Ssh, Labels::new()),
        ];
        for id in &ids {
            for (kind, action, lbls) in &cases {
                assert_eq!(
                    stat.check_access(id, *kind, *action, lbls).is_ok(),
                    dync.check_access(id, *kind, *action, lbls).is_ok(),
                    "divergence for {:?} {:?} {:?} {:?}",
                    id.roles,
                    kind,
                    action,
                    lbls
                );
            }
        }
    }

    #[test]
    fn dynamic_checker_replace_changes_next_decision() {
        let dync = DynamicChecker::new(vec![]);
        let id = pathway_user_ident("alice");
        // Empty catalog: denied by default.
        assert!(dync
            .check_access(
                &id,
                ResourceKind::Pathway,
                Action::Create,
                &labels(&[("owner", "alice")])
            )
            .is_err());
        // After replacing the catalog with a granting role, the very next decision allows it.
        dync.replace(vec![pathway_user()]);
        assert!(dync
            .check_access(
                &id,
                ResourceKind::Pathway,
                Action::Create,
                &labels(&[("owner", "alice")])
            )
            .is_ok());
        // Removing it again denies.
        dync.replace(vec![]);
        assert!(dync
            .check_access(
                &id,
                ResourceKind::Pathway,
                Action::Create,
                &labels(&[("owner", "alice")])
            )
            .is_err());
    }

    fn pathway_user() -> Role {
        Role {
            name: "pathway-user".into(),
            allow: vec![Rule {
                resources: vec![ResourceKind::Pathway],
                actions: vec![Action::Create, Action::Read, Action::Delete],
                labels: LabelSelector({
                    let mut m = BTreeMap::new();
                    m.insert("owner".into(), "{{internal.username}}".into());
                    m
                }),
            }],
            deny: Vec::new(),
            session_ttl: None,
            require_mfa: false,
        }
    }

    fn pathway_user_ident(name: &str) -> Identity {
        let mut id = Identity {
            username: name.into(),
            roles: vec!["pathway-user".into()],
            traits: Traits::new(),
            mfa_verified: false,
        };
        id.traits.insert("username".into(), vec![name.into()]);
        id
    }

    // --- BackendRoleStore CRUD + validation -------------------------------------------------

    fn editable_role(name: &str) -> Role {
        Role {
            name: name.into(),
            allow: vec![Rule {
                resources: vec![ResourceKind::App],
                actions: vec![Action::Read],
                labels: LabelSelector::default(),
            }],
            deny: Vec::new(),
            session_ttl: None,
            require_mfa: false,
        }
    }

    #[tokio::test]
    async fn store_seeds_builtin_and_config_roles() -> TestResult {
        let backend = pw_backend::MemoryBackend::new();
        let store = BackendRoleStore::new(backend, vec![viewer()]).await?;
        let listed = store.list().await?;
        let by_name: BTreeMap<_, _> = listed
            .iter()
            .map(|s| (s.role.name.as_str(), s.origin))
            .collect();
        assert_eq!(by_name.get("bot"), Some(&RoleOrigin::Builtin));
        assert_eq!(by_name.get("viewer"), Some(&RoleOrigin::Config));
        // The seeded checker already knows the config role.
        assert!(store.checker().role_names().iter().any(|n| n == "viewer"));
        Ok(())
    }

    #[tokio::test]
    async fn store_put_get_delete_roundtrip_and_live_effect() -> TestResult {
        let backend = pw_backend::MemoryBackend::new();
        let store = BackendRoleStore::new(backend, vec![]).await?;
        let checker = store.checker();
        let id = Identity {
            username: "u".into(),
            roles: vec!["readers".into()],
            traits: Traits::new(),
            mfa_verified: false,
        };

        // Before creation: denied (role unknown).
        assert!(checker
            .check_access(&id, ResourceKind::App, Action::Read, &Labels::new())
            .is_err());

        store.put(editable_role("readers")).await?;
        // The new role takes effect on the shared checker immediately.
        assert!(checker
            .check_access(&id, ResourceKind::App, Action::Read, &Labels::new())
            .is_ok());

        let got = required(store.get("readers").await?, "readers role missing")?;
        assert_eq!(got.origin, RoleOrigin::Editable);
        assert_eq!(got.role.allow.len(), 1);

        store.delete("readers").await?;
        assert!(store.get("readers").await?.is_none());
        // Deletion also takes effect live.
        assert!(checker
            .check_access(&id, ResourceKind::App, Action::Read, &Labels::new())
            .is_err());
        Ok(())
    }

    #[tokio::test]
    async fn store_rejects_shadowing_immutable() -> TestResult {
        let backend = pw_backend::MemoryBackend::new();
        let store = BackendRoleStore::new(backend, vec![viewer()]).await?;
        // Cannot create an editable role named after a built-in or config role.
        assert!(matches!(
            store.put(editable_role("bot")).await,
            Err(Error::AlreadyExists(_))
        ));
        assert!(matches!(
            store.put(editable_role("viewer")).await,
            Err(Error::AlreadyExists(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn store_rejects_deleting_immutable() -> TestResult {
        let backend = pw_backend::MemoryBackend::new();
        let store = BackendRoleStore::new(backend, vec![viewer()]).await?;
        assert!(matches!(
            store.delete("bot").await,
            Err(Error::BadParameter(_))
        ));
        assert!(matches!(
            store.delete("viewer").await,
            Err(Error::BadParameter(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn store_rejects_malformed_name_with_no_write() -> TestResult {
        let backend = pw_backend::MemoryBackend::new();
        let store = BackendRoleStore::new(backend, vec![]).await?;
        assert!(matches!(
            store.put(editable_role("")).await,
            Err(Error::BadParameter(_))
        ));
        // A name that could escape the key prefix is rejected.
        assert!(matches!(
            store.put(editable_role("../etc")).await,
            Err(Error::BadParameter(_))
        ));
        // Nothing was persisted.
        assert!(store.get("../etc").await?.is_none());
        assert_eq!(
            store
                .list()
                .await?
                .iter()
                .filter(|s| s.origin == RoleOrigin::Editable)
                .count(),
            0
        );
        Ok(())
    }

    #[tokio::test]
    async fn store_delete_missing_editable_is_not_found() -> TestResult {
        let backend = pw_backend::MemoryBackend::new();
        let store = BackendRoleStore::new(backend, vec![]).await?;
        assert!(matches!(
            store.delete("ghost").await,
            Err(Error::NotFound(_))
        ));
        Ok(())
    }

    // --- per-session MFA + per-role session TTL (specs/per-session-mfa-and-ttl) -----------------

    fn role_with(name: &str, session_ttl: Option<u64>, require_mfa: bool) -> Role {
        Role {
            name: name.into(),
            allow: Vec::new(),
            deny: Vec::new(),
            session_ttl,
            require_mfa,
        }
    }

    #[test]
    fn role_validate_rejects_zero_session_ttl() {
        // REQ-126: zero is invalid (would issue an already-expired credential), not "uncapped".
        assert!(role_with("r", Some(0), false).validate().is_err());
        // None and positive are valid.
        assert!(role_with("r", None, false).validate().is_ok());
        assert!(role_with("r", Some(1), false).validate().is_ok());
    }

    #[test]
    fn role_new_fields_serde_roundtrip_and_defaults() -> TestResult {
        // REQ-125/145: present values round-trip; absent stays absent/false.
        let r = role_with("admin", Some(900), true);
        let json = serde_json::to_string(&r)?;
        assert_eq!(serde_json::from_str::<Role>(&json)?, r);
        // REQ-124/141: a pre-feature doc without the fields parses with None/false.
        let legacy: Role = serde_json::from_str(r#"{"name":"old","allow":[],"deny":[]}"#)?;
        assert_eq!(legacy.session_ttl, None);
        assert!(!legacy.require_mfa);
        // The defaults are omitted from the serialized form (skip_serializing_if).
        let plain = serde_json::to_string(&role_with("p", None, false))?;
        assert!(!plain.contains("session_ttl"), "None omitted: {plain}");
        assert!(!plain.contains("require_mfa"), "false omitted: {plain}");
        Ok(())
    }

    async fn store_with(roles: Vec<Role>) -> TestResult<Arc<BackendRoleStore>> {
        let backend = pw_backend::MemoryBackend::new();
        let store = BackendRoleStore::new(backend, vec![]).await?;
        for r in roles {
            store.put(r).await?;
        }
        Ok(store)
    }

    #[tokio::test]
    async fn effective_cap_is_global_when_no_role_declares_one() -> TestResult {
        // REQ-129: roles without session_ttl leave the global cap unchanged.
        let store = store_with(vec![role_with("dev", None, false)]).await?;
        let cap = effective_session_cap(&["dev".into()], store.as_ref(), Duration::from_secs(3600))
            .await?;
        assert_eq!(cap, Duration::from_secs(3600));
        Ok(())
    }

    #[tokio::test]
    async fn effective_cap_is_min_across_roles_below_global() -> TestResult {
        // REQ-127/128: smallest declared session_ttl wins, floored by the global cap.
        let store = store_with(vec![
            role_with("a", Some(1800), false),
            role_with("b", Some(300), false),
            role_with("c", None, false),
        ])
        .await?;
        let cap = effective_session_cap(
            &["a".into(), "b".into(), "c".into()],
            store.as_ref(),
            Duration::from_secs(3600),
        )
        .await?;
        assert_eq!(cap, Duration::from_secs(300), "most restrictive role wins");
        Ok(())
    }

    #[tokio::test]
    async fn effective_cap_never_exceeds_global_even_if_role_is_larger() -> TestResult {
        // A role asking for longer than the global cap cannot loosen it.
        let store = store_with(vec![role_with("long", Some(99999), false)]).await?;
        let cap =
            effective_session_cap(&["long".into()], store.as_ref(), Duration::from_secs(3600))
                .await?;
        assert_eq!(cap, Duration::from_secs(3600));
        Ok(())
    }

    /// A RoleStore whose `get` always errors, to exercise the fail-closed path (REQ-132).
    struct FailingStore;
    #[async_trait]
    impl RoleStore for FailingStore {
        async fn list(&self) -> Result<Vec<StoredRole>> {
            Err(Error::unavailable("store down"))
        }
        async fn get(&self, _name: &str) -> Result<Option<StoredRole>> {
            Err(Error::unavailable("store down"))
        }
        async fn put(&self, _role: Role) -> Result<()> {
            Ok(())
        }
        async fn delete(&self, _name: &str) -> Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn effective_cap_fails_closed_on_store_error() {
        // REQ-132: an unreadable store denies issuance rather than silently ignoring caps.
        let r =
            effective_session_cap(&["x".into()], &FailingStore, Duration::from_secs(3600)).await;
        assert!(r.is_err(), "store error must propagate");
    }

    #[test]
    fn evaluate_enforces_require_mfa_fail_closed() {
        let mfa_role = Role {
            name: "prod-admin".into(),
            allow: vec![Rule {
                resources: vec![ResourceKind::Node],
                actions: vec![Action::Ssh],
                labels: LabelSelector(BTreeMap::from([("*".into(), "*".into())])),
            }],
            deny: Vec::new(),
            session_ttl: None,
            require_mfa: true,
        };
        let checker = RoleChecker::new(vec![mfa_role]);
        let node_labels = Labels::new();

        // REQ-142/143: holder without the MFAVerified claim is denied with MfaRequired (not AccessDenied).
        let mut unverified = ident(&["prod-admin"]);
        unverified.mfa_verified = false;
        assert!(matches!(
            checker.check_access(&unverified, ResourceKind::Node, Action::Ssh, &node_labels),
            Err(Error::MfaRequired(_))
        ));

        // With the claim, the same request is allowed by the role's rule.
        let mut verified = ident(&["prod-admin"]);
        verified.mfa_verified = true;
        assert!(checker
            .check_access(&verified, ResourceKind::Node, Action::Ssh, &node_labels)
            .is_ok());
    }

    #[test]
    fn evaluate_ignores_mfa_claim_when_no_role_requires_it() {
        // REQ-144: a role that does not require MFA is unaffected by the claim's presence/absence.
        let checker = RoleChecker::new(vec![Role {
            name: "viewer".into(),
            allow: vec![Rule {
                resources: vec![ResourceKind::App],
                actions: vec![Action::Read],
                labels: LabelSelector(BTreeMap::from([("*".into(), "*".into())])),
            }],
            deny: Vec::new(),
            session_ttl: None,
            require_mfa: false,
        }]);
        let mut id = ident(&["viewer"]);
        id.mfa_verified = false;
        assert!(checker
            .check_access(&id, ResourceKind::App, Action::Read, &Labels::new())
            .is_ok());
    }
}
