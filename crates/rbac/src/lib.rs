//! Role-based access control (design.md §3.4; Requirement 4).
//!
//! Evaluation is **deny-by-default** and **deny-precedence**: a request is allowed only if some
//! allow rule on the identity's roles matches and no deny rule matches. Label selectors interpolate
//! identity traits (`{{internal.logins}}`, `{{external.*}}`).
//!
//!
//! Policy evaluation is pure. Runtime role authority uses accepted audit publication and retained
//! revision guards; calling services emit their own `access.denied` events on denial.
pub mod workload;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use pw_audit::{AuditEvent, AuditIntent, AuditReceipt, Log};
use pw_backend::{
    authority::{AdmissionChecks, AuthorityStatus, AuthorityTask, AuthorityWatch, CacheState},
    Backend, Batch, Condition, Event, Item, Mutation,
};
use pw_errs::{Error, Result};
use pw_identity::{Identity, Traits};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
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
    /// Administrative Okta integration operations are isolated from generic access requests.
    OktaIntegration,
    /// Separately enrolled generic SCIM and Entra readers. Never inherited from Okta operations.
    WorkforceIntegration,
    /// A direct AWS IAM Identity Center assignment. Inbound login and workforce
    /// directory permissions do not authorize these operations.
    AwsAssignment,
    /// A separately enrolled Okta telemetry stream; never a source of login or assignment authority.
    IdentitySecurity,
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
    /// An operator-owned native workload identity definition.
    WorkloadIdentity,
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
    /// Issue a native workload identity. This is intentionally not implied by any other action.
    Issue,
    OktaTest,
    OktaPublish,
    OktaViewPersonalData,
    OktaScan,
    OktaManageRules,
    OktaReview,
    OktaReactivate,
    OktaEnableWrites,
    OktaCleanup,
    AwsReview,
    AwsConsent,
    TelemetryDisable,
    TelemetryPurge,
}

/// A label selector. An empty selector matches every resource of the rule's kind. The special
/// entry `"*": "*"` matches everything. A value of `"*"` requires the key to be present with any
/// value. Otherwise the (interpolated) pattern must equal the resource's label value.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct LabelSelector(pub BTreeMap<String, String>);

/// A single allow/deny rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub resources: Vec<ResourceKind>,
    pub actions: Vec<Action>,
    #[serde(default)]
    pub labels: LabelSelector,
}

/// A named role: allow and deny rule sets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Role {
    pub name: String,
    #[serde(default)]
    pub allow: Vec<Rule>,
    #[serde(default)]
    pub deny: Vec<Rule>,
    /// Matching rules require single-use approval in addition to ordinary authorization.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub delegated_step_up: Vec<Rule>,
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
        if self
            .allow
            .iter()
            .any(|r| r.actions.contains(&Action::Issue) && !workload::literal_issue_rule(r))
        {
            return Err(Error::bad_parameter(
                "issue grants require workload_identity and nonempty literal labels",
            ));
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

/// Async final authorization. Implementations return the fresh predicates that must fence the
/// caller's existing atomic operation.
#[async_trait]
pub trait Checker: Send + Sync {
    async fn check_access(
        &self,
        id: &Identity,
        kind: ResourceKind,
        action: Action,
        labels: &Labels,
    ) -> Result<AdmissionChecks>;
    fn cache_state(&self) -> CacheState;

    /// An unlabelled relay cannot demonstrate that it serves a specific Connect target.
    async fn check_unlabelled_kube_relay(&self, id: &Identity) -> Result<AdmissionChecks>;

    /// A checker without a delegated-policy authority may never admit a delegated spend.
    async fn check_action(
        &self, id: &Identity, kind: ResourceKind, action: Action, labels: &Labels,
    ) -> Result<ActionAdmission> {
        self.check_access(id, kind, action, labels).await.map(ActionAdmission::Ordinary)
    }

    async fn check_login(
        &self,
        id: &Identity,
        node: &Node,
        login: &str,
    ) -> Result<AdmissionChecks> {
        let checks = self
            .check_access(id, ResourceKind::Node, Action::Ssh, &node.labels)
            .await?;
        let logins = id.traits.get("logins").cloned().unwrap_or_default();
        if logins.iter().any(|l| l == login) {
            Ok(checks)
        } else {
            Err(Error::access_denied(format!(
                "login {login} not permitted for {}",
                id.username
            )))
        }
    }

    async fn check_kube_access(
        &self,
        id: &Identity,
        cluster: &KubeCluster,
        _groups: &[String],
    ) -> Result<AdmissionChecks> {
        self.check_access(id, ResourceKind::KubeCluster, Action::Read, &cluster.labels)
            .await
    }

    async fn check_app_access(&self, id: &Identity, app: &App) -> Result<AdmissionChecks> {
        self.check_access(id, ResourceKind::App, Action::Read, &app.labels)
            .await
    }
}

/// The core decision over a role catalog: deny-by-default and deny-precedence. Shared by the
/// pure prefilter and the dynamic authority evaluator, which use identical policy semantics.
fn decide_access(
    roles: &BTreeMap<String, Role>,
    id: &Identity,
    kind: ResourceKind,
    action: Action,
    labels: &Labels,
) -> Result<()> {
    let held = id.roles.iter().filter_map(|name| roles.get(name));
    if evaluate_action(held, id, kind, action, labels)? {
        return Err(Error::mfa_required("operation requires delegated approval"));
    }
    Ok(())
}

/// `true` means ordinary RBAC passed but this exact action still needs approval.
fn evaluate_action<'a>(
    roles: impl Iterator<Item = &'a Role> + Clone,
    id: &Identity,
    kind: ResourceKind,
    action: Action,
    labels: &Labels,
) -> Result<bool> {
    if action == Action::Issue {
        return Err(Error::access_denied(
            "workload issuance requires recipient and delegated role authorization",
        ));
    }
    if !id.mfa_verified {
        if let Some(role) = roles.clone().find(|role| role.require_mfa) {
            return Err(Error::mfa_required(format!(
                "role {} requires per-session MFA",
                role.name
            )));
        }
    }
    let matches = |r: &Rule| rule_matches(r, kind, action, labels, &id.traits);
    let mut allowed = false;
    let mut delegated = false;
    for role in roles {
        if role.deny.iter().any(matches) {
            return Err(Error::access_denied(format!(
                "denied by deny rule: {action:?} on {kind:?}"
            )));
        }
        allowed = allowed || role.allow.iter().any(matches);
        delegated = delegated || role.delegated_step_up.iter().any(matches);
    }
    if !allowed {
        return Err(Error::access_denied(format!(
            "no allow rule grants {action:?} on {kind:?}"
        )));
    }
    Ok(delegated)
}

/// Pure policy prefilter. It produces no
/// authority evidence and therefore is not a [`Checker`].
pub struct RoleChecker {
    roles: BTreeMap<String, Role>,
}

impl RoleChecker {
    pub fn new(roles: Vec<Role>) -> Self {
        Self {
            roles: into_catalog(roles),
        }
    }

    pub fn prefilter_access(
        &self,
        id: &Identity,
        kind: ResourceKind,
        action: Action,
        labels: &Labels,
    ) -> Result<()> {
        decide_access(&self.roles, id, kind, action, labels)
    }

    pub fn prefilter_login(&self, id: &Identity, node: &Node, login: &str) -> Result<()> {
        self.prefilter_access(id, ResourceKind::Node, Action::Ssh, &node.labels)?;
        if id
            .traits
            .get("logins")
            .is_some_and(|ls| ls.iter().any(|l| l == login))
        {
            Ok(())
        } else {
            Err(Error::access_denied(format!(
                "login {login} not permitted for {}",
                id.username
            )))
        }
    }

    pub fn prefilter_app(&self, id: &Identity, app: &App) -> Result<()> {
        self.prefilter_access(id, ResourceKind::App, Action::Read, &app.labels)
    }

    pub fn prefilter_kube(&self, id: &Identity, cluster: &KubeCluster) -> Result<()> {
        self.prefilter_access(id, ResourceKind::KubeCluster, Action::Read, &cluster.labels)
    }

    pub fn prefilter_resources<'a, T: Labeled>(
        &self,
        id: &Identity,
        kind: ResourceKind,
        rs: &'a [T],
    ) -> Vec<&'a T> {
        rs.iter()
            .filter(|r| {
                self.prefilter_access(id, kind, Action::Read, r.labels())
                    .is_ok()
            })
            .collect()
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

/// The default built-in roles (Requirement 4.6). `admin` grants every current resource/action
/// combination; `bot` may read CAs; the remaining built-ins grant nothing.
pub fn builtin_roles() -> Vec<Role> {
    let admin = Role {
        name: "admin".to_string(),
        allow: vec![Rule {
            resources: vec![
                ResourceKind::Node,
                ResourceKind::App,
                ResourceKind::KubeCluster,
                ResourceKind::Role,
                ResourceKind::User,
                ResourceKind::Token,
                ResourceKind::Lock,
                ResourceKind::AccessRequest,
                ResourceKind::CertAuthority,
                ResourceKind::Pathway,
                ResourceKind::Cluster,
                ResourceKind::Recording,
                ResourceKind::Database,
            ],
            actions: vec![
                Action::Read,
                Action::Write,
                Action::List,
                Action::Create,
                Action::Delete,
                Action::Ssh,
                Action::Exec,
                Action::Connect,
            ],
            labels: LabelSelector::default(),
        }],
        deny: Vec::new(),
        session_ttl: None,
        delegated_step_up: Vec::new(),
        require_mfa: false,
    };
    let bot = Role {
        name: "bot".to_string(),
        allow: vec![Rule {
            resources: vec![ResourceKind::CertAuthority],
            actions: vec![Action::Read],
            labels: LabelSelector::default(),
        }],
        deny: Vec::new(),
        session_ttl: None,
        delegated_step_up: Vec::new(),
        require_mfa: false,
    };
    let empty = |name: &str| Role {
        name: name.to_string(),
        allow: Vec::new(),
        deny: Vec::new(),
        session_ttl: None,
        delegated_step_up: Vec::new(),
        require_mfa: false,
    };
    vec![admin, bot, empty("app"), empty("proxy"), empty("node")]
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

/// A freshly accepted policy catalog and all predicates needed to publish a decision.
pub struct RoleAuthority {
    pub roles: BTreeMap<String, StoredRole>,
    pub checks: AdmissionChecks,
}

/// The role predicates must fence admission; delegated operations must also consume
/// the approval bound to this policy digest in that same admission.
pub enum ActionAdmission {
    Ordinary(AdmissionChecks),
    Delegated {
        checks: AdmissionChecks,
        policy_digest: [u8; 32],
    },
}

impl RoleAuthority {
    /// Identify the effective role definitions and their source revisions across
    /// requests. This is correlation evidence, not a substitute for a fresh check.
    pub fn policy_digest(&self) -> Result<[u8; 32]> {
        let mut hash = Sha256::new();
        serde_json::to_writer(&mut hash, &(&self.roles, self.checks.conditions()))
            .map_err(|_| Error::internal("cannot fingerprint the accepted role policy"))?;
        Ok(hash.finalize().into())
    }

    pub fn check_access(
        self,
        id: &Identity,
        kind: ResourceKind,
        action: Action,
        labels: &Labels,
    ) -> Result<AdmissionChecks> {
        match self.check_action(id, kind, action, labels)? {
            ActionAdmission::Ordinary(checks) => Ok(checks),
            ActionAdmission::Delegated { .. } => {
                Err(Error::mfa_required("operation requires delegated approval"))
            }
        }
    }

    /// Legacy resource policies sometimes grant Read without a distinct Connect action.
    /// A deny-only or delegated-only Connect policy is still explicit and must not fall back.
    pub fn defines_action(&self, kind: ResourceKind, action: Action) -> bool {
        self.roles.values().any(|stored| {
            let role = &stored.role;
            role.allow.iter().chain(&role.deny).chain(&role.delegated_step_up)
                .any(|rule| rule.resources.contains(&kind) && rule.actions.contains(&action))
        })
    }

    /// Evaluate a label set on this snapshot. Its checks must fence the final release.
    pub fn requires_step_up(&self, id: &Identity, kind: ResourceKind, action: Action, labels: &Labels) -> Result<bool> {
        let held = id.roles.iter().filter_map(|name| self.roles.get(name).map(|s| &s.role));
        evaluate_action(held, id, kind, action, labels)
    }

    pub fn check_action(
        self,
        id: &Identity,
        kind: ResourceKind,
        action: Action,
        labels: &Labels,
    ) -> Result<ActionAdmission> {
        if self.requires_step_up(id, kind, action, labels)? {
            let policy_digest = self.policy_digest()?;
            Ok(ActionAdmission::Delegated {
                checks: self.checks,
                policy_digest,
            })
        } else {
            Ok(ActionAdmission::Ordinary(self.checks))
        }
    }
}

/// Durable representation of an editable role.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct StoredEditableRole {
    role: Role,
    release_ref: pw_audit::ReleaseRef,
}

#[async_trait]
pub trait RoleStore: Send + Sync {
    /// Return the concrete durable authority when a mutation must bind to the exact backend.
    fn backend_store(self: Arc<Self>) -> Option<Arc<BackendRoleStore>> {
        None
    }
    async fn list(&self) -> Result<Vec<StoredRole>>;
    async fn get(&self, name: &str) -> Result<Option<StoredRole>>;
    async fn authority(&self, names: &[String]) -> Result<RoleAuthority>;
    async fn put_audited(
        &self,
        role: Role,
        audit: Arc<dyn Log>,
        intent: AuditIntent,
    ) -> Result<AuditReceipt> {
        self.put_audited_with_approval(role, audit, intent, None).await
    }
    /// Optionally delete one exact, revision-fenced action challenge with the role write.
    async fn put_audited_with_approval(
        &self,
        role: Role,
        audit: Arc<dyn Log>,
        intent: AuditIntent,
        approval: Option<Condition>,
    ) -> Result<AuditReceipt> {
        let _ = (role, audit, intent, approval);
        Err(Error::unavailable(
            "role store does not support audited mutations",
        ))
    }
    async fn delete_audited(
        &self,
        name: &str,
        audit: Arc<dyn Log>,
        intent: AuditIntent,
    ) -> Result<AuditReceipt> {
        let _ = (name, audit, intent);
        Err(Error::unavailable(
            "role store does not support audited mutations",
        ))
    }
    fn cache_state(&self) -> CacheState;
}

pub async fn effective_session_cap(
    roles: &[String],
    store: &dyn RoleStore,
    global_cap: std::time::Duration,
) -> Result<(Option<std::time::Duration>, AdmissionChecks)> {
    let authority = store.authority(roles).await?;
    let mut cap = Some(global_cap);
    for stored in authority.roles.values() {
        if let Some(secs) = stored.role.session_ttl {
            cap = Some(
                cap.unwrap_or(global_cap)
                    .min(std::time::Duration::from_secs(secs)),
            );
        }
    }
    Ok((cap, authority.checks))
}

/// Backend-prefix under which editable roles are persisted.
const ROLE_PREFIX: &str = "/roles/";

fn role_key(name: &str) -> String {
    format!("{ROLE_PREFIX}{name}")
}

/// Recover only the same accepted request, before rebuilding mutable publication predicates.
/// A retry must not reapply an older policy after another operation has replaced or deleted it.
async fn role_mutation_receipt<T: Serialize + ?Sized>(
    audit: &dyn Log,
    intent: &mut AuditIntent,
    payload: &T,
) -> Result<Option<AuditReceipt>> {
    let encoded = serde_json::to_vec(&(
        "role-mutation-v1",
        payload,
        &intent.event.kind,
        &intent.event.fields,
        intent.expires,
    ))
    .map_err(|error| Error::internal(format!("role operation encode: {error}")))?;
    let scope_hash = format!("{:x}", Sha256::digest(encoded));
    intent
        .event
        .fields
        .insert("scope_hash".into(), scope_hash.clone());
    match audit.check_release(&intent.release_ref()).await {
        Ok(receipt) if receipt.scope_hash.as_deref() == Some(scope_hash.as_str()) => {
            Ok(Some(receipt))
        }
        Ok(_) => Err(Error::already_exists("role operation payload conflict")),
        Err(Error::NotFound(_)) => Ok(None),
        Err(error) => Err(error),
    }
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

pub struct DynamicChecker {
    store: Arc<BackendRoleStore>,
    cache: Arc<ArcSwap<BTreeMap<String, Role>>>,
}

#[async_trait]
impl Checker for DynamicChecker {
    async fn check_access(
        &self,
        id: &Identity,
        kind: ResourceKind,
        action: Action,
        labels: &Labels,
    ) -> Result<AdmissionChecks> {
        self.store
            .authority(&id.roles)
            .await?
            .check_access(id, kind, action, labels)
    }

    async fn check_unlabelled_kube_relay(&self, id: &Identity) -> Result<AdmissionChecks> {
        let authority = self.store.authority(&id.roles).await?;
        // Unknown labels cannot rule out a deny or a delegated rule, even when
        // another held role grants unconditional access.
        if authority.roles.values().any(|stored| {
            stored.role.deny.iter().chain(&stored.role.delegated_step_up).any(|rule| {
                rule.resources.contains(&ResourceKind::KubeCluster)
                    && (rule.actions.contains(&Action::Read) || rule.actions.contains(&Action::Connect))
            })
        }) {
            return Err(Error::access_denied("Kubernetes policy requires a named target"));
        }
        let labels = Labels::new();
        if authority.defines_action(ResourceKind::KubeCluster, Action::Connect) {
            authority.requires_step_up(id, ResourceKind::KubeCluster, Action::Connect, &labels)?;
        }
        authority.check_access(id, ResourceKind::KubeCluster, Action::Read, &labels)
    }

    async fn check_action(
        &self, id: &Identity, kind: ResourceKind, action: Action, labels: &Labels,
    ) -> Result<ActionAdmission> {
        self.store.authority(&id.roles).await?.check_action(id, kind, action, labels)
    }

    fn cache_state(&self) -> CacheState {
        self.store.cache_state()
    }
}
impl DynamicChecker {
    pub fn prefilter_access(
        &self,
        id: &Identity,
        kind: ResourceKind,
        action: Action,
        labels: &Labels,
    ) -> Result<()> {
        let roles = self.cache.load();
        decide_access(&roles, id, kind, action, labels)
    }

    pub fn prefilter_login(&self, id: &Identity, node: &Node, login: &str) -> Result<()> {
        self.prefilter_access(id, ResourceKind::Node, Action::Ssh, &node.labels)?;
        if id
            .traits
            .get("logins")
            .is_some_and(|ls| ls.iter().any(|l| l == login))
        {
            Ok(())
        } else {
            Err(Error::access_denied(format!(
                "login {login} not permitted for {}",
                id.username
            )))
        }
    }

    pub fn prefilter_app(&self, id: &Identity, app: &App) -> Result<()> {
        self.prefilter_access(id, ResourceKind::App, Action::Read, &app.labels)
    }

    pub fn prefilter_kube(&self, id: &Identity, cluster: &KubeCluster) -> Result<()> {
        self.prefilter_access(id, ResourceKind::KubeCluster, Action::Read, &cluster.labels)
    }
}

const AUTHORITY_KEY: &str = "/authority/generation/roles";

pub struct BackendRoleStore {
    backend: Arc<dyn Backend>,
    audit: Arc<dyn Log>,
    immutable: BTreeMap<String, StoredRole>,
    cache: Arc<ArcSwap<BTreeMap<String, Role>>>,
    status: AuthorityStatus,
    mutation: tokio::sync::Mutex<()>,
    monitor: AuthorityTask,
}

impl BackendRoleStore {
    pub async fn new(
        backend: Arc<dyn Backend>,
        audit: Arc<dyn Log>,
        config_roles: Vec<Role>,
    ) -> Result<Arc<Self>> {
        if !audit.is_bound_to(backend.as_ref()) {
            return Err(Error::unavailable("audit log is not bound to role backend"));
        }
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
            r.validate()?;
            let encoded =
                serde_json::to_vec(&r).map_err(|e| Error::internal(format!("role encode: {e}")))?;
            let event = AuditEvent::new("role.bootstrap")
                .with("role_name", r.name.clone())
                .with("role_digest", format!("{:x}", Sha256::digest(&encoded)));
            audit
                .commit(
                    AuditIntent::new(event.clone(), Vec::new(), None),
                    Batch {
                        operation_id: event.operation_id.clone(),
                        checks: Vec::new(),
                        writes: Vec::new(),
                    },
                )
                .await?;
            immutable.insert(
                r.name.clone(),
                StoredRole {
                    role: r,
                    origin: RoleOrigin::Config,
                },
            );
        }
        match backend.get(AUTHORITY_KEY).await {
            Ok(_) => {}
            Err(Error::NotFound(_)) => {
                match backend.create(Item::new(AUTHORITY_KEY, Vec::new())).await {
                    Ok(_) | Err(Error::AlreadyExists(_)) => {}
                    Err(error) => return Err(error),
                }
            }
            Err(error) => return Err(error),
        }
        let cache = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
        let status = AuthorityStatus::default();
        let task = Self::spawn_monitor(
            backend.clone(),
            audit.clone(),
            immutable.clone(),
            cache.clone(),
            status.clone(),
        );
        let store = Arc::new(BackendRoleStore {
            backend: backend.clone(),
            audit: audit.clone(),
            immutable,
            cache: cache.clone(),
            status,
            mutation: tokio::sync::Mutex::new(()),
            monitor: task,
        });
        store.monitor.wait_ready(&store.status).await?;
        Ok(store)
    }
    fn spawn_monitor(
        backend: Arc<dyn Backend>,
        audit: Arc<dyn Log>,
        immutable: BTreeMap<String, StoredRole>,
        cache: Arc<ArcSwap<BTreeMap<String, Role>>>,
        status: AuthorityStatus,
    ) -> AuthorityTask {
        AuthorityTask::spawn("role authority monitor", move |cancel| async move {
            loop {
                let generation = async {
                    let (mut watch, snapshot) = AuthorityWatch::open(
                        backend.clone(),
                        ROLE_PREFIX,
                        status.clone(),
                        Vec::new(),
                    )
                    .await?;
                    let mut catalog = BTreeMap::new();
                    for item in &snapshot.items {
                        let stored = decode_accepted_item(item, &immutable, audit.as_ref()).await?;
                        catalog.insert(stored.role.name.clone(), stored.role);
                    }
                    for stored in immutable.values() {
                        catalog.insert(stored.role.name.clone(), stored.role.clone());
                    }
                    cache.store(Arc::new(catalog));
                    watch.applied()?;
                    loop {
                        let change = watch.next().await?;
                        let mut next = (**cache.load()).clone();
                        match change.event {
                            Event::Put(item) => {
                                let stored =
                                    decode_accepted_item(&item, &immutable, audit.as_ref()).await?;
                                next.insert(stored.role.name.clone(), stored.role);
                            }
                            Event::Delete { key } => {
                                let name = key.strip_prefix(ROLE_PREFIX).ok_or_else(|| {
                                    Error::bad_parameter("role change key outside authority prefix")
                                })?;
                                next.remove(name);
                            }
                        }
                        cache.store(Arc::new(next));
                        watch.applied()?;
                    }
                };
                let result: Result<()> = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => Ok(()),
                    result = generation => result,
                };
                cache.store(Arc::new(BTreeMap::new()));
                match result {
                    Ok(()) => return Ok(()),
                    Err(error @ (Error::Unavailable(_) | Error::HistoryUnavailable(_))) => {
                        tracing::warn!(%error, "role authority continuity unavailable");
                    }
                    Err(error) => return Err(error),
                }
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return Ok(()),
                    _ = tokio::time::sleep(std::time::Duration::from_secs(1)) => {}
                }
            }
        })
    }
    pub async fn supervise(&self, shutdown: tokio_util::sync::CancellationToken) -> Result<()> {
        self.monitor.supervise(shutdown).await
    }
    /// Verify that an operator authority is using this exact backend instance.
    pub fn bound_to(&self, backend: &Arc<dyn Backend>) -> bool {
        Arc::ptr_eq(&self.backend, backend)
    }

    pub fn checker(self: &Arc<Self>) -> Arc<DynamicChecker> {
        Arc::new(DynamicChecker {
            store: self.clone(),
            cache: self.cache.clone(),
        })
    }
    pub async fn refresh(&self) -> Result<()> {
        match self.load_editable().await {
            Ok(editable) => {
                let mut catalog: BTreeMap<String, Role> = self
                    .immutable
                    .iter()
                    .map(|(k, v)| (k.clone(), v.role.clone()))
                    .collect();
                for stored in editable {
                    catalog.insert(stored.role.name.clone(), stored.role);
                }
                self.cache.store(Arc::new(catalog));
                Ok(())
            }
            Err(error) => {
                self.cache.store(Arc::new(BTreeMap::new()));
                Err(error)
            }
        }
    }
    async fn decode_accepted(&self, item: &Item) -> Result<StoredRole> {
        decode_accepted_item(item, &self.immutable, self.audit.as_ref()).await
    }
    async fn load_editable(&self) -> Result<Vec<StoredRole>> {
        let (start, end) = role_range();
        let items = self.backend.get_range(&start, &end, 0).await?;
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            out.push(self.decode_accepted(&item).await?);
        }
        Ok(out)
    }
}

async fn decode_accepted_item(
    item: &Item,
    immutable: &BTreeMap<String, StoredRole>,
    audit: &dyn Log,
) -> Result<StoredRole> {
    let stored: StoredEditableRole = serde_json::from_slice(&item.value)
        .map_err(|e| Error::internal(format!("role decode: {e}")))?;
    validate_role_name(&stored.role.name)?;
    if immutable.contains_key(&stored.role.name) {
        return Err(Error::access_denied(
            "persisted role conflicts with immutable policy",
        ));
    }
    if item.key != role_key(&stored.role.name) {
        return Err(Error::access_denied("role key/name mismatch"));
    }
    stored.role.validate()?;
    let release = audit.check_release(&stored.release_ref).await?;
    if release.committed_revision != item.revision {
        return Err(Error::access_denied(
            "role release evidence does not match revision",
        ));
    }
    Ok(StoredRole {
        role: stored.role,
        origin: RoleOrigin::Editable,
    })
}

#[async_trait]
impl RoleStore for BackendRoleStore {
    fn backend_store(self: Arc<Self>) -> Option<Arc<BackendRoleStore>> {
        Some(self)
    }

    fn cache_state(&self) -> CacheState {
        self.status.state()
    }

    async fn list(&self) -> Result<Vec<StoredRole>> {
        let mut out: Vec<StoredRole> = self.immutable.values().cloned().collect();
        out.extend(self.load_editable().await?);
        out.sort_by(|a, b| a.role.name.cmp(&b.role.name));
        Ok(out)
    }
    async fn get(&self, name: &str) -> Result<Option<StoredRole>> {
        let names = vec![name.to_owned()];
        Ok(self.authority(&names).await?.roles.remove(name))
    }
    async fn authority(&self, names: &[String]) -> Result<RoleAuthority> {
        let lease = self.status.wait_ready().await?;
        let (roles, checks) = lease
            .guard(async {
                let generation = self.backend.get(AUTHORITY_KEY).await?;
                let mut checks = vec![Condition::Revision {
                    key: AUTHORITY_KEY.into(),
                    revision: generation.revision,
                }];
                let mut roles = BTreeMap::new();
                for name in names {
                    validate_role_name(name)?;
                    let key = role_key(name);
                    match self.backend.get(&key).await {
                        Ok(item) => {
                            let stored = self.decode_accepted(&item).await?;
                            checks.push(Condition::Revision {
                                key,
                                revision: item.revision,
                            });
                            roles.insert(name.clone(), stored);
                        }
                        Err(Error::NotFound(_)) => {
                            if let Some(stored) = self.immutable.get(name) {
                                roles.insert(name.clone(), stored.clone());
                            }
                            checks.push(Condition::Absent { key });
                        }
                        Err(error) => return Err(error),
                    }
                }
                let _ = self.backend.watermark(&checks).await?;
                Ok((roles, checks))
            })
            .await?;
        Ok(RoleAuthority {
            roles,
            checks: AdmissionChecks::new(checks, lease),
        })
    }
    async fn put_audited_with_approval(
        &self,
        role: Role,
        audit: Arc<dyn Log>,
        mut intent: AuditIntent,
        approval: Option<Condition>,
    ) -> Result<AuditReceipt> {
        let _mutation = self.mutation.lock().await;
        validate_role_name(&role.name)?;
        role.validate()?;
        let consume = match approval {
            None => None,
            Some(Condition::Revision { key, revision })
                if !revision.is_empty() && key.strip_prefix("/actions/challenges/").is_some_and(
                    |id| id.len() == 64 && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                ) => {
                    intent.checks.push(Condition::Revision { key: key.clone(), revision: revision.clone() });
                    Some(Mutation::Delete { key, expected_revision: Some(revision) })
                }
            Some(_) => return Err(Error::access_denied("invalid role approval fence")),
        };
        if self.immutable.contains_key(&role.name) {
            return Err(Error::already_exists(format!(
                "role '{}' is immutable",
                role.name
            )));
        }
        if !audit.is_bound_to(self.backend.as_ref()) {
            return Err(Error::unavailable("audit log is not bound to role backend"));
        }
        if let Some(receipt) = role_mutation_receipt(audit.as_ref(), &mut intent, &role).await? {
            return Ok(receipt);
        }
        let generation = self.backend.get(AUTHORITY_KEY).await?;
        let key = role_key(&role.name);
        let current = match self.backend.get(&key).await {
            Ok(item) => Some(item),
            Err(Error::NotFound(_)) => None,
            Err(error) => return Err(error),
        };
        let mut checks = intent.checks.clone();
        checks.push(Condition::Revision {
            key: AUTHORITY_KEY.into(),
            revision: generation.revision.clone(),
        });
        if let Some(item) = &current {
            checks.push(Condition::Revision {
                key: key.clone(),
                revision: item.revision.clone(),
            });
        } else {
            checks.push(Condition::Absent { key: key.clone() });
        }
        let stored = StoredEditableRole {
            role,
            release_ref: intent.release_ref(),
        };
        intent.checks = checks.clone();
        let encoded = serde_json::to_vec(&stored)
            .map_err(|e| Error::internal(format!("role encode: {e}")))?;
        let mut writes = Vec::with_capacity(2 + usize::from(consume.is_some()));
        writes.push(Mutation::Put(Item::new(key, encoded)));
        writes.push(Mutation::Put(Item::new(AUTHORITY_KEY, Vec::new())));
        writes.extend(consume);
        let batch = Batch {
            operation_id: intent.event.operation_id.clone(),
            checks,
            writes,
        };
        self.cache.store(Arc::new(BTreeMap::new()));
        audit.commit(intent, batch).await
    }
    async fn delete_audited(
        &self,
        name: &str,
        audit: Arc<dyn Log>,
        mut intent: AuditIntent,
    ) -> Result<AuditReceipt> {
        let _mutation = self.mutation.lock().await;
        validate_role_name(name)?;
        if self.immutable.contains_key(name) {
            return Err(Error::bad_parameter(format!("role '{name}' is immutable")));
        }
        if !audit.is_bound_to(self.backend.as_ref()) {
            return Err(Error::unavailable("audit log is not bound to role backend"));
        }
        if let Some(receipt) = role_mutation_receipt(audit.as_ref(), &mut intent, name).await? {
            return Ok(receipt);
        }
        let key = role_key(name);
        let current = self.backend.get(&key).await?;
        let generation = self.backend.get(AUTHORITY_KEY).await?;
        let mut checks = intent.checks.clone();
        checks.extend([
            Condition::Revision {
                key: key.clone(),
                revision: current.revision.clone(),
            },
            Condition::Revision {
                key: AUTHORITY_KEY.into(),
                revision: generation.revision.clone(),
            },
        ]);
        intent.checks = checks.clone();
        let batch = Batch {
            operation_id: intent.event.operation_id.clone(),
            checks,
            writes: vec![
                Mutation::Delete {
                    key,
                    expected_revision: Some(current.revision),
                },
                Mutation::Put(Item::new(AUTHORITY_KEY, Vec::new())),
            ],
        };
        self.cache.store(Arc::new(BTreeMap::new()));
        audit.commit(intent, batch).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_audit::BackendLog;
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
            delegated_step_up: Vec::new(),
            require_mfa: false,
        }
    }
    async fn test_store(
        backend: Arc<dyn Backend>,
        roles: Vec<Role>,
    ) -> Result<Arc<BackendRoleStore>> {
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
        BackendRoleStore::new(backend, audit, roles).await
    }
    async fn test_put(store: &BackendRoleStore, role: Role) -> Result<AuditReceipt> {
        store
            .put_audited(
                role,
                store.audit.clone(),
                AuditIntent::new(AuditEvent::new("role.test_put"), Vec::new(), None),
            )
            .await
    }

    async fn test_delete(store: &BackendRoleStore, name: &str) -> Result<AuditReceipt> {
        store
            .delete_audited(
                name,
                store.audit.clone(),
                AuditIntent::new(AuditEvent::new("role.test_delete"), Vec::new(), None),
            )
            .await
    }
    #[tokio::test]
    async fn delegated_gate_neither_grants_access_nor_replaces_certificate_mfa() -> TestResult {
        let mut role = viewer();
        let mut protected = role.allow[0].clone();
        let prod = labels(&[("env", "prod")]);
        protected.labels = LabelSelector(prod.clone());
        role.delegated_step_up.push(protected);
        role.require_mfa = true;
        let store = test_store(pw_backend::MemoryBackend::new(), vec![role]).await?;
        let mut id = ident(&["viewer"]);
        let app = ResourceKind::App;
        let read = Action::Read;
        id.mfa_verified = false;
        assert!(matches!(
            store
                .authority(&id.roles)
                .await?
                .check_action(&id, app, read, &prod),
            Err(Error::MfaRequired(_))
        ));
        id.mfa_verified = true;
        assert!(matches!(
            store
                .authority(&id.roles)
                .await?
                .check_action(&id, app, read, &prod)?,
            ActionAdmission::Delegated { .. }
        ));
        assert!(matches!(
            store.checker().check_access(&id, app, read, &prod).await,
            Err(Error::MfaRequired(_))
        ));
        assert!(matches!(
            store
                .authority(&id.roles)
                .await?
                .check_action(&id, app, read, &Labels::new())?,
            ActionAdmission::Ordinary(_)
        ));
        assert!(matches!(
            store
                .authority(&id.roles)
                .await?
                .check_action(&id, app, Action::Write, &prod),
            Err(Error::AccessDenied(_))
        ));
        Ok(())
    }
    #[tokio::test]
    async fn audited_role_commit_changes_admission() -> TestResult {
        let backend = pw_backend::MemoryBackend::new();
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
        let store = BackendRoleStore::new(backend.clone(), audit.clone(), Vec::new()).await?;
        let identity = ident(&["viewer"]);
        assert!(matches!(
            store
                .checker()
                .check_access(&identity, ResourceKind::App, Action::Read, &Labels::new(),)
                .await,
            Err(Error::AccessDenied(_))
        ));
        let event = AuditEvent::new("role.created").for_operation("role-op", "commit");
        store
            .put_audited(
                viewer(),
                audit,
                AuditIntent::new(
                    event,
                    vec![pw_backend::Condition::Absent {
                        key: "/roles/viewer".into(),
                    }],
                    None,
                ),
            )
            .await?;
        store
            .checker()
            .check_access(&identity, ResourceKind::App, Action::Read, &Labels::new())
            .await?
            .commit(|conditions| async move {
                backend.watermark(&conditions).await?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    #[test]
    fn allow_rule_grants_access() {
        let c = RoleChecker::new(vec![viewer()]);
        assert!(c
            .prefilter_access(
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
            c.prefilter_access(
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
            .prefilter_access(
                &ident(&["viewer"]),
                ResourceKind::App,
                Action::Read,
                &labels(&[("env", "dev")])
            )
            .is_ok());
        assert!(matches!(
            c.prefilter_access(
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
            delegated_step_up: Vec::new(),
            require_mfa: false,
        };
        let c = RoleChecker::new(vec![role]);
        let id = ident(&["prod-only"]);
        assert!(c
            .prefilter_access(
                &id,
                ResourceKind::App,
                Action::Read,
                &labels(&[("env", "prod")])
            )
            .is_ok());
        assert!(c
            .prefilter_access(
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
            delegated_step_up: Vec::new(),
            require_mfa: false,
        };
        let c = RoleChecker::new(vec![role]);
        let mut id = ident(&["team"]);
        id.traits
            .insert("teams".into(), vec!["payments".into(), "infra".into()]);
        assert!(c
            .prefilter_access(
                &id,
                ResourceKind::App,
                Action::Read,
                &labels(&[("team", "payments")])
            )
            .is_ok());
        assert!(c
            .prefilter_access(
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
            .prefilter_access(
                &bot,
                ResourceKind::CertAuthority,
                Action::Read,
                &Labels::new()
            )
            .is_ok());
        assert!(c
            .prefilter_access(&bot, ResourceKind::App, Action::Read, &Labels::new())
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
            delegated_step_up: Vec::new(),
            require_mfa: false,
        };
        let c = RoleChecker::new(vec![role]);
        let mut id = ident(&["ssh"]);
        id.traits.insert("logins".into(), vec!["alice".into()]);
        let node = Node {
            name: "n1".into(),
            labels: Labels::new(),
        };
        assert!(c.prefilter_login(&id, &node, "alice").is_ok());
        assert!(matches!(
            c.prefilter_login(&id, &node, "root"),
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
            c.prefilter_access(
                &ident(&["viewer"]),
                ResourceKind::Recording,
                Action::List,
                &Labels::new()
            ),
            Err(Error::AccessDenied(_))
        ));
        assert!(matches!(
            c.prefilter_access(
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
            delegated_step_up: Vec::new(),
            require_mfa: false,
        };
        let c = RoleChecker::new(vec![ssh_role]);
        let id = ident(&["ssh"]);
        // Has node/app access...
        assert!(c
            .prefilter_access(&id, ResourceKind::App, Action::Read, &Labels::new())
            .is_ok());
        // ...but recording read/list is still denied.
        assert!(c
            .prefilter_access(&id, ResourceKind::Recording, Action::Read, &Labels::new())
            .is_err());
        assert!(c
            .prefilter_access(&id, ResourceKind::Recording, Action::List, &Labels::new())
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
            delegated_step_up: Vec::new(),
            require_mfa: false,
        };
        let c = RoleChecker::new(vec![auditor]);
        let id = ident(&["auditor"]);
        assert!(c
            .prefilter_access(&id, ResourceKind::Recording, Action::Read, &Labels::new())
            .is_ok());
        assert!(c
            .prefilter_access(&id, ResourceKind::Recording, Action::List, &Labels::new())
            .is_ok());
        // But it does not leak into other resources.
        assert!(c
            .prefilter_access(&id, ResourceKind::Node, Action::Ssh, &Labels::new())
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
            delegated_step_up: Vec::new(),
            require_mfa: false,
        };
        let checker = RoleChecker::new(vec![operator.clone()]);
        let identity = ident(&["database-operator"]);
        assert!(checker
            .prefilter_access(
                &identity,
                ResourceKind::Database,
                Action::Connect,
                &Labels::new()
            )
            .is_ok());
        assert!(matches!(
            checker.prefilter_access(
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
            .prefilter_access(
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
            delegated_step_up: Vec::new(),
            require_mfa: true,
        }]);
        let mut identity = ident(&["database-mfa"]);
        assert!(matches!(
            checker.prefilter_access(
                &identity,
                ResourceKind::Database,
                Action::Connect,
                &Labels::new()
            ),
            Err(Error::MfaRequired(_))
        ));
        identity.mfa_verified = true;
        assert!(checker
            .prefilter_access(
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
            delegated_step_up: Vec::new(),
            require_mfa: false,
        };
        let c = RoleChecker::new(vec![role]);
        let mut id = ident(&["pathway-user"]);
        id.traits.insert("username".into(), vec!["alice".into()]);

        // Alice may act on a Pathway she owns...
        assert!(c
            .prefilter_access(
                &id,
                ResourceKind::Pathway,
                Action::Read,
                &labels(&[("owner", "alice")])
            )
            .is_ok());
        // ...but not on one owned by someone else.
        assert!(matches!(
            c.prefilter_access(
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
            c.prefilter_access(
                &ident(&["viewer"]),
                ResourceKind::Pathway,
                Action::Create,
                &Labels::new()
            ),
            Err(Error::AccessDenied(_))
        ));
    }

    // --- DynamicChecker parity + live refresh -----------------------------------------------

    #[tokio::test]
    async fn replica_role_edit_fences_an_already_read_grant() -> TestResult {
        let backend = pw_backend::MemoryBackend::new();
        let writer = test_store(backend.clone(), Vec::new()).await?;
        test_put(&writer, viewer()).await?;
        // Restarting with an accepted stored role must initialize a ready monitor.
        let reader = test_store(backend.clone(), Vec::new()).await?;
        let checker = reader.checker();
        let identity = ident(&["viewer"]);
        let admission = checker
            .check_access(&identity, ResourceKind::App, Action::Read, &Labels::new())
            .await?;
        let mut revoked = viewer();
        revoked.allow.clear();
        test_put(&writer, revoked).await?;
        assert!(admission
            .commit(|conditions| async move {
                backend.watermark(&conditions).await?;
                Ok(())
            })
            .await
            .is_err());
        assert!(matches!(
            checker
                .check_access(&identity, ResourceKind::App, Action::Read, &Labels::new(),)
                .await,
            Err(Error::AccessDenied(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn creating_a_missing_deny_role_fences_an_existing_grant() -> TestResult {
        let backend = pw_backend::MemoryBackend::new();
        let writer = test_store(backend.clone(), Vec::new()).await?;
        test_put(&writer, viewer()).await?;
        let reader = test_store(backend.clone(), Vec::new()).await?;
        let checker = reader.checker();
        let identity = ident(&["viewer", "blocker"]);
        let admission = checker
            .check_access(&identity, ResourceKind::App, Action::Read, &Labels::new())
            .await?;
        test_put(
            &writer,
            Role {
                name: "blocker".into(),
                allow: Vec::new(),
                deny: vec![Rule {
                    resources: vec![ResourceKind::App],
                    actions: vec![Action::Read],
                    labels: LabelSelector::default(),
                }],
                session_ttl: None,
                delegated_step_up: Vec::new(),
                require_mfa: false,
            },
        )
        .await?;
        assert!(
            admission
                .commit(|conditions| async move {
                    backend.watermark(&conditions).await?;
                    Ok(())
                })
                .await
                .is_err(),
            "absence of a named role is part of the original decision"
        );
        assert!(matches!(
            checker
                .check_access(&identity, ResourceKind::App, Action::Read, &Labels::new(),)
                .await,
            Err(Error::AccessDenied(_))
        ));
        Ok(())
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
            delegated_step_up: Vec::new(),
            require_mfa: false,
        }
    }

    #[tokio::test]
    async fn store_seeds_builtin_and_config_roles() -> TestResult {
        let backend = pw_backend::MemoryBackend::new();
        let store = test_store(backend, vec![viewer()]).await?;
        let listed = store.list().await?;
        let by_name: BTreeMap<_, _> = listed
            .iter()
            .map(|s| (s.role.name.as_str(), s.origin))
            .collect();
        assert_eq!(by_name.get("bot"), Some(&RoleOrigin::Builtin));
        let authority = store.authority(&["admin".into()]).await?;
        let admin = required(
            authority.roles.get("admin"),
            "built-in administrator authority",
        )?;
        assert_eq!(admin.origin, RoleOrigin::Builtin);
        assert!(RoleChecker::new(vec![admin.role.clone()])
            .prefilter_access(
                &ident(&["admin"]),
                ResourceKind::Role,
                Action::Create,
                &Labels::new()
            )
            .is_ok());
        assert_eq!(by_name.get("viewer"), Some(&RoleOrigin::Config));
        Ok(())
    }

    #[test]
    fn builtin_admin_allows_every_resource_and_action() {
        let checker = RoleChecker::new(builtin_roles());
        let admin = ident(&["admin"]);
        let resources = [
            ResourceKind::Node,
            ResourceKind::App,
            ResourceKind::KubeCluster,
            ResourceKind::Role,
            ResourceKind::User,
            ResourceKind::Token,
            ResourceKind::Lock,
            ResourceKind::AccessRequest,
            ResourceKind::CertAuthority,
            ResourceKind::Pathway,
            ResourceKind::Cluster,
            ResourceKind::Recording,
            ResourceKind::Database,
        ];
        let actions = [
            Action::Read,
            Action::Write,
            Action::List,
            Action::Create,
            Action::Delete,
            Action::Ssh,
            Action::Exec,
            Action::Connect,
        ];
        for resource in resources {
            for action in actions {
                assert!(
                    checker
                        .prefilter_access(&admin, resource, action, &Labels::new())
                        .is_ok(),
                    "admin should be allowed to {action:?} {resource:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn restrictive_operator_admin_overrides_builtin_admin() -> TestResult {
        let operator_admin = Role {
            name: "admin".into(),
            allow: vec![Rule {
                resources: vec![ResourceKind::App],
                actions: vec![Action::Read],
                labels: LabelSelector::default(),
            }],
            deny: Vec::new(),
            session_ttl: None,
            delegated_step_up: Vec::new(),
            require_mfa: false,
        };
        let store = test_store(pw_backend::MemoryBackend::new(), vec![operator_admin]).await?;
        let authority = store.authority(&["admin".into()]).await?;
        let stored = required(
            authority.roles.get("admin"),
            "operator administrator authority",
        )?;
        assert_eq!(stored.origin, RoleOrigin::Config);
        let checker = store.checker();
        let admin = ident(&["admin"]);
        assert!(checker
            .check_access(&admin, ResourceKind::App, Action::Read, &Labels::new())
            .await
            .is_ok());
        assert!(checker
            .check_access(&admin, ResourceKind::Node, Action::Ssh, &Labels::new())
            .await
            .is_err());
        Ok(())
    }

    #[tokio::test]
    async fn persisted_admin_collision_cannot_widen_immutable_authority() -> TestResult {
        let store = test_store(pw_backend::MemoryBackend::new(), vec![]).await?;
        assert!(store
            .authority(&["admin".into()])
            .await?
            .roles
            .contains_key("admin"));
        let mut role = viewer();
        role.name = "admin".into();
        let intent = AuditIntent::new(
            AuditEvent::new("role.created").for_operation("legacy-admin", "commit"),
            Vec::new(),
            None,
        );
        let value = serde_json::to_vec(&StoredEditableRole {
            role,
            release_ref: intent.release_ref(),
        })?;
        store
            .audit
            .commit(
                intent,
                Batch {
                    operation_id: "legacy-admin".into(),
                    checks: Vec::new(),
                    writes: vec![pw_backend::Mutation::Put(Item::new(
                        role_key("admin"),
                        value,
                    ))],
                },
            )
            .await?;
        assert!(store.authority(&["admin".into()]).await.is_err());
        assert!(store.refresh().await.is_err());
        assert!(store
            .checker()
            .check_access(
                &ident(&["admin"]),
                ResourceKind::Role,
                Action::Create,
                &Labels::new(),
            )
            .await
            .is_err());
        assert!(
            BackendRoleStore::new(store.backend.clone(), store.audit.clone(), vec![],)
                .await
                .is_err()
        );
        Ok(())
    }

    #[tokio::test]
    async fn store_put_get_delete_roundtrip_and_live_effect() -> TestResult {
        let backend = pw_backend::MemoryBackend::new();
        let store = test_store(backend, vec![]).await?;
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
            .await
            .is_err());
        test_put(&store, editable_role("readers")).await?;
        // The new role takes effect on the shared checker immediately.
        assert!(checker
            .check_access(&id, ResourceKind::App, Action::Read, &Labels::new())
            .await
            .is_ok());

        let got = required(store.get("readers").await?, "readers role missing")?;
        assert_eq!(got.origin, RoleOrigin::Editable);
        assert_eq!(got.role.allow.len(), 1);
        test_delete(&store, "readers").await?;
        assert!(store.get("readers").await?.is_none());
        // Deletion also takes effect live.
        assert!(checker
            .check_access(&id, ResourceKind::App, Action::Read, &Labels::new())
            .await
            .is_err());
        Ok(())
    }

    #[tokio::test]
    async fn store_rejects_shadowing_immutable() -> TestResult {
        let backend = pw_backend::MemoryBackend::new();
        let store = test_store(backend, vec![viewer()]).await?;
        assert!(matches!(
            test_put(&store, editable_role("bot")).await,
            Err(Error::AlreadyExists(_))
        ));
        assert!(matches!(
            test_put(&store, editable_role("viewer")).await,
            Err(Error::AlreadyExists(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn store_rejects_deleting_immutable() -> TestResult {
        let backend = pw_backend::MemoryBackend::new();
        let store = test_store(backend, vec![viewer()]).await?;
        assert!(matches!(
            test_delete(&store, "bot").await,
            Err(Error::BadParameter(_))
        ));
        assert!(matches!(
            test_delete(&store, "viewer").await,
            Err(Error::BadParameter(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn store_rejects_malformed_name_with_no_write() -> TestResult {
        let backend = pw_backend::MemoryBackend::new();
        let store = test_store(backend, vec![]).await?;
        assert!(matches!(
            test_put(&store, editable_role("")).await,
            Err(Error::BadParameter(_))
        ));
        // A name that could escape the key prefix is rejected.
        assert!(matches!(
            test_put(&store, editable_role("../etc")).await,
            Err(Error::BadParameter(_))
        ));
        // Nothing was persisted.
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
        let store = test_store(backend, vec![]).await?;
        assert!(matches!(
            test_delete(&store, "ghost").await,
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
            delegated_step_up: Vec::new(),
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
        let store = test_store(backend, vec![]).await?;
        for r in roles {
            test_put(&store, r).await?;
        }
        Ok(store)
    }
    #[tokio::test]
    async fn raw_role_rewrite_clears_grants_on_refresh() -> TestResult {
        let backend = pw_backend::MemoryBackend::new();
        let store = test_store(backend.clone(), vec![]).await?;
        test_put(&store, viewer()).await?;
        let id = ident(&["viewer"]);
        assert!(store
            .checker()
            .check_access(&id, ResourceKind::App, Action::Read, &Labels::new())
            .await
            .is_ok());
        backend
            .put(Item::new("/roles/viewer", serde_json::to_vec(&viewer())?))
            .await?;
        assert!(store.refresh().await.is_err());
        assert!(store
            .checker()
            .check_access(&id, ResourceKind::App, Action::Read, &Labels::new())
            .await
            .is_err());
        Ok(())
    }

    #[tokio::test]
    async fn configured_roles_publish_only_after_durable_bootstrap() -> TestResult {
        let backend = pw_backend::MemoryBackend::new();
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
        let store = BackendRoleStore::new(backend.clone(), audit.clone(), vec![viewer()]).await?;
        store
            .checker()
            .check_access(
                &ident(&["viewer"]),
                ResourceKind::App,
                Action::Read,
                &Labels::new(),
            )
            .await?
            .commit(|conditions| async move {
                backend.watermark(&conditions).await?;
                Ok(())
            })
            .await?;
        let events = audit.search(Some("role.bootstrap".into()), 10).await?;
        assert_eq!(events.len(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn effective_cap_is_global_when_no_role_declares_one() -> TestResult {
        // REQ-129: roles without session_ttl leave the global cap unchanged.
        let store = store_with(vec![role_with("dev", None, false)]).await?;
        let (cap, _checks) =
            effective_session_cap(&["dev".into()], store.as_ref(), Duration::from_secs(3600))
                .await?;
        assert_eq!(cap, Some(Duration::from_secs(3600)));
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
        let (cap, _checks) = effective_session_cap(
            &["a".into(), "b".into(), "c".into()],
            store.as_ref(),
            Duration::from_secs(3600),
        )
        .await?;
        assert_eq!(
            cap,
            Some(Duration::from_secs(300)),
            "most restrictive role wins"
        );
        Ok(())
    }

    #[tokio::test]
    async fn effective_cap_never_exceeds_global_even_if_role_is_larger() -> TestResult {
        // A role asking for longer than the global cap cannot loosen it.
        let store = store_with(vec![role_with("long", Some(99999), false)]).await?;
        let (cap, _checks) =
            effective_session_cap(&["long".into()], store.as_ref(), Duration::from_secs(3600))
                .await?;
        assert_eq!(cap, Some(Duration::from_secs(3600)));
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
        async fn authority(&self, _names: &[String]) -> Result<RoleAuthority> {
            Err(Error::unavailable("store down"))
        }
        fn cache_state(&self) -> CacheState {
            CacheState::Invalid {
                reason: pw_backend::ContinuityLoss::Disconnected,
            }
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
            delegated_step_up: Vec::new(),
            require_mfa: true,
        };
        let checker = RoleChecker::new(vec![mfa_role]);
        let node_labels = Labels::new();

        // REQ-142/143: holder without the MFAVerified claim is denied with MfaRequired (not AccessDenied).
        let mut unverified = ident(&["prod-admin"]);
        unverified.mfa_verified = false;
        assert!(matches!(
            checker.prefilter_access(&unverified, ResourceKind::Node, Action::Ssh, &node_labels),
            Err(Error::MfaRequired(_))
        ));

        // With the claim, the same request is allowed by the role's rule.
        let mut verified = ident(&["prod-admin"]);
        verified.mfa_verified = true;
        assert!(checker
            .prefilter_access(&verified, ResourceKind::Node, Action::Ssh, &node_labels)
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
            delegated_step_up: Vec::new(),
            require_mfa: false,
        }]);
        let mut id = ident(&["viewer"]);
        id.mfa_verified = false;
        assert!(checker
            .prefilter_access(&id, ResourceKind::App, Action::Read, &Labels::new())
            .is_ok());
    }
}
