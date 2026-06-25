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

use pw_errs::{Error, Result};
use pw_identity::{Identity, Traits};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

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

/// The RBAC decision contract.
pub trait Checker: Send + Sync {
    fn check_access(
        &self,
        id: &Identity,
        kind: ResourceKind,
        action: Action,
        labels: &Labels,
    ) -> Result<()>;
    fn check_login(&self, id: &Identity, node: &Node, login: &str) -> Result<()>;
    fn check_kube_access(&self, id: &Identity, cluster: &KubeCluster, groups: &[String])
        -> Result<()>;
    fn check_app_access(&self, id: &Identity, app: &App) -> Result<()>;
    fn filter_resources<'a, T: Labeled>(
        &self,
        id: &Identity,
        kind: ResourceKind,
        rs: &'a [T],
    ) -> Vec<&'a T>;
}

/// A [`Checker`] backed by a fixed role catalog.
pub struct RoleChecker {
    roles: BTreeMap<String, Role>,
}

impl RoleChecker {
    /// Build from a role catalog (later definitions win on name collision).
    pub fn new(roles: Vec<Role>) -> Self {
        let mut map = BTreeMap::new();
        for r in roles {
            map.insert(r.name.clone(), r);
        }
        RoleChecker { roles: map }
    }

    /// The rules attached to an identity's roles, partitioned into (allow, deny).
    fn rules_for<'a>(&'a self, id: &Identity) -> (Vec<&'a Rule>, Vec<&'a Rule>) {
        let mut allow = Vec::new();
        let mut deny = Vec::new();
        for role_name in &id.roles {
            if let Some(role) = self.roles.get(role_name) {
                allow.extend(role.allow.iter());
                deny.extend(role.deny.iter());
            }
        }
        (allow, deny)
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
        let (allow, deny) = self.rules_for(id);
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
    ) -> Vec<&'a T> {
        rs.iter()
            .filter(|r| self.check_access(id, kind, Action::Read, r.labels()).is_ok())
            .collect()
    }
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
    };
    let empty = |name: &str| Role {
        name: name.to_string(),
        allow: Vec::new(),
        deny: Vec::new(),
    };
    vec![bot, empty("app"), empty("proxy"), empty("node")]
}

/// Built-in roles followed by operator roles (operator definitions override built-ins by name).
pub fn assemble_roles(operator: Vec<Role>) -> Vec<Role> {
    let mut roles = builtin_roles();
    roles.extend(operator);
    roles
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn ident(roles: &[&str]) -> Identity {
        Identity {
            username: "alice".into(),
            roles: roles.iter().map(|s| s.to_string()).collect(),
            traits: Traits::new(),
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
        }
    }

    #[test]
    fn allow_rule_grants_access() {
        let c = RoleChecker::new(vec![viewer()]);
        assert!(c
            .check_access(&ident(&["viewer"]), ResourceKind::App, Action::Read, &Labels::new())
            .is_ok());
    }

    #[test]
    fn deny_by_default_when_no_rule() {
        let c = RoleChecker::new(vec![viewer()]);
        let err = c
            .check_access(&ident(&["viewer"]), ResourceKind::Node, Action::Ssh, &Labels::new())
            .unwrap_err();
        assert!(matches!(err, Error::AccessDenied(_)));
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
            .check_access(&ident(&["viewer"]), ResourceKind::App, Action::Read, &labels(&[("env", "dev")]))
            .is_ok());
        assert!(matches!(
            c.check_access(&ident(&["viewer"]), ResourceKind::App, Action::Read, &labels(&[("env", "prod")])),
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
        };
        let c = RoleChecker::new(vec![role]);
        let id = ident(&["prod-only"]);
        assert!(c
            .check_access(&id, ResourceKind::App, Action::Read, &labels(&[("env", "prod")]))
            .is_ok());
        assert!(c
            .check_access(&id, ResourceKind::App, Action::Read, &labels(&[("env", "dev")]))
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
        };
        let c = RoleChecker::new(vec![role]);
        let mut id = ident(&["team"]);
        id.traits.insert("teams".into(), vec!["payments".into(), "infra".into()]);
        assert!(c
            .check_access(&id, ResourceKind::App, Action::Read, &labels(&[("team", "payments")]))
            .is_ok());
        assert!(c
            .check_access(&id, ResourceKind::App, Action::Read, &labels(&[("team", "marketing")]))
            .is_err());
    }

    #[test]
    fn builtin_bot_allows_only_cert_authority_read() {
        let c = RoleChecker::new(builtin_roles());
        let bot = ident(&["bot"]);
        assert!(c
            .check_access(&bot, ResourceKind::CertAuthority, Action::Read, &Labels::new())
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
    fn resource_kind_serializes_snake_case() {
        let json = serde_json::to_string(&ResourceKind::KubeCluster).unwrap();
        assert_eq!(json, "\"kube_cluster\"");
        let ca = serde_json::to_string(&ResourceKind::CertAuthority).unwrap();
        assert_eq!(ca, "\"cert_authority\"");
        let pw = serde_json::to_string(&ResourceKind::Pathway).unwrap();
        assert_eq!(pw, "\"pathway\"");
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
        };
        let c = RoleChecker::new(vec![role]);
        let mut id = ident(&["pathway-user"]);
        id.traits.insert("username".into(), vec!["alice".into()]);

        // Alice may act on a Pathway she owns...
        assert!(c
            .check_access(&id, ResourceKind::Pathway, Action::Read, &labels(&[("owner", "alice")]))
            .is_ok());
        // ...but not on one owned by someone else.
        assert!(matches!(
            c.check_access(&id, ResourceKind::Pathway, Action::Delete, &labels(&[("owner", "bob")])),
            Err(Error::AccessDenied(_))
        ));
    }

    /// Without a Pathway-granting role, creation is denied by default (Requirement 11.2).
    #[test]
    fn pathway_create_denied_by_default() {
        let c = RoleChecker::new(vec![viewer()]);
        assert!(matches!(
            c.check_access(&ident(&["viewer"]), ResourceKind::Pathway, Action::Create, &Labels::new()),
            Err(Error::AccessDenied(_))
        ));
    }
}
