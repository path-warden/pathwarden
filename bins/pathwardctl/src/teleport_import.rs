//! Teleport → PathWarden resource translation (specs/teleport-import; REQ-169..186).
//!
//! Pure, offline translation of a Teleport resource export (`tctl get roles,users,nodes`) into
//! PathWarden objects. Roles map onto [`pw_rbac::Role`] and can be applied via the admin API; users
//! and nodes are reported only. Everything that cannot be mapped is recorded as a [`Skipped`] line so
//! the migration report is honest and actionable — nothing is ever silently dropped.

use pw_errs::{Error, Result};
use pw_rbac::{Action, LabelSelector, ResourceKind, Role, Rule};
use std::collections::BTreeMap;

/// A Teleport field or resource the importer could not translate, with an actionable reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    /// Where in the export this arose, e.g. `role "dev" / allow rule`.
    pub context: String,
    /// Why it was skipped, e.g. `unsupported resource "session"`.
    pub reason: String,
}

/// Confidence assigned to an offline translation. `Equivalent` is safe to recreate from the
/// report; the other two statuses are intentionally never applied by this command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TranslationStatus {
    Equivalent,
    NeedsReview,
    Unsupported,
}

impl std::fmt::Display for TranslationStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Equivalent => "equivalent",
            Self::NeedsReview => "needs-review",
            Self::Unsupported => "unsupported",
        })
    }
}

/// Field-level classification used by offline connector/routing reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldTranslation {
    pub field: String,
    pub status: TranslationStatus,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleReport {
    pub name: String,
    pub status: TranslationStatus,
    pub reasons: Vec<String>,
}

/// Offline-only report for a Teleport SSO connector. Secrets are deliberately not retained.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsoReport {
    pub kind: String,
    pub name: String,
    pub status: TranslationStatus,
    pub fields: Vec<FieldTranslation>,
}

/// Offline-only report for a Teleport login/routing rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginRuleReport {
    pub name: String,
    pub status: TranslationStatus,
    pub fields: Vec<FieldTranslation>,
}

/// A Teleport user, reported (never created) — a role assignment with no password (REQ-179).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserReport {
    pub name: String,
    pub roles: Vec<String>,
}

/// A Teleport node, reported (never created) — label inventory (REQ-180).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeReport {
    pub name: String,
    pub labels: Vec<(String, String)>,
}

/// The full translation of an export.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportPlan {
    pub roles: Vec<Role>,
    pub role_reports: Vec<RoleReport>,
    pub users: Vec<UserReport>,
    pub nodes: Vec<NodeReport>,
    pub sso: Vec<SsoReport>,
    pub login_rules: Vec<LoginRuleReport>,
    pub skipped: Vec<Skipped>,
}

/// Map a Teleport rule resource name to a PathWarden [`ResourceKind`]. Unmapped names (including the
/// `*` wildcard, which is skipped deliberately so broad authority is never granted silently) → `None`.
fn map_resource(res: &str) -> Option<ResourceKind> {
    Some(match res {
        "node" => ResourceKind::Node,
        "app" => ResourceKind::App,
        "kube_cluster" => ResourceKind::KubeCluster,
        "role" => ResourceKind::Role,
        "user" => ResourceKind::User,
        "token" => ResourceKind::Token,
        "lock" => ResourceKind::Lock,
        "access_request" => ResourceKind::AccessRequest,
        "cert_authority" => ResourceKind::CertAuthority,
        "trusted_cluster" => ResourceKind::Cluster,
        _ => return None,
    })
}

/// Map a Teleport rule verb to PathWarden [`Action`]s. `update`→`write`; `*` expands to the full RBAC
/// verb set (`Ssh`/`Exec` are access actions, not Teleport rule verbs). Unmapped verbs → `None`.
fn map_verb(verb: &str) -> Option<Vec<Action>> {
    Some(match verb {
        "read" | "readnosecrets" => vec![Action::Read],
        "list" => vec![Action::List],
        "create" => vec![Action::Create],
        "update" => vec![Action::Write],
        "delete" => vec![Action::Delete],
        "*" => vec![
            Action::Read,
            Action::Write,
            Action::List,
            Action::Create,
            Action::Delete,
        ],
        _ => return None,
    })
}

/// Parse a Teleport/Go duration string (`h`/`m`/`s` components, e.g. `8h`, `30m`, `1h30m`, `90s`) into
/// whole seconds. Returns `None` for an empty or unparseable value.
fn parse_go_duration(s: &str) -> Option<u64> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let mut total: u64 = 0;
    let mut num: u64 = 0;
    let mut saw_digit = false;
    let mut saw_unit = false;
    for c in s.chars() {
        if let Some(d) = c.to_digit(10) {
            num = num.checked_mul(10)?.checked_add(d as u64)?;
            saw_digit = true;
        } else {
            let unit = match c {
                'h' => 3600,
                'm' => 60,
                's' => 1,
                _ => return None,
            };
            if !saw_digit {
                return None; // a unit with no preceding number
            }
            total = total.checked_add(num.checked_mul(unit)?)?;
            num = 0;
            saw_digit = false;
            saw_unit = true;
        }
    }
    // Trailing digits with no unit (e.g. "10") are not a valid duration here.
    if saw_digit || !saw_unit {
        return None;
    }
    Some(total)
}

// --- parsing + dispatch (REQ-169/170/171) -----------------------------------------------------

/// Parse a Teleport export into a flat list of resource values. Handles a `---`-separated document
/// stream and flattens a top-level sequence (both shapes `tctl get` emits). YAML is a JSON superset,
/// so a JSON export parses through the same path. Malformed input is a hard error (REQ-171).
pub fn parse_resources(input: &str) -> Result<Vec<serde_yaml::Value>> {
    use serde::Deserialize;
    let mut out = Vec::new();
    for doc in serde_yaml::Deserializer::from_str(input) {
        let value = serde_yaml::Value::deserialize(doc)
            .map_err(|_| Error::bad_parameter("invalid Teleport YAML/JSON export"))?;
        match value {
            serde_yaml::Value::Null => {} // blank document between `---` separators
            serde_yaml::Value::Sequence(seq) => out.extend(seq),
            other => out.push(other),
        }
    }
    if out.is_empty() {
        return Err(Error::bad_parameter("no resources found in export"));
    }
    Ok(out)
}

/// Translate every resource, bucketing by `kind`. An unknown kind is recorded and skipped (REQ-170);
/// a resource missing `metadata.name` is a hard error (REQ-171).
pub fn build_plan(resources: Vec<serde_yaml::Value>) -> Result<ImportPlan> {
    let mut plan = ImportPlan::default();
    for res in resources {
        let kind = res.get("kind").and_then(|k| k.as_str()).unwrap_or("");
        let name = res
            .get("metadata")
            .and_then(|m| m.get("name"))
            .and_then(|n| n.as_str())
            .filter(|n| !n.is_empty());
        let name = match name {
            Some(n) => n.to_string(),
            None => {
                return Err(Error::bad_parameter(format!(
                    "resource of kind '{kind}' is missing metadata.name"
                )))
            }
        };
        match kind {
            "role" => {
                let (role, skipped) = translate_role(&res, &name)?;
                let reasons = skipped.iter().map(|s| s.reason.clone()).collect::<Vec<_>>();
                let status = if reasons.is_empty() {
                    TranslationStatus::Equivalent
                } else if ["allow", "deny"].into_iter().any(|side| {
                    res.get("spec").and_then(|s| s.get(side)).and_then(|s| s.get("rules"))
                        .and_then(|v| v.as_sequence())
                        .is_some_and(|rules| rules.iter().any(|entry| unsupported_predicate(entry).is_some()))
                }) {
                    TranslationStatus::Unsupported
                } else {
                    // REQ-174/182: retain the explicitly requested partial role import.
                    TranslationStatus::NeedsReview
                };
                plan.role_reports.push(RoleReport { name: name.clone(), status, reasons });
                plan.roles.push(role);
                plan.skipped.extend(skipped);
            }
            "user" => plan.users.push(translate_user(&res, &name)),
            "node" => plan.nodes.push(translate_node(&res, &name)),
            "oidc" | "oidc_connector" | "saml" | "saml_connector" | "github"
            | "github_connector" => {
                let connector_kind = kind.strip_suffix("_connector").unwrap_or(kind);
                plan.sso.push(translate_sso(&res, connector_kind, &name))
            }
            "login_rule" | "login_rules" | "routing_rule" | "routing_rules" => {
                plan.login_rules.push(translate_login_rule(&res, &name))
            }
            other => plan.skipped.push(Skipped {
                context: format!("kind \"{other}\" ({name})"),
                reason: "unsupported resource kind".into(),
            }),
        }
    }
    Ok(plan)
}
/// Classify fields without copying any credential or token value.
fn translate_sso(res: &serde_yaml::Value, kind: &str, name: &str) -> SsoReport {
    let spec = res.get("spec");
    let mut fields = Vec::new();
    let required = match kind {
        "oidc" => ["issuer_url", "client_id"].as_slice(),
        "saml" => ["issuer", "entity_descriptor"].as_slice(),
        "github" => ["client_id"].as_slice(),
        _ => &[] as &[&str],
    };
    for field in required {
        let present = spec.and_then(|s| s.get(*field)).and_then(|v| v.as_str())
            .is_some_and(|v| !v.trim().is_empty());
        let status = if present { TranslationStatus::Equivalent } else { TranslationStatus::Unsupported };
        let reason = if present { "supported connector field".into() } else { format!("required {kind} field is missing, null, empty, or wrong type") };
        fields.push(FieldTranslation { field: (*field).into(), status, reason });
    }
    for field in ["client_secret", "secret", "private_key", "signing_key"] {
        if spec.and_then(|s| s.get(field)).is_some() {
            let reason = String::from("secret omitted; provision a new credential out of band");
            fields.push(FieldTranslation { field: field.into(), status: TranslationStatus::NeedsReview, reason });
        }
    }
    let mapping_field = match kind {
        "oidc" => "claims_to_roles", "saml" => "attributes_to_roles", "github" => "teams_to_roles",
        _ => "",
    };
    if spec.and_then(|s| s.get(mapping_field)).is_some() {
        let reason = format!("{mapping_field} requires manual PathWarden role mapping review");
        fields.push(FieldTranslation { field: mapping_field.into(), status: TranslationStatus::NeedsReview, reason });
    }
    if matches!(kind, "oidc" | "github") && spec.and_then(|s| s.get("client_secret")).is_none() {
        fields.push(FieldTranslation { field: "client_secret".into(), status: TranslationStatus::NeedsReview, reason: "enroll a fresh scoped secret reference; no credential was translated".into() });
    }
    if spec.and_then(|s| s.as_mapping()).is_none_or(|map| map.keys().any(|key| {
        key.as_str().is_none_or(|key| !required.contains(&key) && key != mapping_field && !matches!(key, "client_secret" | "secret" | "private_key" | "signing_key"))
    })) {
        fields.push(FieldTranslation { field: "spec".into(), status: TranslationStatus::Unsupported, reason: "untranslated connector fields; review the source locally".into() });
    }
    let status = if fields.iter().any(|f| f.status == TranslationStatus::Unsupported) {
        TranslationStatus::Unsupported
    } else if fields.iter().any(|f| f.status == TranslationStatus::NeedsReview) {
        TranslationStatus::NeedsReview
    } else { TranslationStatus::Equivalent };
    SsoReport { kind: kind.into(), name: name.into(), status, fields }
}

fn translate_login_rule(res: &serde_yaml::Value, name: &str) -> LoginRuleReport {
    let spec = res.get("spec");
    let mut fields = Vec::new();
    if spec.and_then(|s| s.get("match")).is_some() || spec.and_then(|s| s.get("traits")).is_some() {
        fields.push(FieldTranslation { field: "match".into(), status: TranslationStatus::NeedsReview, reason: "predicate semantics are not translated; review against explicit Pathwarden claims".into() });
    } else {
        let reason = String::from("no recognizable match predicate");
        fields.push(FieldTranslation { field: "match".into(), status: TranslationStatus::Unsupported, reason });
    }
    if spec.and_then(|s| s.get("roles")).is_some() || spec.and_then(|s| s.get("route_to_roles")).is_some() {
        let reason = String::from("role routing must be reviewed; no broader grant is generated");
        fields.push(FieldTranslation { field: "roles".into(), status: TranslationStatus::NeedsReview, reason });
    }
    if spec.and_then(|s| s.get("deny")).is_some() {
        let reason = String::from("deny/routing precedence requires manual review");
        fields.push(FieldTranslation { field: "deny".into(), status: TranslationStatus::NeedsReview, reason });
    }
    if let Some(map) = spec.and_then(|s| s.as_mapping()) {
        for key in map.keys() {
            let known = ["match", "traits", "roles", "route_to_roles", "deny"]
                .iter().any(|known| key.as_str() == Some(*known));
            if !known {
                let reason = "unknown login-rule field is unsupported".to_string();
                fields.push(FieldTranslation { field: "unknown".into(), status: TranslationStatus::Unsupported, reason });
                break;
            }
        }
    }
    let status = if fields.iter().any(|f| f.status == TranslationStatus::Unsupported) {
        TranslationStatus::Unsupported
    } else if fields.iter().any(|f| f.status == TranslationStatus::NeedsReview) {
        TranslationStatus::NeedsReview
    } else { TranslationStatus::Equivalent };
    LoginRuleReport { name: name.into(), status, fields }
}

// --- role translation (REQ-172..178) ----------------------------------------------------------

/// Label-selector fields and the (resource, action) rule each maps to (design §3.3).
const LABEL_FIELDS: &[(&str, ResourceKind, Action)] = &[
    ("node_labels", ResourceKind::Node, Action::Ssh),
    ("app_labels", ResourceKind::App, Action::Read),
    ("kubernetes_labels", ResourceKind::KubeCluster, Action::Exec),
];

fn translate_role(res: &serde_yaml::Value, name: &str) -> Result<(Role, Vec<Skipped>)> {
    let mut skipped = Vec::new();
    let spec = res.get("spec");
    let allow = translate_rule_set(
        spec.and_then(|s| s.get("allow")),
        name,
        "allow",
        &mut skipped,
    );
    let deny = translate_rule_set(spec.and_then(|s| s.get("deny")), name, "deny", &mut skipped);

    let options = spec.and_then(|s| s.get("options"));
    let session_ttl = match options
        .and_then(|o| o.get("max_session_ttl"))
        .and_then(|v| v.as_str())
    {
        None => None,
        Some(raw) => match parse_go_duration(raw) {
            Some(0) => {
                // Teleport uses 0 for "unlimited"; PathWarden has no unlimited sentinel and rejects
                // session_ttl == 0, so leave it uncapped and report it.
                skipped.push(Skipped {
                    context: format!("role \"{name}\" / options.max_session_ttl"),
                    reason: "zero/unlimited TTL not representable; left uncapped".into(),
                });
                None
            }
            Some(secs) => Some(secs),
            None => {
                skipped.push(Skipped {
                    context: format!("role \"{name}\" / options.max_session_ttl"),
                    reason: format!("unparseable duration \"{raw}\""),
                });
                None
            }
        },
    };
    let require_mfa = options
        .and_then(|o| o.get("require_session_mfa"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let role = Role {
        name: name.to_string(),
        allow,
        deny,
        session_ttl,
        delegated_step_up: Vec::new(),
        require_mfa,
    };
    role.validate()?;
    Ok((role, skipped))
}

fn unsupported_predicate(entry: &serde_yaml::Value) -> Option<&'static str> {
    ["where", "conditions", "actions"].into_iter().find(|key| entry.get(*key).is_some())
}

/// Translate one `allow`/`deny` section: explicit `rules[]` plus the label-selector shortcuts.
fn translate_rule_set(
    section: Option<&serde_yaml::Value>,
    role: &str,
    which: &str,
    skipped: &mut Vec<Skipped>,
) -> Vec<Rule> {
    let mut rules = Vec::new();
    let Some(section) = section else {
        return rules;
    };

    if let Some(seq) = section.get("rules").and_then(|r| r.as_sequence()) {
        for entry in seq {
            if let Some(predicate) = unsupported_predicate(entry) {
                skipped.push(Skipped {
                    context: format!("role \"{role}\" / {which} rule"),
                    reason: format!("unsupported predicate \"{predicate}\"; no unconditional grant generated"),
                });
                continue;
            }
            let resources = collect_resources(entry.get("resources"), role, which, skipped);
            let actions = collect_verbs(entry.get("verbs"), role, which, skipped);
            if !resources.is_empty() && !actions.is_empty() {
                rules.push(Rule {
                    resources,
                    actions,
                    labels: Default::default(),
                });
            }
        }
    }

    for (field, kind, action) in LABEL_FIELDS.iter().copied() {
        if let Some(labels_val) = section.get(field) {
            if let Some(sel) = translate_label_selector(labels_val, role, which, field, skipped) {
                rules.push(Rule {
                    resources: vec![kind],
                    actions: vec![action],
                    labels: sel,
                });
            }
        }
    }
    rules
}

fn collect_resources(
    v: Option<&serde_yaml::Value>,
    role: &str,
    which: &str,
    skipped: &mut Vec<Skipped>,
) -> Vec<ResourceKind> {
    let mut out = Vec::new();
    let Some(seq) = v.and_then(|x| x.as_sequence()) else {
        return out;
    };
    for item in seq {
        let Some(s) = item.as_str() else { continue };
        match map_resource(s) {
            Some(k) if !out.contains(&k) => out.push(k),
            Some(_) => {}
            None => skipped.push(Skipped {
                context: format!("role \"{role}\" / {which} rule"),
                reason: format!("unsupported resource \"{s}\""),
            }),
        }
    }
    out
}

fn collect_verbs(
    v: Option<&serde_yaml::Value>,
    role: &str,
    which: &str,
    skipped: &mut Vec<Skipped>,
) -> Vec<Action> {
    let mut out = Vec::new();
    let Some(seq) = v.and_then(|x| x.as_sequence()) else {
        return out;
    };
    for item in seq {
        let Some(s) = item.as_str() else { continue };
        match map_verb(s) {
            Some(acts) => {
                for a in acts {
                    if !out.contains(&a) {
                        out.push(a);
                    }
                }
            }
            None => skipped.push(Skipped {
                context: format!("role \"{role}\" / {which} rule"),
                reason: format!("unsupported verb \"{s}\""),
            }),
        }
    }
    out
}

/// Translate a Teleport label map into a [`LabelSelector`]. Single-valued (string) matchers map
/// directly; a list-valued or non-string matcher cannot be represented and is reported (REQ-177).
fn translate_label_selector(
    val: &serde_yaml::Value,
    role: &str,
    which: &str,
    field: &str,
    skipped: &mut Vec<Skipped>,
) -> Option<LabelSelector> {
    let map = val.as_mapping()?;
    let mut sel = BTreeMap::new();
    for (k, v) in map {
        let Some(key) = k.as_str() else { continue };
        if let Some(s) = v.as_str() {
            sel.insert(key.to_string(), s.to_string());
        } else {
            skipped.push(Skipped {
                context: format!("role \"{role}\" / {which}.{field}"),
                reason: format!("multi-valued/glob selector for \"{key}\" not representable"),
            });
        }
    }
    if sel.is_empty() {
        return None;
    }
    Some(LabelSelector(sel))
}

// --- user / node (report-only; REQ-179/180) ---------------------------------------------------

fn translate_user(res: &serde_yaml::Value, name: &str) -> UserReport {
    let roles = res
        .get("spec")
        .and_then(|s| s.get("roles"))
        .and_then(|r| r.as_sequence())
        .map(|seq| {
            seq.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    UserReport {
        name: name.to_string(),
        roles,
    }
}

// --- reporting (REQ-181/184/185) --------------------------------------------------------------

/// Render the human-readable translation plan: importable roles, reported users/nodes, the skipped
/// fields with their reasons, and a summary count. Pure so it is testable without a live server.
pub fn render_report(plan: &ImportPlan) -> String {
    let mut out = String::new();

    out.push_str("== roles (importable) ==\n");
    if plan.roles.is_empty() {
        out.push_str("  (none)\n");
    }
    for r in &plan.roles {
        let ttl = r
            .session_ttl
            .map(|s| format!(", session_ttl={s}s"))
            .unwrap_or_default();
        let mfa = if r.require_mfa { ", require_mfa" } else { "" };
        out.push_str(&format!(
            "  {} ({} allow, {} deny{ttl}{mfa})\n",
            r.name,
            r.allow.len(),
            r.deny.len()
        ));
    }
    for review in &plan.role_reports {
        if review.status != TranslationStatus::Equivalent {
            out.push_str(&format!("  {} [{}]", review.name, review.status));
            for reason in &review.reasons {
                out.push_str(&format!(": {reason}"));
            }
            out.push('\n');
        }
    }

    out.push_str("== users (configure via SSO / role bindings; not created) ==\n");
    if plan.users.is_empty() {
        out.push_str("  (none)\n");
    }
    if plan.sso.is_empty() && plan.login_rules.is_empty() {
        for u in &plan.users {
            out.push_str(&format!("  {} -> [{}]\n", u.name, u.roles.join(", ")));
        }
    } else if !plan.users.is_empty() {
        out.push_str(&format!("  ({} user record(s) withheld in mixed SSO review)\n", plan.users.len()));
    }

    out.push_str("== nodes (labels applied at join; not created) ==\n");
    if plan.nodes.is_empty() {
        out.push_str("  (none)\n");
    }
    if plan.sso.is_empty() && plan.login_rules.is_empty() {
        for n in &plan.nodes {
            let labels = n.labels.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(", ");
            out.push_str(&format!("  {} [{labels}]\n", n.name));
        }
    } else if !plan.nodes.is_empty() {
        out.push_str(&format!("  ({} node record(s) withheld in mixed SSO review)\n", plan.nodes.len()));
    }

    out.push_str("== SSO connectors (offline review only; never created) ==\n");
    if plan.sso.is_empty() {
        out.push_str("  (none)\n");
    }
    for connector in &plan.sso {
        out.push_str(&format!(
            "  {} \"{}\" [{}]",
            connector.kind, connector.name, connector.status
        ));
        for field in &connector.fields {
            out.push_str(&format!("; {} [{}]: {}", field.field, field.status, field.reason));
        }
        out.push('\n');
    }

    out.push_str("== login/routing rules (review only; never created) ==\n");
    if plan.login_rules.is_empty() {
        out.push_str("  (none)\n");
    }
    for rule in &plan.login_rules {
        out.push_str(&format!("  \"{}\" [{}]", rule.name, rule.status));
        for field in &rule.fields {
            out.push_str(&format!("; {} [{}]: {}", field.field, field.status, field.reason));
        }
        out.push('\n');
    }

    out.push_str("== skipped (manual follow-up) ==\n");
    if plan.skipped.is_empty() {
        out.push_str("  (none)\n");
    }
    for s in &plan.skipped {
        out.push_str(&format!("  {}: {}\n", s.context, s.reason));
    }

    out.push_str(&format!(
        "-- summary: {} role(s), {} user(s), {} node(s), {} field(s) skipped --\n",
        plan.roles.len(),
        plan.users.len(),
        plan.nodes.len(),
        plan.skipped.len()
    ));
    out
}

fn translate_node(res: &serde_yaml::Value, name: &str) -> NodeReport {
    let mut labels: Vec<(String, String)> = res
        .get("metadata")
        .and_then(|m| m.get("labels"))
        .and_then(|l| l.as_mapping())
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| Some((k.as_str()?.to_string(), v.as_str()?.to_string())))
                .collect()
        })
        .unwrap_or_default();
    labels.sort();
    NodeReport {
        name: name.to_string(),
        labels,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_test_support::{required, TestResult};

    #[test]
    fn map_resource_covers_supported_and_skips_unsupported() {
        assert_eq!(map_resource("node"), Some(ResourceKind::Node));
        assert_eq!(
            map_resource("kube_cluster"),
            Some(ResourceKind::KubeCluster)
        );
        assert_eq!(map_resource("trusted_cluster"), Some(ResourceKind::Cluster));
        assert_eq!(
            map_resource("cert_authority"),
            Some(ResourceKind::CertAuthority)
        );
        // Unsupported and the wildcard are intentionally unmapped.
        assert_eq!(map_resource("session"), None);
        assert_eq!(map_resource("db"), None);
        assert_eq!(map_resource("windows_desktop"), None);
        assert_eq!(map_resource("*"), None);
    }

    #[test]
    fn map_verb_maps_update_to_write_and_star_to_all() {
        assert_eq!(map_verb("read"), Some(vec![Action::Read]));
        assert_eq!(map_verb("readnosecrets"), Some(vec![Action::Read]));
        assert_eq!(map_verb("list"), Some(vec![Action::List]));
        assert_eq!(map_verb("create"), Some(vec![Action::Create]));
        assert_eq!(map_verb("update"), Some(vec![Action::Write]));
        assert_eq!(map_verb("delete"), Some(vec![Action::Delete]));
        assert_eq!(
            map_verb("*"),
            Some(vec![
                Action::Read,
                Action::Write,
                Action::List,
                Action::Create,
                Action::Delete
            ])
        );
        assert_eq!(map_verb("proxy"), None);
    }

    #[test]
    fn parse_go_duration_handles_components_and_rejects_garbage() {
        assert_eq!(parse_go_duration("8h"), Some(28_800));
        assert_eq!(parse_go_duration("30m"), Some(1_800));
        assert_eq!(parse_go_duration("1h30m"), Some(5_400));
        assert_eq!(parse_go_duration("90s"), Some(90));
        assert_eq!(parse_go_duration(""), None);
        assert_eq!(parse_go_duration("10"), None); // no unit
        assert_eq!(parse_go_duration("h"), None); // no number
        assert_eq!(parse_go_duration("8x"), None); // bad unit
    }

    // --- parsing + dispatch ---------------------------------------------------------------------

    const ROLE_YAML: &str = r#"
kind: role
version: v7
metadata:
  name: dev
spec:
  allow:
    rules:
      - resources: [role, session, db]
        verbs: [read, list, update, "*", proxy]
    node_labels:
      env: staging
      team: ['a', 'b']
  deny:
    rules:
      - resources: [token]
        verbs: [delete]
  options:
    max_session_ttl: 8h
    require_session_mfa: true
"#;

    #[test]
    fn parse_resources_handles_stream_sequence_and_json() -> TestResult {
        // `---` stream.
        let stream = "kind: role\nmetadata: {name: a}\n---\nkind: user\nmetadata: {name: b}\n";
        assert_eq!(parse_resources(stream)?.len(), 2);
        // Top-level YAML sequence (tctl get roles shape).
        let seq = "- {kind: role, metadata: {name: a}}\n- {kind: role, metadata: {name: b}}\n";
        assert_eq!(parse_resources(seq)?.len(), 2);
        // Inline JSON (a JSON array) parses through the same path.
        let json = r#"[{"kind":"user","metadata":{"name":"a"}}]"#;
        assert_eq!(parse_resources(json)?.len(), 1);
        // Malformed input errors.
        assert!(parse_resources("kind: role\n  bad: : :").is_err());
        Ok(())
    }

    #[test]
    fn build_plan_buckets_kinds_and_flags_unknown() -> TestResult {
        let mixed = format!(
            "{ROLE_YAML}\n---\nkind: user\nmetadata: {{name: alice}}\nspec: {{roles: [dev, auditor]}}\n\
             ---\nkind: node\nmetadata: {{name: n1, labels: {{env: dev}}}}\n\
             ---\nkind: github\nmetadata: {{name: gh}}\n"
        );
        let plan = build_plan(parse_resources(&mixed)?)?;
        assert_eq!(plan.roles.len(), 1);
        assert_eq!(plan.users.len(), 1);
        assert_eq!(plan.nodes.len(), 1);
        // GitHub is now classified as an offline-only connector, never an unknown resource.
        assert_eq!(plan.sso.len(), 1);
        assert_eq!(plan.sso[0].kind, "github");
        assert_eq!(plan.sso[0].status, TranslationStatus::Unsupported);
        Ok(())
    }

    #[test]
    fn build_plan_errors_on_missing_name() -> TestResult {
        let bad = "kind: role\nspec: {}\n";
        assert!(build_plan(parse_resources(bad)?).is_err());
        Ok(())
    }

    // --- role / user / node translation --------------------------------------------------------

    #[test]
    fn translate_role_maps_rules_options_and_labels() -> TestResult {
        let v: serde_yaml::Value = serde_yaml::from_str(ROLE_YAML)?;
        let (role, skipped) = translate_role(&v, "dev")?;

        assert_eq!(role.name, "dev");
        assert_eq!(role.session_ttl, Some(28_800));
        assert!(role.require_mfa);

        // allow: one explicit rule (role resource; read/list/write + the `*` expansion, deduped) plus
        // one node_labels rule (Node/Ssh with a single-valued selector).
        let rule = required(
            role.allow
                .iter()
                .find(|rule| rule.resources == vec![ResourceKind::Role]),
            "translated role rule",
        )?;
        assert_eq!(
            rule.actions,
            vec![
                Action::Read,
                Action::List,
                Action::Write,
                Action::Create,
                Action::Delete
            ]
        );
        let node_rule = required(
            role.allow
                .iter()
                .find(|rule| rule.resources == vec![ResourceKind::Node]),
            "translated node-label rule",
        )?;
        assert_eq!(node_rule.actions, vec![Action::Ssh]);
        assert_eq!(
            node_rule.labels.0.get("env").map(String::as_str),
            Some("staging")
        );
        assert!(
            !node_rule.labels.0.contains_key("team"),
            "multi-valued label dropped"
        );

        // deny carried over.
        assert_eq!(role.deny.len(), 1);
        assert_eq!(role.deny[0].resources, vec![ResourceKind::Token]);

        // Skips: unsupported `session` + `db` resources, the `proxy` verb, and the multi-valued
        // `team` label selector — each named, none silent.
        let reasons: Vec<&str> = skipped.iter().map(|s| s.reason.as_str()).collect();
        assert!(reasons.iter().any(|r| r.contains("session")));
        assert!(reasons.iter().any(|r| r.contains("db")));
        assert!(reasons.iter().any(|r| r.contains("proxy")));
        assert!(reasons.iter().any(|r| r.contains("team")));
        Ok(())
    }

    #[test]
    fn unsupported_role_predicate_never_becomes_unconditional_grant() -> TestResult {
        let yaml = r#"
kind: role
metadata: {name: conditional}
spec:
  allow:
    rules:
      - resources: [node]
        verbs: [read]
        where: "labels.env == 'prod'"
"#;
        let plan = build_plan(parse_resources(yaml)?)?;
        assert!(plan.roles[0].allow.is_empty());
        assert_eq!(plan.role_reports[0].status, TranslationStatus::Unsupported);
        assert!(plan.role_reports[0].reasons.iter().any(|r| r.contains("unconditional")));
        Ok(())
    }

    #[test]
    fn translate_role_reports_wildcard_and_unlimited_ttl() -> TestResult {
        let yaml = r#"
kind: role
metadata: {name: super}
spec:
  allow:
    rules:
      - resources: ["*"]
        verbs: [read]
  options:
    max_session_ttl: 0s
"#;
        let v: serde_yaml::Value = serde_yaml::from_str(yaml)?;
        let (role, skipped) = translate_role(&v, "super")?;
        // The `*` resource yields no rule (skipped, not silently all-granting).
        assert!(role.allow.is_empty());
        assert_eq!(role.session_ttl, None);
        assert!(skipped.iter().any(|s| s.reason.contains("*")));
        assert!(skipped.iter().any(|s| s.reason.contains("unlimited")));
        Ok(())
    }

    #[test]
    fn translate_user_and_node_report_only() -> TestResult {
        let u: serde_yaml::Value = serde_yaml::from_str(
            "kind: user\nmetadata: {name: alice}\nspec: {roles: [dev, ops]}\n",
        )?;
        let user = translate_user(&u, "alice");
        assert_eq!(user.roles, vec!["dev", "ops"]);

        let n: serde_yaml::Value = serde_yaml::from_str(
            "kind: node\nmetadata: {name: web1, labels: {env: prod, tier: web}}\n",
        )?;
        let node = translate_node(&n, "web1");
        assert_eq!(
            node.labels,
            vec![
                ("env".to_string(), "prod".to_string()),
                ("tier".to_string(), "web".to_string())
            ]
        );
        Ok(())
    }

    // --- report rendering ----------------------------------------------------------------------

    #[test]
    fn sso_is_review_only_and_never_reveals_secret() -> TestResult {
        let input = r#"
kind: oidc
metadata: {name: workforce}
spec:
  issuer_url: https://idp.example
  client_id: client
  client_secret: SUPER_SECRET_VALUE
  claims_to_roles: [{claim: groups, value: eng, roles: [dev]}]
---
kind: login_rule
metadata: {name: engineering}
spec: {match: {groups: [eng]}, roles: [dev]}
"#;
        let report = render_report(&build_plan(parse_resources(input)?)?);
        assert!(report.contains("oidc \"workforce\" [needs-review]"));
        assert!(report.contains("secret omitted"));
        assert!(report.contains("login/routing rules"));
        assert!(!report.contains("SUPER_SECRET_VALUE"));
        Ok(())
    }

    #[test]
    fn render_report_lists_roles_users_nodes_skips_and_summary() -> TestResult {
        let mixed = format!(
            "{ROLE_YAML}\n---\nkind: user\nmetadata: {{name: alice}}\nspec: {{roles: [dev, auditor]}}\n\
             ---\nkind: node\nmetadata: {{name: n1, labels: {{env: dev}}}}\n\
             ---\nkind: github\nmetadata: {{name: gh}}\n"
        );
        let plan = build_plan(parse_resources(&mixed)?)?;
        let report = render_report(&plan);

        // Each bucket is represented with its content.
        assert!(
            report.contains("dev (")
                && report.contains("session_ttl=28800s")
                && report.contains("require_mfa")
        );
        assert!(report.contains("user record(s) withheld"));
        assert!(report.contains("node record(s) withheld"));
        // Connector review is explicit; role mapping skips remain actionable.
        assert!(report.contains("github \"gh\" [unsupported]"));
        assert!(report.contains("session") && report.contains("proxy") && report.contains("team"));
        // Summary counts reflect the plan.
        assert!(report.contains("1 role(s), 1 user(s), 1 node(s),"));
        Ok(())
    }
}
