//! Offline migration. The source role never gains issue. A separately named native issuer
//! requires explicit operator approval, identical label scope/denies and successful policy probes.
use pw_errs::{Error, Result};
use pw_rbac::workload::{
    self, IssuanceQuery, JwtProfile, KubernetesRecipient, WorkloadIdentityDefinition as Definition,
    WorkloadMetadata, WorkloadRecipient, WorkloadSpec, X509Profile,
};
use pw_rbac::{Action, LabelSelector, Labels, ResourceKind, Role, Rule};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_yaml::Value;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Workbook {
    trust_domain: String,
    source: Vec<Value>,
    destinations: BTreeMap<String, Destination>,
    #[serde(default)]
    new_issuers: BTreeMap<String, String>,
    #[serde(default)]
    probes: Vec<Probe>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Destination {
    issuer_profile: String,
    unix_uid: u32,
    x509: Option<X509Profile>,
    jwt: Option<JwtProfile>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Probe {
    role: String,
    identity: String,
    unix_uid: u32,
    expect: Verdict,
}
#[derive(Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Verdict {
    Allow,
    Deny,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Export<T> {
    kind: String,
    version: String,
    metadata: WorkloadMetadata,
    spec: T,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IdentitySpec {
    spiffe: Spiffe,
    rules: Rules,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Spiffe {
    id: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rules {
    allow: Vec<Allow>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Allow {
    conditions: Vec<Condition>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Condition {
    attribute: String,
    eq: Equal,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Equal {
    value: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RoleSpec {
    allow: Section,
    #[serde(default)]
    deny: Section,
}
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Section {
    #[serde(default)]
    rules: Vec<SourceRule>,
    #[serde(default)]
    workload_identity_labels: BTreeMap<String, LabelValue>,
}
#[derive(Deserialize)]
#[serde(untagged)]
enum LabelValue {
    One(String),
    Many(Vec<String>),
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceRule {
    resources: Vec<String>,
    verbs: Vec<String>,
}
#[derive(Default, Serialize)]
struct Plan {
    definitions: Vec<Definition>,
    roles: BTreeMap<String, Role>,
}
#[derive(Serialize)]
pub struct PreflightReport {
    blockers: Vec<String>,
    simulations: Vec<Verdict>,
    plan: Option<Plan>,
}
fn bad(msg: &str) -> Error {
    Error::bad_parameter(msg)
}
fn decode<T: DeserializeOwned>(v: Value) -> Result<T> {
    serde_yaml::from_value(v).map_err(|_|bad("unsupported export shape (check fields, version, conditions, labels and verbs); remove no restrictions"))
}
fn definition(src: Export<IdentitySpec>, dest: &Destination, domain: &str) -> Result<Definition> {
    if src.version != "v1"
        || src.kind != "workload_identity"
        || !src.spec.spiffe.id.starts_with('/')
    {
        return Err(bad("expected workload_identity/v1 and literal SPIFFE path"));
    }
    let [allow] = src.spec.rules.allow.as_slice() else {
        return Err(bad(
            "expected one nonempty allow conjunction; OR/empty rules cannot be imported",
        ));
    };
    let (mut ns, mut sa, mut uid) = (None, None, None);
    for c in &allow.conditions {
        let slot = match c.attribute.as_str() {
            "workload.kubernetes.namespace" | "join.kubernetes.namespace" => &mut ns,
            "workload.kubernetes.service_account" | "join.kubernetes.service_account" => &mut sa,
            "workload.unix.uid" => &mut uid,
            _ => return Err(bad("unmapped recipient condition")),
        };
        if slot.replace(c.eq.value.clone()).is_some() {
            return Err(bad("duplicate recipient condition"));
        }
    }
    if uid.is_some_and(|u| u != dest.unix_uid.to_string()) {
        return Err(bad("source and destination Unix UID differ"));
    }
    let recipient = WorkloadRecipient {
        kubernetes: KubernetesRecipient {
            issuer_profile: dest.issuer_profile.clone(),
            namespace: ns.ok_or_else(|| bad("missing exact namespace condition"))?,
            service_account: sa.ok_or_else(|| bad("missing exact service account condition"))?,
        },
        unix_uid: dest.unix_uid,
    };
    let d = Definition {
        kind: src.kind,
        version: src.version,
        metadata: src.metadata,
        spec: WorkloadSpec {
            spiffe_id: format!("spiffe://{domain}{}", src.spec.spiffe.id),
            recipient,
            x509: dest.x509.clone(),
            jwt: dest.jwt.clone(),
        },
    };
    d.validate(domain)?;
    Ok(d)
}
fn literal(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._/".contains(&b))
}
fn selector(map: BTreeMap<String, LabelValue>) -> Result<Labels> {
    map.into_iter()
        .map(|(k, v)| {
            let v = match v {
                LabelValue::One(v) => v,
                LabelValue::Many(mut vs) if vs.len() == 1 => vs.remove(0),
                _ => {
                    return Err(bad(
                        "label alternatives cannot be represented as one conjunction",
                    ))
                }
            };
            if !literal(&k) || !literal(&v) {
                return Err(bad("dynamic or wildcard label selector"));
            }
            Ok((k, v))
        })
        .collect()
}
fn rule(actions: Vec<Action>, labels: Labels) -> Rule {
    Rule {
        resources: vec![ResourceKind::WorkloadIdentity],
        actions,
        labels: LabelSelector(labels),
    }
}
fn verbs(rules: Vec<SourceRule>) -> Result<Vec<Action>> {
    let mut result = vec![];
    for r in rules {
        if r.resources != ["workload_identity"] || r.verbs.is_empty() {
            return Err(bad("mixed or broad resources or missing verbs"));
        }
        for v in r.verbs {
            let a = match v.as_str() {
                "read" => Action::Read,
                "list" => Action::List,
                _ => return Err(bad("only explicit read/list source verbs can be imported")),
            };
            if !result.contains(&a) {
                result.push(a);
            }
        }
    }
    Ok(result)
}
fn convert_role(src: Export<RoleSpec>) -> Result<Role> {
    if src.kind != "role" || !matches!(src.version.as_str(), "v7" | "v8") {
        return Err(bad("expected unscoped role v7 or v8"));
    }
    workload::validate_name(&src.metadata.name)?;
    let allow = selector(src.spec.allow.workload_identity_labels)?;
    let actions = verbs(src.spec.allow.rules)?;
    if allow.is_empty() || actions.is_empty() {
        return Err(bad("allow requires workload_identity verbs and exact nonempty workload_identity_labels in the same role"));
    }
    // Source label denial and verb denial are independent vetoes, NOT a single conjunction.
    let deny_labels = selector(src.spec.deny.workload_identity_labels)?;
    let denied = verbs(src.spec.deny.rules)?;
    let mut deny = vec![];
    if !deny_labels.is_empty() {
        deny.push(rule(
            vec![Action::Read, Action::List, Action::Issue],
            deny_labels,
        ));
    }
    if !denied.is_empty() {
        deny.push(rule(denied, Labels::new()));
    }
    Ok(Role {
        name: src.metadata.name,
        allow: vec![rule(actions, allow)],
        deny,
        delegated_step_up: vec![],
        session_ttl: None,
        require_mfa: false,
    })
}

pub fn parse_preflight(input: &str) -> Result<PreflightReport> {
    let b:Workbook=serde_yaml::from_str(input).map_err(|_|bad("invalid migration workbook: expected trust_domain, source, destinations and optional new_issuers/probes"))?;
    workload::validate_trust_domain(&b.trust_domain)?;
    let mut report = PreflightReport {
        blockers: vec![],
        simulations: vec![],
        plan: None,
    };
    let mut plan = Plan::default();
    let mut names = BTreeSet::new();
    let mut ids = BTreeSet::new();
    for (i, v) in b.source.into_iter().enumerate() {
        let result = (|| {
            match v.get("kind").and_then(Value::as_str) {
                Some("workload_identity") => {
                    let s: Export<IdentitySpec> = decode(v)?;
                    let dest = b
                        .destinations
                        .get(&s.metadata.name)
                        .ok_or_else(|| bad("missing reviewed destination"))?;
                    let d = definition(s, dest, &b.trust_domain)?;
                    if !names.insert(d.metadata.name.clone())
                        || !ids.insert(d.spec.spiffe_id.clone())
                    {
                        return Err(bad("duplicate workload name or SPIFFE ID"));
                    }
                    plan.definitions.push(d);
                }
                Some("role") => {
                    let r = convert_role(decode(v)?)?;
                    if plan.roles.insert(r.name.clone(), r).is_some() {
                        return Err(bad("duplicate role name"));
                    }
                }
                _ => {
                    return Err(bad(
                        "unsupported source kind; never import bot state, keys or tokens",
                    ))
                }
            }
            Ok(())
        })();
        if let Err(e) = result {
            report.blockers.push(format!("source[{i}]: {e}"));
        }
    }
    if plan.definitions.is_empty() || plan.roles.is_empty() {
        report
            .blockers
            .push("supply at least one reviewed identity and scoped source role".into());
    }
    if b.destinations.keys().any(|n| !names.contains(n)) {
        report
            .blockers
            .push("destination does not have a matching valid source identity".into());
    }
    let imported: BTreeSet<_> = plan.roles.keys().cloned().collect();
    for (new, origin) in &b.new_issuers {
        let Some(mut r) = plan
            .roles
            .get(origin)
            .filter(|_| imported.contains(origin))
            .cloned()
        else {
            report
                .blockers
                .push("new issuer has no imported source scope".into());
            continue;
        };
        if workload::validate_name(new).is_err()
            || plan.roles.contains_key(new)
            || !r.allow[0].actions.contains(&Action::Read)
        {
            report
                .blockers
                .push("new issuer needs a distinct native name and existing scoped read".into());
            continue;
        }
        r.name = new.clone();
        r.allow[0].actions.push(Action::Issue);
        r.validate()?;
        plan.roles.insert(new.clone(), r);
    }
    let mut seen = BTreeSet::new();
    for (i, p) in b.probes.iter().enumerate() {
        let Some(d) = plan
            .definitions
            .iter()
            .find(|d| d.metadata.name == p.identity)
        else {
            report
                .blockers
                .push(format!("probes[{i}]: unknown identity"));
            continue;
        };
        if !plan.roles.contains_key(&p.role) {
            report.blockers.push(format!("probes[{i}]: unknown role"));
            continue;
        }
        let mut peer = d.spec.recipient.clone();
        peer.unix_uid = p.unix_uid;
        let principal = pw_identity::Identity {
            roles: vec![p.role.clone()],
            ..Default::default()
        };
        let allowed = workload::authorize_and_select(
            &plan.definitions,
            &plan.roles,
            &principal,
            &p.role,
            &IssuanceQuery::Named(p.identity.clone()),
            &peer,
        )
        .is_ok();
        let verdict = if allowed {
            Verdict::Allow
        } else {
            Verdict::Deny
        };
        report.simulations.push(verdict);
        if verdict != p.expect {
            report.blockers.push(format!(
                "probes[{i}]: native decision differs from operator expectation"
            ));
        } else {
            seen.insert((&p.role, allowed));
        }
    }
    for role in b.new_issuers.keys() {
        if !(seen.contains(&(role, true)) && seen.contains(&(role, false))) {
            report.blockers.push(format!(
                "new_issuers.{role}: successful positive and negative probes required"
            ));
        }
    }
    if report.blockers.is_empty() {
        report.plan = Some(plan);
    }
    Ok(report)
}
pub fn render_report(report: &PreflightReport) -> Result<String> {
    let output =
        serde_json::to_string_pretty(report).map_err(|e| Error::internal(e.to_string()))?;
    if report.plan.is_none() {
        return Err(Error::bad_parameter(output));
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    const SAMPLE: &str = include_str!("../examples/workload-preflight.yaml");

    #[test]
    fn evaluator_respects_non_issuer_role_and_approved_recipient() -> Result<()> {
        let report = parse_preflight(SAMPLE)?;
        let plan = report
            .plan
            .ok_or_else(|| Error::internal(format!("{:?}", report.blockers)))?;
        assert!(!plan.roles["payments-reader"].allow[0]
            .actions
            .contains(&Action::Issue));
        assert!(plan.roles["payments-issuer"].allow[0]
            .actions
            .contains(&Action::Issue));
        assert_eq!(
            plan.definitions[0].spec.spiffe_id,
            "spiffe://workloads.example.com/payments/api"
        );
        assert_eq!(
            report
                .simulations
                .iter()
                .filter(|&&s| s == Verdict::Allow)
                .count(),
            1
        );
        Ok(())
    }

    #[test]
    fn lost_deny_or_unsupported_export_never_yields_partial_plan() -> Result<()> {
        for (from,to) in [
            ("stage: canary","stage: retired"),
            ("eq: {value: payments}","not_eq: {value: payments}"),
            ("spiffe: {id: /payments/api}","spiffe: {id: '/{{ user.name }}'}"),
            ("team: [payments]","team: ['*']"),
            ("verbs: [read]","verbs: [read, '*']"),
            ("kind: role","kind: bot"),
            ("stage: [retired]","stage: [retired, deleted]"),
            ("deny:\n        workload_identity_labels","deny:\n        rules: [{resources: [workload_identity], verbs: [read]}]\n        workload_identity_labels"),
            ("kind: role\n","kind: role\n    scope: /secret\n"),
            ("- conditions:\n              - {attribute:", "- conditions: []\n          - conditions:\n              - {attribute:"),
        ] {let report=parse_preflight(&SAMPLE.replace(from,to))?;assert!(!report.blockers.is_empty(),"{from}");assert!(report.plan.is_none());}
        Ok(())
    }
}
