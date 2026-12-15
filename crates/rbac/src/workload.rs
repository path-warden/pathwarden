//! Native workload identity definitions and their deliberately narrow issuer policy.
pub mod registry;
use super::{Action, Identity, Labels, ResourceKind, Role, Rule};
use pw_errs::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
pub fn validate_name(name: &str) -> Result<()> {
    if valid_name(name) && !name.starts_with('.') {
        Ok(())
    } else {
        Err(Error::bad_parameter("invalid workload identity name"))
    }
}

fn deserialize_ttl<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<u64, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Ttl {
        Seconds(u64),
        Text(String),
    }
    match Ttl::deserialize(deserializer)? {
        Ttl::Seconds(value) => Ok(value),
        Ttl::Text(value) => value
            .strip_suffix('m')
            .and_then(|v| v.parse::<u64>().ok())
            .and_then(|v| v.checked_mul(60))
            .or_else(|| value.strip_suffix('s').and_then(|v| v.parse().ok()))
            .ok_or_else(|| {
                serde::de::Error::custom("TTL must be seconds or a duration such as 15m")
            }),
    }
}

fn serialize_ttl<S: serde::Serializer>(
    value: &u64,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    if (*value).is_multiple_of(60) {
        serializer.serialize_str(&format!("{}m", *value / 60))
    } else {
        serializer.serialize_str(&format!("{value}s"))
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KubernetesRecipient {
    pub issuer_profile: String,
    pub namespace: String,
    pub service_account: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadRecipient {
    pub kubernetes: KubernetesRecipient,
    pub unix_uid: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct X509Profile {
    #[serde(deserialize_with = "deserialize_ttl", serialize_with = "serialize_ttl")]
    pub max_ttl: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JwtProfile {
    #[serde(deserialize_with = "deserialize_ttl", serialize_with = "serialize_ttl")]
    pub max_ttl: u64,
    pub audiences: Vec<String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadMetadata {
    pub name: String,
    #[serde(default)]
    pub labels: Labels,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadSpec {
    pub spiffe_id: String,
    pub recipient: WorkloadRecipient,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x509: Option<X509Profile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwt: Option<JwtProfile>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadIdentityDefinition {
    pub kind: String,
    pub version: String,
    pub metadata: WorkloadMetadata,
    pub spec: WorkloadSpec,
}

/// Validate the one configured local SPIFFE trust domain.
pub fn validate_trust_domain(domain: &str) -> Result<()> {
    if domain.is_empty()
        || domain.len() > 253
        || domain.ends_with('.')
        || domain.starts_with('.')
        || domain.bytes().any(|b| b.is_ascii_uppercase())
    {
        return Err(Error::bad_parameter("invalid trust domain"));
    }
    for label in domain.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(Error::bad_parameter("invalid trust domain"));
        }
    }
    Ok(())
}

fn valid_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
}

fn literal(text: &str) -> bool {
    !text.is_empty()
        && !text.contains(['*', '?', '{', '}'])
        && !text.chars().any(|c| c.is_whitespace() || c.is_control())
}

fn literal_labels(labels: &Labels) -> bool {
    labels.iter().all(|(k, v)| literal(k) && literal(v))
}

/// Validate the exact, local, non-root SPIFFE ID used by definition and verifier policy.
pub fn validate_spiffe_id(id: &str, domain: &str) -> Result<()> {
    validate_trust_domain(domain)?;
    let path = id
        .strip_prefix("spiffe://")
        .and_then(|id| id.strip_prefix(domain))
        .and_then(|s| s.strip_prefix('/'))
        .ok_or_else(|| Error::bad_parameter("SPIFFE ID is outside the local trust domain"))?;
    if path.len() > 255
        || path.split('/').any(|s| {
            s.is_empty()
                || matches!(s, "." | "..")
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        })
    {
        return Err(Error::bad_parameter("invalid SPIFFE path"));
    }
    Ok(())
}

impl WorkloadIdentityDefinition {
    /// Validate immutable identity, recipient, selector and supported signing profiles.
    pub fn validate(&self, domain: &str) -> Result<()> {
        if self.kind != "workload_identity" || self.version != "v1" {
            return Err(Error::bad_parameter(
                "unsupported workload identity kind or version",
            ));
        }
        validate_name(&self.metadata.name)?;
        validate_spiffe_id(&self.spec.spiffe_id, domain)?;
        if !literal_labels(&self.metadata.labels) {
            return Err(Error::bad_parameter(
                "workload labels must be nonempty literals",
            ));
        }
        if self.spec.recipient.unix_uid == 0 {
            return Err(Error::bad_parameter(
                "root is not a valid workload recipient",
            ));
        }
        let kube = &self.spec.recipient.kubernetes;
        if !valid_name(&kube.issuer_profile)
            || kube.namespace.contains('.')
            || validate_trust_domain(&kube.namespace).is_err()
            || validate_trust_domain(&kube.service_account).is_err()
        {
            return Err(Error::bad_parameter("invalid Kubernetes recipient"));
        }
        if self.spec.x509.is_none() && self.spec.jwt.is_none() {
            return Err(Error::bad_parameter(
                "at least one supported profile is required",
            ));
        }
        if self
            .spec
            .x509
            .as_ref()
            .is_some_and(|p| !(1..=900).contains(&p.max_ttl))
        {
            return Err(Error::bad_parameter("X.509 TTL must be 1..=900 seconds"));
        }
        if let Some(p) = &self.spec.jwt {
            if !(1..=300).contains(&p.max_ttl)
                || p.audiences.is_empty()
                || p.audiences.iter().any(|s| !literal(s))
                || p.audiences.iter().collect::<BTreeSet<_>>().len() != p.audiences.len()
            {
                return Err(Error::bad_parameter("invalid JWT profile"));
            }
        }
        Ok(())
    }
}

pub(super) fn literal_issue_rule(rule: &Rule) -> bool {
    rule.resources.as_slice() == [ResourceKind::WorkloadIdentity]
        && rule.actions.contains(&Action::Issue)
        && !rule.labels.0.is_empty()
        && literal_labels(&rule.labels.0)
}
/// Explicit issuance query. No caller-controlled ID or profile can bypass this selection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase", deny_unknown_fields)]
pub enum IssuanceQuery {
    #[serde(rename = "name")]
    Named(String),
    Labels(Labels),
}

/// Select and authorize workload identities using one verified delegated role and recipient.
pub fn authorize_and_select<'a>(
    definitions: &'a [WorkloadIdentityDefinition],
    roles: &std::collections::BTreeMap<String, Role>,
    identity: &Identity,
    delegated_role: &str,
    query: &IssuanceQuery,
    recipient: &WorkloadRecipient,
) -> Result<Vec<&'a WorkloadIdentityDefinition>> {
    let hidden = || Error::access_denied("workload identity not available");
    let role = roles.get(delegated_role).ok_or_else(hidden)?;
    if !identity.roles.iter().any(|n| n == delegated_role)
        || identity.roles.iter().any(|n| {
            roles
                .get(n)
                .is_none_or(|r| r.require_mfa && !identity.mfa_verified)
        })
    {
        return Err(hidden());
    }
    let actions: &[Action] = match query {
        IssuanceQuery::Named(_) => &[Action::Read, Action::Issue],
        IssuanceQuery::Labels(labels) if !labels.is_empty() && literal_labels(labels) => {
            &[Action::Read, Action::List, Action::Issue]
        }
        IssuanceQuery::Labels(_) => {
            return Err(Error::bad_parameter(
                "selector must have nonempty literal labels",
            ))
        }
    };
    let mut eligible = Vec::new();
    for d in definitions {
        if d.spec.recipient.unix_uid == 0 || &d.spec.recipient != recipient {
            continue;
        }
        let labels = &d.metadata.labels;
        let selected = match query {
            IssuanceQuery::Named(name) => &d.metadata.name == name,
            IssuanceQuery::Labels(selector) => {
                selector.iter().all(|(k, v)| labels.get(k) == Some(v))
            }
        };
        if !selected {
            continue;
        }
        let allowed = actions.iter().all(|action| {
            let matches = |r: &Rule| {
                super::rule_matches(
                    r,
                    ResourceKind::WorkloadIdentity,
                    *action,
                    labels,
                    &identity.traits,
                )
            };
            !identity
                .roles
                .iter()
                .filter_map(|n| roles.get(n))
                .any(|r| r.deny.iter().chain(&r.delegated_step_up).any(matches))
                && role
                    .allow
                    .iter()
                    .any(|r| (*action != Action::Issue || literal_issue_rule(r)) && matches(r))
        });
        if allowed {
            if eligible.len() == 16 {
                return Err(Error::bad_parameter(
                    "workload selection exceeds 16 identities",
                ));
            }
            eligible.push(d);
        }
    }
    if eligible.is_empty() || (matches!(query, IssuanceQuery::Named(_)) && eligible.len() != 1) {
        return Err(hidden());
    }
    Ok(eligible)
}
#[cfg(test)]
mod tests {
    use super::*;

    fn definition(name: &str) -> WorkloadIdentityDefinition {
        WorkloadIdentityDefinition {
            kind: "workload_identity".into(),
            version: "v1".into(),
            metadata: WorkloadMetadata {
                name: name.into(),
                labels: [("team".into(), "payments".into())].into_iter().collect(),
            },
            spec: WorkloadSpec {
                spiffe_id: format!("spiffe://prod.example.org/apps/{name}"),
                recipient: WorkloadRecipient {
                    kubernetes: KubernetesRecipient {
                        issuer_profile: "prod-k8s".into(),
                        namespace: "payments".into(),
                        service_account: "api".into(),
                    },
                    unix_uid: 10001,
                },
                x509: Some(X509Profile { max_ttl: 900 }),
                jwt: Some(JwtProfile {
                    max_ttl: 300,
                    audiences: vec!["ledger".into()],
                }),
            },
        }
    }

    #[test]
    fn validates_local_identity_and_duration_wire_format() {
        assert!(validate_trust_domain("prod.example.org").is_ok());
        assert!(validate_trust_domain("https://prod.example.org").is_err());
        assert!(definition("payments").validate("prod.example.org").is_ok());
        let mut d = definition("payments");
        for id in [
            "spiffe://foreign.example/pay",
            "spiffe://prod.example.org/",
            "spiffe://prod.example.org/a/../b",
            "spiffe://prod.example.org/a%2fb",
            "spiffe://prod.example.org/a?b",
        ] {
            d.spec.spiffe_id = id.into();
            assert!(d.validate("prod.example.org").is_err(), "{id}");
        }
        let json = serde_json::to_value(X509Profile { max_ttl: 900 }).ok();
        assert_eq!(
            json.as_ref()
                .and_then(|v| v.get("max_ttl"))
                .and_then(|v| v.as_str()),
            Some("15m")
        );
        let parsed: Option<X509Profile> =
            serde_json::from_value(serde_json::json!({"max_ttl":"15m"})).ok();
        assert_eq!(parsed.map(|p| p.max_ttl), Some(900));
    }

    #[test]
    fn workload_profiles_and_recipients_are_fail_closed() -> Result<()> {
        let template = serde_json::to_value(definition("payments"))
            .map_err(|e| Error::internal(e.to_string()))?;
        for (field, invalid) in [
            ("/spec/recipient", serde_json::json!({})),
            ("/spec/recipient/unix_uid", serde_json::json!(0)),
            (
                "/spec/recipient/kubernetes/namespace",
                serde_json::json!("*"),
            ),
            ("/spec/x509/max_ttl", serde_json::json!(901)),
            ("/spec/jwt/max_ttl", serde_json::json!(301)),
            ("/spec/jwt/max_ttl", serde_json::json!("0s")),
            ("/spec/jwt/audiences", serde_json::json!([])),
            ("/spec/jwt/audiences", serde_json::json!(["a", "a"])),
            ("/spec/jwt/audiences", serde_json::json!(["*"])),
            (
                "/spec/jwt",
                serde_json::json!({"max_ttl":1,"algorithm":"none","audiences":["ledger"]}),
            ),
        ] {
            let mut bad = template.clone();
            *bad.pointer_mut(field)
                .ok_or_else(|| Error::internal("invalid fixture pointer"))? = invalid;
            assert!(
                !serde_json::from_value::<WorkloadIdentityDefinition>(bad)
                    .is_ok_and(|d| d.validate("prod.example.org").is_ok()),
                "{field}"
            );
        }
        Ok(())
    }

    #[test]
    fn workload_selection_fences_every_effective_deny_and_recipient() {
        let defs: Vec<_> = (0..18).map(|i| definition(&format!("w{i}"))).collect();
        let peer = &defs[0].spec.recipient;
        let rule = Rule {
            resources: vec![ResourceKind::WorkloadIdentity],
            actions: vec![Action::Read, Action::Issue, Action::List],
            labels: super::super::LabelSelector(defs[0].metadata.labels.clone()),
        };
        let role = Role {
            name: "issuer".into(),
            allow: vec![rule.clone()],
            deny: vec![],
            require_mfa: false,
            session_ttl: None,
            delegated_step_up: vec![],
        };
        let id = Identity {
            roles: vec!["issuer".into(), "other".into()],
            ..Default::default()
        };
        let mut other = role.clone();
        other.name = "other".into();
        other.allow.clear();
        let mut roles = [
            (role.name.clone(), role.clone()),
            (other.name.clone(), other.clone()),
        ]
        .into_iter()
        .collect();
        let select = IssuanceQuery::Labels(defs[0].metadata.labels.clone());
        let named = IssuanceQuery::Named("w0".into());
        for n in [0, 1, 16, 17] {
            let result = authorize_and_select(&defs[..n], &roles, &id, "issuer", &select, peer);
            if n == 1 || n == 16 {
                assert!(result.is_ok_and(|v| v.len() == n));
            } else {
                assert!(result.is_err());
            }
        }
        let mut mixed = defs.clone();
        mixed[0].spec.recipient.unix_uid += 1;
        mixed[1].spec.recipient.kubernetes.service_account = "other".into();
        assert!(
            authorize_and_select(&mixed, &roles, &id, "issuer", &select, peer)
                .is_ok_and(|r| r.len() == 16)
        );
        let absent = authorize_and_select(
            &defs,
            &roles,
            &id,
            "issuer",
            &IssuanceQuery::Named("missing".into()),
            peer,
        )
        .err();
        assert_eq!(
            authorize_and_select(&mixed, &roles, &id, "issuer", &named, peer)
                .err()
                .map(|e| e.to_string()),
            absent.map(|e| e.to_string())
        );
        other.deny.push(rule.clone());
        roles.insert(other.name.clone(), other.clone());
        assert!(authorize_and_select(&defs, &roles, &id, "issuer", &named, peer).is_err());
        other.deny.clear();
        other.allow.push(rule.clone());
        roles.insert(other.name.clone(), other);
        for actions in [
            vec![Action::Read],
            vec![Action::Issue],
            vec![Action::List, Action::Issue],
            vec![Action::Read, Action::Issue],
        ] {
            let mut partial = role.clone();
            partial.allow[0].actions = actions.clone();
            roles.insert("issuer".into(), partial);
            assert!(authorize_and_select(&defs, &roles, &id, "issuer", &select, peer).is_err());
            assert_eq!(
                authorize_and_select(&defs, &roles, &id, "issuer", &named, peer).is_ok(),
                actions.contains(&Action::Read) && actions.contains(&Action::Issue)
            );
        }
        let mut broad = role.clone();
        broad.allow[0].labels.0.clear();
        assert!(broad.validate().is_err());
        roles.insert("issuer".into(), broad);
        assert!(authorize_and_select(&defs, &roles, &id, "issuer", &named, peer).is_err());
    }
}
