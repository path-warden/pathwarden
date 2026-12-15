//! Strict YAML authoring boundary for SAML connector resources.
use crate::resource::{
    ClaimMapping, LogoutPolicy, SamlBinding, SamlSigningKeySlot, SamlSpec, SecretRef,
    SsoConnectorResource, SsoConnectorSpec,
};
use pw_errs::{Error, Result};
use serde::{de::DeserializeOwned, Deserialize};
use serde_yaml::Value;
use std::io::Read;

/// Read one candidate YAML document. The same entry point accepts native flat v1 resources and
/// the strict Teleport-shaped v2 authoring form; revision fencing and role validation belong to the
/// controller, which has the authoritative database state.
pub fn read_candidate_yaml(reader: impl Read) -> Result<SsoConnectorResource> {
    let mut documents = serde_yaml::Deserializer::from_reader(reader);
    let first = documents
        .next()
        .ok_or_else(|| Error::bad_parameter("empty connector YAML"))?;
    let value: Value = serde_path_to_error::deserialize(first).map_err(|e| {
        Error::bad_parameter(format!("{}: invalid or duplicate YAML field", e.path()))
    })?;
    if documents.next().is_some() {
        return Err(Error::bad_parameter("expected a single connector document"));
    }
    if ["version", "metadata", "spec"]
        .iter()
        .any(|key| value.get(*key).is_some())
    {
        read_v2(decode(value)?)
    } else {
        decode(value)
    }
}

// Type errors can contain the actual scalar (including a pasted credential). Report paths and
// schema keys, not serde's representation of the supplied value.
fn decode<T: DeserializeOwned>(value: Value) -> Result<T> {
    serde_path_to_error::deserialize(value).map_err(|e| {
        let detail = e.inner().to_string();
        let reason = ["missing field `", "unknown field `"]
            .into_iter()
            .find_map(|prefix| {
                let key = detail.strip_prefix(prefix)?.split('`').next()?;
                (key.len() <= 64 && key.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'))
                    .then(|| format!("{prefix}{key}`"))
            })
            .unwrap_or_else(|| "invalid value or unsupported field".to_owned());
        Error::bad_parameter(format!("{}: {reason}", e.path()))
    })
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    kind: String,
    version: String,
    metadata: Metadata,
    spec: Spec,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Metadata {
    name: String,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Spec {
    #[serde(default)]
    entity_descriptor: Option<String>,
    #[serde(default)]
    entity_descriptor_url: Option<String>,
    issuer: String,
    service_provider_issuer: String,
    audience: String,
    acs: String,
    binding: Option<SamlBinding>,
    attributes_to_roles: Vec<RoleRule>,
    pathwarden: Pathwarden,
    #[serde(default)]
    allow_idp_initiated: bool,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RoleRule {
    name: String,
    value: String,
    roles: Vec<String>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pathwarden {
    signing_certificates: Vec<SecretRef>,
    signing_key: Option<SecretRef>,
    signing_certificate: Option<SecretRef>,
    signing_key_next: Option<SecretRef>,
    signing_certificate_next: Option<SecretRef>,
    #[serde(default)]
    signing_key_slot: SamlSigningKeySlot,
    decryption_key: Option<SecretRef>,
    #[serde(default)]
    sign_requests: bool,
    require_signed_assertions: Option<bool>,
    username_attribute: Option<String>,
    #[serde(default)]
    use_email_name_id: bool,
    stable_subject_attribute: String,
    #[serde(default)]
    verified_email_attribute: Option<String>,
    #[serde(default)]
    allow_verified_email: bool,
    #[serde(default)]
    trait_allowlist: Vec<String>,
    #[serde(default)]
    request_binding: SamlBinding,
    #[serde(default)]
    required_authn_context: Vec<String>,
    #[serde(default)]
    logout_policy: LogoutPolicy,
}

fn read_v2(doc: Document) -> Result<SsoConnectorResource> {
    if doc.kind != "saml" || doc.version != "v2" {
        return Err(Error::bad_parameter("expected kind: saml and version: v2"));
    }
    let name = doc.metadata.name;
    if name.is_empty()
        || name.len() > 128
        || matches!(name.as_str(), "." | "..")
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(Error::bad_parameter(
            "metadata.name: invalid connector name",
        ));
    }
    let s = doc.spec;
    let p = s.pathwarden;
    if s.allow_idp_initiated {
        return Err(Error::bad_parameter(format!(
            "spec.allow_idp_initiated: unsolicited assertions are not supported; bookmark /web/sso/{name}/login"
        )));
    }
    if s.entity_descriptor.is_some() == s.entity_descriptor_url.is_some() {
        return Err(Error::bad_parameter(
            "spec: choose exactly one of entity_descriptor or entity_descriptor_url",
        ));
    }
    if s.entity_descriptor
        .as_deref()
        .is_some_and(|xml| xml.trim().is_empty() || xml.contains("PRIVATE KEY"))
    {
        return Err(Error::bad_parameter(
            "spec.entity_descriptor: expected public signed IdP metadata",
        ));
    }
    if p.signing_certificates.is_empty() {
        return Err(Error::bad_parameter(
            "spec.pathwarden.signing_certificates: at least one independent pin is required",
        ));
    }
    for pin in &p.signing_certificates {
        pin.validate_env().map_err(|_| {
            Error::bad_parameter("spec.pathwarden.signing_certificates: expected env: references")
        })?;
    }
    for (field, reference) in [
        ("signing_key", &p.signing_key),
        ("signing_certificate", &p.signing_certificate),
        ("signing_key_next", &p.signing_key_next),
        ("signing_certificate_next", &p.signing_certificate_next),
        ("decryption_key", &p.decryption_key),
    ] {
        if reference
            .as_ref()
            .is_some_and(|r| r.validate_env().is_err())
        {
            return Err(Error::bad_parameter(format!(
                "spec.pathwarden.{field}: expected an env: reference"
            )));
        }
    }
    if p.stable_subject_attribute.trim().is_empty() {
        return Err(Error::bad_parameter(
            "spec.pathwarden.stable_subject_attribute: expected immutable subject attribute",
        ));
    }
    if p.username_attribute.is_some() == p.use_email_name_id
        || p.username_attribute
            .as_deref()
            .is_some_and(|v| v.trim().is_empty())
    {
        return Err(Error::bad_parameter(
            "spec.pathwarden: choose a username_attribute or use_email_name_id, not both",
        ));
    }
    if p.require_signed_assertions == Some(false) {
        return Err(Error::bad_parameter(
            "spec.pathwarden.require_signed_assertions: v2 requires signed assertions",
        ));
    }
    if s.binding == Some(SamlBinding::HttpRedirect)
        || p.request_binding != SamlBinding::HttpRedirect
    {
        return Err(Error::bad_parameter("staged SAML requires spec.binding: http_post and spec.pathwarden.request_binding: http_redirect"));
    }
    let expected = format!("/web/sso/{name}/callback");
    let acs = reqwest::Url::parse(&s.acs)
        .map_err(|_| Error::bad_parameter("spec.acs: invalid absolute HTTPS callback"))?;
    if acs.scheme() != "https"
        || !acs.username().is_empty()
        || acs.password().is_some()
        || acs.path() != expected
        || !s.acs.ends_with(&expected)
        || acs.query().is_some()
        || acs.fragment().is_some()
    {
        return Err(Error::bad_parameter(format!(
            "spec.acs: use the exact destination HTTPS callback {expected}"
        )));
    }
    let mut mappings = Vec::with_capacity(s.attributes_to_roles.len());
    for (i, row) in s.attributes_to_roles.into_iter().enumerate() {
        for (field, valid) in [
            ("name", literal(&row.name)),
            ("value", literal(&row.value)),
            (
                "roles",
                !row.roles.is_empty() && row.roles.iter().all(|role| literal(role)),
            ),
        ] {
            if !valid {
                return Err(Error::bad_parameter(format!("spec.attributes_to_roles[{i}].{field}: only nonempty literal strings are supported")));
            }
        }
        mappings.push(ClaimMapping {
            claim: row.name,
            value: row.value,
            roles: row.roles,
        });
    }
    Ok(SsoConnectorResource {
        schema_version: 1,
        name,
        revision: 0,
        enabled: true,
        credential_ttl_secs: None,
        cap_by_evidence_expiry: true,
        logout_policy: p.logout_policy,
        login_rules: None,
        spec: SsoConnectorSpec::Saml(SamlSpec {
            issuer: s.issuer,
            service_provider_issuer: Some(s.service_provider_issuer),
            audience: s.audience,
            assertion_consumer_url: s.acs,
            metadata_xml: s.entity_descriptor,
            metadata_url: s.entity_descriptor_url.unwrap_or_default(),
            signing_certificates: p.signing_certificates,
            signing_key: p.signing_key,
            signing_certificate: p.signing_certificate,
            signing_key_next: p.signing_key_next,
            signing_certificate_next: p.signing_certificate_next,
            signing_key_slot: p.signing_key_slot,
            decryption_key: p.decryption_key,
            sign_requests: p.sign_requests,
            require_signed_assertions: true,
            binding: SamlBinding::HttpPost,
            request_binding: SamlBinding::HttpRedirect,
            username_attribute: p.username_attribute,
            use_email_name_id: p.use_email_name_id,
            stable_subject_attribute: Some(p.stable_subject_attribute),
            trusted_username_attribute: None,
            verified_email_attribute: p.verified_email_attribute,
            allow_verified_email: p.allow_verified_email,
            trait_allowlist: p.trait_allowlist,
            mappings,
            required_authn_context: p.required_authn_context,
            authn_context_comparison: Default::default(),
            directory: None,
            allow_metadata_other_canonicalization: false,
            test_mode: false,
        }),
    })
}

fn literal(value: &str) -> bool {
    // URI-named claims and group names may contain ':' and '/'. Delimited regexes are not literals.
    !(value.trim().is_empty()
        || (value.starts_with('/') && value.ends_with('/'))
        || value
            .chars()
            .any(|c| c.is_control() || "*?+{}`$[]^|()<>\\".contains(c)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resource::SsoConnectorSpec;
    use std::io::Cursor;

    fn fixture() -> String {
        r#"kind: saml
version: v2
metadata:
  name: okta
spec:
  entity_descriptor_url: https://idp.example.test/metadata
  issuer: https://idp.example.test
  service_provider_issuer: https://sp.example.test/entity
  audience: https://sp.example.test/audience
  acs: https://sp.example.test/web/sso/okta/callback
  binding: http_post
  pathwarden:
    signing_certificates: [env:SAML_METADATA_PIN]
    signing_key: env:SAML_SIGNING_KEY
    signing_certificate: env:SAML_SIGNING_CERT
    signing_key_next: env:SAML_SIGNING_KEY_NEXT
    signing_certificate_next: env:SAML_SIGNING_CERT_NEXT
    decryption_key: env:SAML_DECRYPTION_KEY
    sign_requests: true
    username_attribute: uid
    stable_subject_attribute: immutable_id
    request_binding: http_redirect
  attributes_to_roles:
    - name: groups
      value: admins
      roles: [admin]
"#
        .to_string()
    }

    fn parse(text: String) -> Result<SsoConnectorResource> {
        read_candidate_yaml(Cursor::new(text))
    }

    #[test]
    fn normalizes_v2_saml_and_secret_pins() -> Result<()> {
        let resource = parse(fixture())?;
        assert_eq!(resource.schema_version, 1);
        assert_eq!(resource.revision, 0);
        assert_eq!(resource.name, "okta");
        let SsoConnectorSpec::Saml(spec) = resource.spec else {
            return Err(Error::internal("normalized resource is not SAML"));
        };
        assert_eq!(
            spec.service_provider_issuer.as_deref(),
            Some("https://sp.example.test/entity")
        );
        assert_eq!(spec.binding, SamlBinding::HttpPost);
        assert_eq!(spec.request_binding, SamlBinding::HttpRedirect);
        assert_eq!(
            spec.signing_certificates[0].expose_ref(),
            "env:SAML_METADATA_PIN"
        );
        assert!(spec.sign_requests);
        assert!(spec.require_signed_assertions);
        assert_eq!(
            spec.stable_subject_attribute.as_deref(),
            Some("immutable_id")
        );
        assert!(spec.username_attribute.is_some());
        Ok(())
    }

    #[test]
    fn accepts_legacy_flat_native_yaml() -> Result<()> {
        let flat = fixture();
        let mut original = parse(flat)?;
        let SsoConnectorSpec::Saml(spec) = &mut original.spec else {
            return Err(Error::internal("fixture requires SAML"));
        };
        spec.service_provider_issuer = None;
        let encoded =
            serde_yaml::to_string(&original).map_err(|_| Error::internal("encode fixture"))?;
        assert_eq!(parse(encoded)?, original);
        Ok(())
    }

    #[test]
    fn rejects_unknown_mixed_and_wrong_version_fields() {
        assert!(parse(fixture().replace("  issuer:", "  unexpected: nope\n  issuer:")).is_err());
        assert!(parse(fixture().replace("kind: saml", "schema_version: 1\nkind: saml")).is_err());
        assert!(parse(fixture().replace("version: v2", "version: v1")).is_err());
    }

    #[test]
    fn rejects_duplicate_and_multiple_documents() {
        assert!(parse(fixture().replace(
            "  issuer:",
            "  issuer: https://other.example.test\n  issuer:"
        ))
        .is_err());
        assert!(parse(format!("{}\n---\n{}", fixture(), fixture())).is_err());
    }

    #[test]
    fn rejects_invalid_subject_username_assertion_and_acs() {
        assert!(parse(fixture().replace(
            "stable_subject_attribute: immutable_id",
            "stable_subject_attribute: ''"
        ))
        .is_err());
        assert!(parse(fixture().replace(
            "    sign_requests: true",
            "    require_signed_assertions: false\n    sign_requests: true"
        ))
        .is_err());
        assert!(parse(fixture().replace(
            "  entity_descriptor_url:",
            "  entity_descriptor: '<EntityDescriptor/>'\n  entity_descriptor_url:"
        ))
        .is_err());
        assert!(parse(fixture().replace("    username_attribute: uid\n", "")).is_err());
        assert!(parse(fixture().replace(
            "    request_binding: http_redirect",
            "    request_binding: http_post"
        ))
        .is_err());
        assert!(parse(fixture().replace(
            "    signing_certificates: [env:SAML_METADATA_PIN]",
            "    signing_certificates: [inline-cert]"
        ))
        .is_err());
        assert!(parse(fixture().replace(
            "  acs: https://sp.example.test/web/sso/okta/callback",
            "  acs: https://sp.example.test/wrong"
        ))
        .is_err());
    }

    #[test]
    fn rejects_role_expressions_and_idp_initiated_login() {
        assert!(parse(fixture().replace("value: admins", "value: 'admins*'")).is_err());
        assert!(
            parse(fixture().replace("roles: [admin]", "roles: ['{{external.groups}}']")).is_err()
        );
        assert!(parse(fixture().replace(
            "  attributes_to_roles:",
            "  allow_idp_initiated: true\n  attributes_to_roles:"
        ))
        .is_err());
    }
}
