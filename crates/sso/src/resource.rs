use pw_errs::{Error, Result};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub const SSO_CONNECTOR_SCHEMA_VERSION: u32 = 1;

/// Versioned input shape only: never reads an enrolled resource or resolves a secret.
pub fn connector_schema() -> serde_json::Value {
    let mut schema = schemars::schema_for!(SsoConnectorResource).to_value();
    // Protocol fields are flattened beside the envelope; close the composed
    // object after oneOf rather than rejecting legal fields in each branch.
    schema["unevaluatedProperties"] = false.into();
    schema
}

#[derive(schemars::JsonSchema)]
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SecretRef(#[schemars(regex(pattern = r"^env:[A-Za-z_][A-Za-z0-9_]*$"))] String);

impl SecretRef {
    pub fn new(reference: impl Into<String>) -> Result<Self> {
        let reference = reference.into();
        if reference.trim().is_empty() {
            return Err(Error::bad_parameter("connector secret reference is empty"));
        }
        Ok(Self(reference))
    }

    /// Network-facing enrollment and static configuration accept references, not inline secrets.
    pub fn validate_env(&self) -> Result<()> {
        let valid = self.0.strip_prefix("env:").is_some_and(|name| {
            let mut bytes = name.bytes();
            bytes.next().is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
                && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
        });
        if !valid {
            return Err(Error::bad_parameter("typed connector secrets must use explicit env: references"));
        }
        Ok(())
    }

    pub fn expose_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretRef {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SecretRef(\"***\")")
    }
}

#[derive(schemars::JsonSchema)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SsoConnectorResource {
    #[schemars(range(min = 1, max = 1))]
    pub schema_version: u32,
    #[schemars(length(min = 1, max = 128), regex(pattern = r"^[A-Za-z0-9_.-]+$"))]
    pub name: String,
    pub revision: u64,
    #[serde(default = "enabled_by_default")]
    pub enabled: bool,
    /// Explicitly reviewed maximum credential lifetime. `None` preserves the
    /// legacy transaction-bound deadline and never lengthens existing policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_ttl_secs: Option<u64>,
    /// Whether verified protocol evidence expiry also caps local credentials.
    #[serde(default = "enabled_by_default")]
    pub cap_by_evidence_expiry: bool,
    #[serde(default)]
    pub logout_policy: LogoutPolicy,
    /// Optional ordered login-rule policy. `None` preserves legacy mapping.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_rules: Option<crate::MappingPolicy>,
    #[serde(flatten)]
    pub spec: SsoConnectorSpec,
}

fn enabled_by_default() -> bool {
    true
}

#[derive(schemars::JsonSchema)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogoutPolicy {
    #[default]
    LocalOnly,
    OidcRpInitiated,
    SamlSingleLogout,
}

#[derive(schemars::JsonSchema)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SsoConnectorSpec {
    Oidc(OidcSpec),
    OktaOidc(OktaOidcSpec),
    Github(GithubSpec),
    Saml(SamlSpec),
}

#[derive(schemars::JsonSchema)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimMapping {
    pub claim: String,
    pub value: String,
    pub roles: Vec<String>,
}

#[derive(schemars::JsonSchema)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExplicitOidcEndpoints {
    pub authorization: String,
    pub token: String,
    pub jwks: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub userinfo: Option<String>,
}


#[derive(schemars::JsonSchema)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcRequestObjectSpec {
    pub signing_secret: SecretRef,
    pub key_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_key_id: Option<String>,
    #[serde(default)]
    pub use_next: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_secret_next: Option<SecretRef>,
    #[serde(default = "default_request_object_algorithm")]
    pub algorithm: String,
}

#[derive(schemars::JsonSchema)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcUserInfoSpec {
    pub endpoint: String,
    #[serde(default)]
    pub mapped_claims: Vec<String>,
}

#[derive(schemars::JsonSchema)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcMfaSpec {
    pub client_id: String,
    pub client_secret: SecretRef,
    #[serde(default)]
    pub client_authentication: OidcClientAuthentication,
    #[serde(default)]
    pub required_acr: Vec<String>,
}

#[derive(schemars::JsonSchema)]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OidcClientAuthentication {
    #[default]
    ClientSecretPost,
    ClientSecretBasic,
}

#[derive(schemars::JsonSchema)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcSpec {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: SecretRef,
    /// None prefers legacy POST, or Basic when it is the only advertised supported method.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_endpoint_auth_method: Option<OidcClientAuthentication>,
    pub redirect_uri: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directory: Option<crate::directory::DirectorySpec>,
    #[serde(default = "default_scopes")]
    pub scopes: Vec<String>,
    #[serde(default = "default_username_claim")]
    pub username_claim: String,
    #[serde(default = "default_groups_claim")]
    pub groups_claim: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trait_allowlist: Vec<String>,
    #[serde(default = "default_subject_claim", skip_serializing_if = "is_default_subject_claim")]
    pub stable_subject_claim: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_email_claim: Option<String>,
    #[serde(default)]
    pub mappings: Vec<ClaimMapping>,
    #[serde(default)]
    pub endpoints: Option<ExplicitOidcEndpoints>,
    #[serde(default)]
    pub allowed_signing_algorithms: Vec<String>,
    #[serde(default)]
    pub required_acr: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub callback_uris: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cli_return_uris: Vec<String>,
    /// Exact registered browser destinations for RP-initiated logout.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub post_logout_redirect_uris: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_age_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_object: Option<OidcRequestObjectSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub userinfo: Option<OidcUserInfoSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mfa: Option<OidcMfaSpec>,
    #[serde(default)]
    pub test_mode: bool,
}

#[derive(schemars::JsonSchema)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OktaOidcSpec {
    #[serde(flatten)]
    pub oidc: OidcSpec,
    #[serde(default = "default_groups_claim")]
    pub group_claim: String,
    pub client_authentication: OidcClientAuthentication,
}

#[derive(schemars::JsonSchema)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GithubSpec {
    pub client_id: String,
    pub client_secret: SecretRef,
    pub redirect_uri: String,
    #[serde(default = "default_github_server", skip_serializing_if = "is_default_github_server")]
    pub server: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trait_allowlist: Vec<String>,
    #[serde(default)]
    pub organization_roles: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub team_roles: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub required_acr: Vec<String>,
    #[serde(default)]
    pub test_mode: bool,
}

#[derive(schemars::JsonSchema)]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SamlBinding {
    HttpPost,
    #[default]
    HttpRedirect,
}

#[derive(schemars::JsonSchema)]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SamlAuthnContextComparison {
    #[default]
    Exact,
    Minimum,
    Maximum,
    Better,
}


#[derive(schemars::JsonSchema)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SamlSigningKeySlot {
    #[default]
    Current,
    Next,
}

#[derive(schemars::JsonSchema)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SamlSpec {
    #[serde(default)]
    pub metadata_url: String,
    /// Inline descriptor authenticated by an explicit metadata certificate pin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_xml: Option<String>,
    /// Permit inclusive metadata canonicalization for vetted legacy IdPs.
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_metadata_other_canonicalization: bool,
    pub issuer: String,
    /// Service-provider entity ID used in protocol messages and metadata.
    ///
    /// Legacy resources omitted this field and used `audience` for both the
    /// local SP identity and the assertion audience.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_provider_issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directory: Option<crate::directory::DirectorySpec>,
    pub audience: String,
    pub assertion_consumer_url: String,
    pub signing_certificates: Vec<SecretRef>,
    /// Optional private key used to sign outbound AuthnRequests.
    #[serde(default)]
    pub signing_key: Option<SecretRef>,
    /// Certificate corresponding to `signing_key`, advertised in SP metadata.
    #[serde(default)]
    pub signing_certificate: Option<SecretRef>,
    /// Next signing pair staged for rollover.
    #[serde(default)]
    pub signing_key_next: Option<SecretRef>,
    #[serde(default)]
    pub signing_certificate_next: Option<SecretRef>,
    #[serde(default)]
    pub signing_key_slot: SamlSigningKeySlot,
    #[serde(default)]
    pub decryption_key: Option<SecretRef>,
    /// Request signatures from the SP when enabled.
    #[serde(default)]
    pub sign_requests: bool,
    /// Require the signature on the assertion consumed by the mapper.
    #[serde(default)]
    pub require_signed_assertions: bool,
    /// Assertion consumer response binding.
    pub binding: SamlBinding,
    /// Outbound AuthnRequest binding; defaults to HTTP-Redirect.
    #[serde(default)]
    pub request_binding: SamlBinding,
    /// Exactly one source: a named assertion attribute or the subject's email-format NameID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username_attribute: Option<String>,
    #[serde(default)]
    pub use_email_name_id: bool,
    /// Explicit stable identifier attribute. NameID is never treated as stable implicitly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stable_subject_attribute: Option<String>,
    /// Attribute permitted as a username label by connector policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trusted_username_attribute: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_email_attribute: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_verified_email: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trait_allowlist: Vec<String>,
    #[serde(default)]
    pub mappings: Vec<ClaimMapping>,
    #[serde(default)]
    pub required_authn_context: Vec<String>,
    #[serde(default)]
    pub authn_context_comparison: SamlAuthnContextComparison,
    #[serde(default)]
    pub test_mode: bool,
}

impl SamlSpec {
    /// Effective local service-provider entity ID.
    ///
    /// Resources written before `service_provider_issuer` was introduced
    /// intentionally retain their historical identity semantics.
    pub fn sp_entity_id(&self) -> &str {
        self.service_provider_issuer
            .as_deref()
            .unwrap_or(&self.audience)
    }
}

fn default_subject_claim() -> String {
    "sub".to_string()
}
fn is_default_subject_claim(value: &str) -> bool {
    value == "sub"
}

fn default_github_server() -> String {
    "github.com".to_string()
}

fn is_default_github_server(value: &str) -> bool {
    value == "github.com"
}
fn default_request_object_algorithm() -> String {
    "RS256".to_string()
}

fn is_false(value: &bool) -> bool {
    !*value
}


pub fn is_protected_trait_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower.starts_with("internal.")
        || matches!(
            lower.as_str(),
            "username"
                | "roles"
                | "issuer"
                | "subject"
                | "stable_subject"
                | "mfa_verified"
                | "connector"
                | "access_token"
                | "id_token"
                | "refresh_token"
                | "client_secret"
                | "authorization"
                | "password"
                | "assertion"
                | "samlresponse"
        )
}
fn validate_trait_allowlist(keys: &[String]) -> Result<()> {
    if keys.len() > 64 {
        return Err(Error::bad_parameter("trait allowlist exceeds 64 keys"));
    }
    let mut seen = BTreeSet::new();
    for key in keys {
        if key.is_empty()
            || key.len() > 128
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-')
        {
            return Err(Error::bad_parameter("trait allowlist contains an invalid key"));
        }
        if is_protected_trait_key(key) || !seen.insert(key) {
            return Err(Error::bad_parameter(
                "trait allowlist contains a protected or duplicate key",
            ));
        }
    }
    Ok(())
}
fn default_scopes() -> Vec<String> {
    ["openid", "email", "profile", "groups"]
        .into_iter()
        .map(str::to_string)
        .collect()
}

fn default_username_claim() -> String {
    "sub".to_string()
}

fn default_groups_claim() -> String {
    "groups".to_string()
}

impl SsoConnectorResource {
    pub fn validate(&self, existing_roles: &BTreeSet<String>) -> Result<()> {
        if self.schema_version != SSO_CONNECTOR_SCHEMA_VERSION {
            return Err(Error::bad_parameter(format!(
                "connector '{}' has unsupported schema version {}",
                self.name, self.schema_version
            )));
        }
        if self.credential_ttl_secs == Some(0) {
            return Err(Error::bad_parameter(
                "connector credential_ttl_secs must be greater than zero",
            ));
        }
        if !self.cap_by_evidence_expiry && self.credential_ttl_secs.is_none() {
            return Err(Error::bad_parameter(
                "disabling evidence expiry requires credential_ttl_secs",
            ));
        }
        validate_name(&self.name)?;
        match (self.logout_policy, &self.spec) {
            (LogoutPolicy::OidcRpInitiated, SsoConnectorSpec::Oidc(_) | SsoConnectorSpec::OktaOidc(_))
            | (LogoutPolicy::LocalOnly, _) => {}
            (LogoutPolicy::SamlSingleLogout, SsoConnectorSpec::Saml(s)) => {
                if !s.sign_requests || !s.require_signed_assertions || !s.assertion_consumer_url.ends_with("/callback") {
                    return Err(Error::bad_parameter("SAML single logout requires signed requests, signed assertions and a registered callback"));
                }
            }
            _ => {
                return Err(Error::bad_parameter(
                    "connector logout policy is incompatible with its provider kind",
                ));
            }
        }
        let result = match &self.spec {
            SsoConnectorSpec::Oidc(spec) => {
                validate_oidc(spec, existing_roles, self.login_rules.is_some())
            }
            SsoConnectorSpec::OktaOidc(spec) => {
                validate_oidc(&spec.oidc, existing_roles, self.login_rules.is_some())?;
                validate_okta_issuer(&spec.oidc.issuer)?;
                require_nonempty("Okta group claim", &spec.group_claim)
            }
            SsoConnectorSpec::Github(spec) => {
                validate_github(spec, existing_roles, self.login_rules.is_some())
            }
            SsoConnectorSpec::Saml(spec) => {
                validate_saml(spec, existing_roles, self.login_rules.is_some())
            }
        };
        match &self.spec {
            SsoConnectorSpec::Oidc(s) => {
                if !s.callback_uris.is_empty() {
                    let path = format!("/web/sso/{}/callback", self.name);
                    for value in &s.callback_uris {
                        let url = Url::parse(value).map_err(|_| Error::bad_parameter("invalid additional OIDC callback"))?;
                        if url.path() != path || url.query().is_some() || url.fragment().is_some() {
                            return Err(Error::bad_parameter("additional OIDC callback must land on this connector"));
                        }
                    }
                }
                if s.cli_return_uris.iter().any(|u| u == &s.redirect_uri || s.callback_uris.contains(u)) {
                    return Err(Error::bad_parameter("CLI return cannot also be a provider callback"));
                }
                if let Some(info) = &s.userinfo {
                    for claim in &info.mapped_claims {
                        if !s.trait_allowlist.contains(claim) && !s.mappings.iter().any(|m| &m.claim == claim)
                            && !self.login_rules.as_ref().is_some_and(|p| p.rules.iter().any(|r| &r.claim == claim) || p.transforms.iter().any(|t| &t.claim == claim)) {
                            return Err(Error::bad_parameter("UserInfo claim is not used by this connector"));
                        }
                    }
                }
                if let Some(directory) = &s.directory {
                    use crate::directory::DirectoryProvider;
                    directory.validate(&s.issuer, false)?;
                    if s.endpoints.is_some() || s.test_mode {
                        return Err(Error::bad_parameter("directory OIDC requires discovery from its registered HTTPS issuer"));
                    }
                    let valid_subject = match &directory.provider {
                        DirectoryProvider::Entra(e) => e.client_id != s.client_id
                            && matches!(s.stable_subject_claim.as_str(), "sub" | "oid"),
                        DirectoryProvider::Workspace(_) => s.stable_subject_claim == "sub",
                    };
                    if !valid_subject || directory.credential() == &s.client_secret {
                        return Err(Error::bad_parameter("directory OIDC requires an immutable subject and separate login registration"));
                    }
                }
            }
            SsoConnectorSpec::OktaOidc(s) if s.oidc.directory.is_some() || s.oidc.userinfo.is_some() || s.oidc.mfa.is_some() || s.oidc.request_object.is_some() || s.oidc.token_endpoint_auth_method.is_some() || !s.oidc.callback_uris.is_empty() || !s.oidc.cli_return_uris.is_empty() => {
                return Err(Error::bad_parameter("generic OIDC registrations are not managed Okta enrollment options"));
            }
            SsoConnectorSpec::Saml(s) => {
                if let Some(directory) = &s.directory {
                    directory.validate(&s.issuer, true)?;
                    if s.test_mode || !s.require_signed_assertions
                        || !matches!(s.stable_subject_attribute.as_deref(), Some("oid" | "http://schemas.microsoft.com/identity/claims/objectidentifier"))
                        || s.signing_certificates.iter().chain(&s.signing_key)
                            .chain(&s.signing_certificate).chain(&s.signing_key_next)
                            .chain(&s.signing_certificate_next).chain(&s.decryption_key)
                            .any(|reference| reference == directory.credential()) {
                        return Err(Error::bad_parameter("SAML directory requires signed assertions, an immutable object ID and a separate credential"));
                    }
                }
            }
            _ => {}
        }
        result?;
        if let Some(policy) = &self.login_rules {
            validate_login_rules(policy, existing_roles)?;
            let allowlist = match &self.spec {
                SsoConnectorSpec::Oidc(s) => &s.trait_allowlist,
                SsoConnectorSpec::OktaOidc(s) => &s.oidc.trait_allowlist,
                SsoConnectorSpec::Github(s) => &s.trait_allowlist,
                SsoConnectorSpec::Saml(s) => &s.trait_allowlist,
            };
            if policy
                .transforms
                .iter()
                .any(|t| !t.drop && !allowlist.contains(&t.claim))
            {
                return Err(Error::bad_parameter(
                    "released login-rule traits require an explicit connector allowlist entry",
                ));
            }
        }
        Ok(())
    }

    pub fn encode_for_storage(&self, existing_roles: &BTreeSet<String>) -> Result<Vec<u8>> {
        self.validate(existing_roles)?;
        serde_json::to_vec(self)
            .map_err(|_| Error::internal("serialize validated SSO connector resource"))
    }

    pub fn decode_from_storage(value: &[u8], existing_roles: &BTreeSet<String>) -> Result<Self> {
        let resource: Self = serde_json::from_slice(value)
            .map_err(|_| Error::bad_parameter("invalid SSO connector resource serialization"))?;
        resource.validate(existing_roles)?;
        Ok(resource)
    }

    pub fn summary(&self) -> SsoConnectorSummary {
        let (kind, issuer, mapping_count) = match &self.spec {
            SsoConnectorSpec::Oidc(spec) => (
                SsoConnectorKind::Oidc,
                Some(spec.issuer.clone()),
                spec.mappings.len(),
            ),
            SsoConnectorSpec::OktaOidc(spec) => (
                SsoConnectorKind::OktaOidc,
                Some(spec.oidc.issuer.clone()),
                spec.oidc.mappings.len(),
            ),
            SsoConnectorSpec::Github(spec) => (
                SsoConnectorKind::Github,
                Some("https://github.com".to_string()),
                spec.organization_roles.len() + spec.team_roles.len(),
            ),
            SsoConnectorSpec::Saml(spec) => (
                SsoConnectorKind::Saml,
                Some(spec.issuer.clone()),
                spec.mappings.len(),
            ),
        };
        SsoConnectorSummary {
            schema_version: self.schema_version,
            name: self.name.clone(),
            revision: self.revision,
            enabled: self.enabled,
            credential_ttl_secs: self.credential_ttl_secs,
            cap_by_evidence_expiry: self.cap_by_evidence_expiry,
            kind,
            issuer,
            mapping_count,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SsoConnectorKind {
    Oidc,
    OktaOidc,
    Github,
    Saml,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SsoConnectorSummary {
    pub schema_version: u32,
    pub name: String,
    pub revision: u64,
    pub enabled: bool,
    pub credential_ttl_secs: Option<u64>,
    #[serde(default = "enabled_by_default")]
    pub cap_by_evidence_expiry: bool,
    pub kind: SsoConnectorKind,
    pub issuer: Option<String>,
    pub mapping_count: usize,
}

pub fn validate_resources(
    resources: &[SsoConnectorResource],
    existing_roles: &BTreeSet<String>,
) -> Result<()> {
    let mut names = BTreeSet::new();
    for resource in resources {
        resource.validate(existing_roles)?;
        if !names.insert(resource.name.as_str()) {
            return Err(Error::bad_parameter(format!(
                "duplicate SSO connector name '{}'",
                resource.name
            )));
        }
    }
    Ok(())
}

fn validate_name(name: &str) -> Result<()> {
    if name.is_empty()
        || matches!(name, "." | ".." | "local")
        || name.len() > 128
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(Error::bad_parameter(
            "connector name must contain 1-128 ASCII letters, digits, '.', '_' or '-'",
        ));
    }
    Ok(())
}

fn validate_oidc(
    spec: &OidcSpec,
    existing_roles: &BTreeSet<String>,
    explicit_rules: bool,
) -> Result<()> {
    require_nonempty("OIDC client ID", &spec.client_id)?;
    require_nonempty("OIDC username claim", &spec.username_claim)?;
    require_nonempty("OIDC groups claim", &spec.groups_claim)?;
    require_nonempty("OIDC stable subject claim", &spec.stable_subject_claim)?;
    if spec.stable_subject_claim == spec.username_claim
        && spec.stable_subject_claim != "sub"
    {
        return Err(Error::bad_parameter(
            "OIDC stable subject must not use the mutable username claim",
        ));
    }
    if let Some(claim) = &spec.verified_email_claim {
        require_nonempty("OIDC verified email claim", claim)?;
        if claim == &spec.stable_subject_claim {
            return Err(Error::bad_parameter(
                "OIDC verified email claim must differ from stable subject",
            ));
        }
    }
    validate_trait_allowlist(&spec.trait_allowlist)?;
    validate_endpoint("OIDC issuer", &spec.issuer, spec.test_mode, false)?;
    validate_redirect(&spec.redirect_uri, spec.test_mode)?;
    if spec.scopes.is_empty() || !spec.scopes.iter().any(|scope| scope == "openid") {
        return Err(Error::bad_parameter("OIDC scopes must include 'openid'"));
    }
    if let Some(endpoints) = &spec.endpoints {
        validate_endpoint(
            "OIDC authorization endpoint",
            &endpoints.authorization,
            spec.test_mode,
            false,
        )?;
        validate_endpoint(
            "OIDC token endpoint",
            &endpoints.token,
            spec.test_mode,
            false,
        )?;
        validate_endpoint("OIDC JWKS endpoint", &endpoints.jwks, spec.test_mode, false)?;
        if let Some(userinfo) = &endpoints.userinfo {
            validate_endpoint("OIDC UserInfo endpoint", userinfo, spec.test_mode, false)?;
        }
    }
    if let Some(prompt) = &spec.prompt {
        if !matches!(prompt.as_str(), "none" | "login" | "consent" | "select_account") {
            return Err(Error::bad_parameter("unsupported OIDC prompt"));
        }
    }
    for callback in spec.callback_uris.iter().chain(spec.cli_return_uris.iter()).chain(spec.post_logout_redirect_uris.iter()) {
        validate_redirect(callback, spec.test_mode)?;
    }
    if let Some(request_object) = &spec.request_object {
        if request_object.algorithm != "RS256" && request_object.algorithm != "ES256" {
            return Err(Error::bad_parameter("unsupported OIDC request object algorithm"));
        }
        request_object.signing_secret.validate_env()?;
        let valid_kid = |kid: &str| !kid.is_empty() && kid.len() <= 128 && kid.bytes().all(|b| b.is_ascii_graphic());
        if !valid_kid(&request_object.key_id)
            || request_object.signing_secret_next.is_some() != request_object.next_key_id.is_some()
            || (request_object.use_next && request_object.next_key_id.is_none())
            || request_object.next_key_id.as_ref().is_some_and(|kid| !valid_kid(kid) || kid == &request_object.key_id)
            || request_object.signing_secret_next.as_ref() == Some(&request_object.signing_secret) {
            return Err(Error::bad_parameter("invalid OIDC request-object signing key rotation"));
        }
        if let Some(next) = &request_object.signing_secret_next {
            next.validate_env()?;
        }
    }
    if let Some(userinfo) = &spec.userinfo {
        validate_endpoint("OIDC UserInfo endpoint", &userinfo.endpoint, spec.test_mode, false)?;
        validate_trait_allowlist(&userinfo.mapped_claims)?;
        if userinfo.mapped_claims.is_empty() || userinfo.mapped_claims.iter().any(|claim| {
            matches!(claim.as_str(), "sub" | "uid" | "oid" | "tid" | "iss" | "azp" | "aud" | "exp" | "iat" | "nbf" | "acr" | "amr" | "auth_time" | "nonce" | "email" | "email_verified" | "hd" | "directory_groups" | "hasgroups" | "_claim_names" | "_claim_sources")
            || claim == &spec.username_claim || claim == &spec.stable_subject_claim
            || spec.verified_email_claim.as_ref() == Some(claim)
            || (spec.directory.is_some() && claim == "groups")
        }) {
            return Err(Error::bad_parameter(
                "OIDC UserInfo cannot map identity or assurance claims",
            ));
        }
    }
    if let Some(mfa) = &spec.mfa {
        require_nonempty("OIDC MFA client ID", &mfa.client_id)?;
        mfa.client_secret.validate_env()?;
        if mfa.client_id == spec.client_id || mfa.client_secret == spec.client_secret || mfa.required_acr.is_empty() {
            return Err(Error::bad_parameter("MFA registration requires distinct credentials and explicit ACR"));
        }
        if mfa.required_acr.iter().any(|acr| acr.is_empty() || acr.chars().any(char::is_whitespace)) {
            return Err(Error::bad_parameter("OIDC MFA ACR values must be nonempty and whitespace-free"));
        }
    }
    if explicit_rules && spec.mappings.is_empty() {
        Ok(())
    } else {
        validate_mappings(&spec.mappings, existing_roles)
    }
}

fn validate_okta_issuer(issuer: &str) -> Result<()> {
    let url = Url::parse(issuer).map_err(|_| Error::bad_parameter("invalid Okta issuer URL"))?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(Error::bad_parameter("Okta issuer must be an HTTPS origin"));
    }
    let segments = url
        .path_segments()
        .ok_or_else(|| Error::bad_parameter("invalid Okta issuer path"))?
        .filter(|segment| !segment.is_empty())
        .collect::<Vec<_>>();
    if !segments.is_empty()
        && (segments.len() != 2 || segments[0] != "oauth2" || segments[1].is_empty())
    {
        return Err(Error::bad_parameter(
            "Okta issuer path must be empty or '/oauth2/{authorization-server}'",
        ));
    }
    Ok(())
}

fn validate_github(
    spec: &GithubSpec,
    existing_roles: &BTreeSet<String>,
    explicit_rules: bool,
) -> Result<()> {
    require_nonempty("GitHub client ID", &spec.client_id)?;
    validate_redirect(&spec.redirect_uri, spec.test_mode)?;
    require_nonempty("GitHub server", &spec.server)?;
    let (auth, token, api) = crate::oidc::ProviderClient::github_endpoints(&spec.server)?;
    for (name, endpoint) in [
        ("GitHub authorization endpoint", auth),
        ("GitHub token endpoint", token),
        ("GitHub API endpoint", api),
    ] {
        validate_endpoint(name, &endpoint, spec.test_mode, false)?;
    }
    if let Some(key) = spec
        .trait_allowlist
        .iter()
        .find(|key| !matches!(key.as_str(), "login" | "github_id" | "organizations" | "teams"))
    {
        return Err(Error::bad_parameter(format!(
            "GitHub trait key '{}' is unsupported",
            key
        )));
    }
    if !explicit_rules && spec.organization_roles.is_empty() && spec.team_roles.is_empty() {
        return Err(Error::bad_parameter(
            "GitHub connector must define an organization or team mapping",
        ));
    }
    for (source, roles) in spec.organization_roles.iter().chain(spec.team_roles.iter()) {
        require_nonempty("GitHub mapping source", source)?;
        validate_roles(roles, existing_roles)?;
    }
    Ok(())
}

fn validate_saml(
    spec: &SamlSpec,
    existing_roles: &BTreeSet<String>,
    explicit_rules: bool,
) -> Result<()> {
    if spec.metadata_xml.is_none() {
        validate_endpoint(
            "SAML metadata URL",
            &spec.metadata_url,
            spec.test_mode,
            false,
        )?;
    } else if spec.metadata_xml.as_deref().is_some_and(str::is_empty) {
        return Err(Error::bad_parameter("SAML inline metadata must not be empty"));
    }
    require_nonempty("SAML issuer", &spec.issuer)?;
    require_nonempty("SAML audience", &spec.audience)?;
    if let Some(issuer) = &spec.service_provider_issuer {
        require_nonempty("SAML service provider issuer", issuer)?;
    }
    if spec.username_attribute.is_some() == spec.use_email_name_id {
        return Err(Error::bad_parameter(
            "select exactly one SAML username attribute or email-format NameID",
        ));
    }
    if let Some(name) = &spec.username_attribute {
        require_nonempty("SAML username attribute", name)?;
    }
    if let Some(name) = &spec.stable_subject_attribute {
        require_nonempty("SAML stable subject attribute", name)?;
    }
    if let Some(name) = &spec.trusted_username_attribute {
        require_nonempty("SAML trusted username attribute", name)?;
    }
    if let Some(name) = &spec.verified_email_attribute {
        require_nonempty("SAML verified email attribute", name)?;
    }
    validate_trait_allowlist(&spec.trait_allowlist)?;
    validate_redirect(&spec.assertion_consumer_url, spec.test_mode)?;
    if spec.signing_certificates.is_empty() {
        return Err(Error::bad_parameter(
            "SAML connector requires at least one signing certificate reference",
        ));
    }
    if spec.signing_key.is_some() != spec.signing_certificate.is_some()
        || spec.signing_key_next.is_some() != spec.signing_certificate_next.is_some()
    {
        return Err(Error::bad_parameter(
            "SAML signing key and certificate references must be configured as pairs",
        ));
    }
    if spec.sign_requests
        && (spec.signing_key.is_none() && spec.signing_key_next.is_none())
    {
        return Err(Error::bad_parameter(
            "SAML signed requests require a signing key and certificate pair",
        ));
    }
    if explicit_rules && spec.mappings.is_empty() {
        Ok(())
    } else {
        validate_mappings(&spec.mappings, existing_roles)
    }
}

fn validate_login_rules(
    policy: &crate::MappingPolicy,
    existing_roles: &BTreeSet<String>,
) -> Result<()> {
    if policy.rules.is_empty() || policy.rules.len() > 128 {
        return Err(Error::bad_parameter("login rules must contain 1-128 rules"));
    }
    if policy.approved_roles.is_empty() || policy.approved_roles.len() > 256 {
        return Err(Error::bad_parameter(
            "login rules require 1-256 approved roles",
        ));
    }
    let mut approved = BTreeSet::new();
    for role in &policy.approved_roles {
        if role.is_empty()
            || role.len() > 128
            || role.contains('$')
            || !existing_roles.contains(role)
            || !approved.insert(role)
        {
            return Err(Error::bad_parameter(
                "login rule approved role is missing, templated, or duplicated",
            ));
        }
    }
    for rule in &policy.rules {
        require_nonempty("login rule claim", &rule.claim)?;
        require_nonempty("login rule value", &rule.value)?;
        let capture = rule.value.split_once("{capture}");
        if rule.claim.len() > 128
            || rule.value.len() > 256
            || is_protected_trait_key(&rule.claim)
            || rule.roles.is_empty()
            || rule.roles.len() > 128
            || capture.is_some_and(|(pre, post)| {
                (pre.is_empty() && post.is_empty())
                    || pre.contains(['{', '}'])
                    || post.contains(['{', '}'])
            })
            || (capture.is_none() && rule.value.contains(['{', '}']))
        {
            return Err(Error::bad_parameter("invalid login rule input or capture"));
        }
        for role in &rule.roles {
            if role.is_empty() || role.len() > 256 {
                return Err(Error::bad_parameter("login rule target exceeds bounds"));
            }
            if role.contains("$1") {
                let Some((prefix, suffix)) = role.split_once("$1") else {
                    return Err(Error::bad_parameter("invalid login substitution"));
                };
                if capture.is_none()
                    || prefix.contains('$')
                    || suffix.contains('$')
                    || !approved
                        .iter()
                        .any(|target| target.starts_with(prefix) && target.ends_with(suffix))
                {
                    return Err(Error::bad_parameter(
                        "login substitution has no approved target",
                    ));
                }
            } else if !approved.contains(role) {
                return Err(Error::bad_parameter("login rule target is not approved"));
            }
        }
    }
    if policy.transforms.len() > 64 {
        return Err(Error::bad_parameter("login rule transforms exceed 64"));
    }
    let mut transform_claims = BTreeSet::new();
    for transform in &policy.transforms {
        require_nonempty("login transform claim", &transform.claim)?;
        if is_protected_trait_key(&transform.claim)
            || transform.claim.len() > 128
            || transform.add.len() > 32
            || (transform.drop && (!transform.add.is_empty() || transform.normalize))
            || !transform_claims.insert(&transform.claim)
            || transform.add.iter().any(|v| v.is_empty() || v.len() > 256)
        {
            return Err(Error::bad_parameter(
                "login transform is invalid or protected",
            ));
        }
    }
    Ok(())
}

fn validate_mappings(mappings: &[ClaimMapping], existing_roles: &BTreeSet<String>) -> Result<()> {
    if mappings.is_empty() {
        return Err(Error::bad_parameter(
            "connector must define at least one claim mapping",
        ));
    }
    for mapping in mappings {
        require_nonempty("mapping claim", &mapping.claim)?;
        require_nonempty("mapping value", &mapping.value)?;
        validate_roles(&mapping.roles, existing_roles)?;
    }
    Ok(())
}

fn validate_roles(roles: &[String], existing_roles: &BTreeSet<String>) -> Result<()> {
    if roles.is_empty() {
        return Err(Error::bad_parameter("connector mapping roles are empty"));
    }
    if let Some(role) = roles
        .iter()
        .find(|role| !existing_roles.contains(role.as_str()))
    {
        return Err(Error::bad_parameter(format!(
            "connector mapping references missing role '{role}'"
        )));
    }
    Ok(())
}

fn require_nonempty(category: &str, value: &str) -> Result<()> {
    if value.trim().is_empty() {
        return Err(Error::bad_parameter(format!("{category} is empty")));
    }
    Ok(())
}

fn validate_redirect(value: &str, test_mode: bool) -> Result<()> {
    let url = validate_endpoint("connector redirect URI", value, test_mode, true)?;
    if url.fragment().is_some() {
        return Err(Error::bad_parameter("connector redirect URI is unsafe"));
    }
    Ok(())
}

fn validate_endpoint(
    category: &str,
    value: &str,
    test_mode: bool,
    allow_loopback_http: bool,
) -> Result<Url> {
    let url = Url::parse(value)
        .map_err(|_| Error::bad_parameter(format!("{category} is not an absolute URL")))?;
    // Endpoints are configuration, not secret references. Userinfo would be
    // stored verbatim even when an HTTP client strips it before the request.
    if !url.username().is_empty() || url.password().is_some() {
        return Err(Error::bad_parameter(format!("{category} must not contain credentials")));
    }
    let loopback = url.host_str().is_some_and(|host| {
        host.eq_ignore_ascii_case("localhost")
            || host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    });
    let allowed = url.scheme() == "https"
        || (test_mode && url.scheme() == "http" && (!allow_loopback_http || loopback));
    if !allowed {
        return Err(Error::bad_parameter(format!(
            "{category} must use HTTPS outside explicit test mode"
        )));
    }
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_test_support::TestResult;

    fn roles() -> BTreeSet<String> {
        ["viewer", "admin"]
            .into_iter()
            .map(str::to_string)
            .collect()
    }

    fn oidc_json(name: &str) -> String {
        format!(
            r#"{{
                "schema_version":1,
                "name":"{name}",
                "revision":7,
                "enabled":true,
                "kind":"oidc",
                "issuer":"https://idp.example.com",
                "client_id":"client",
                "client_secret":"secret/oidc",
                "redirect_uri":"https://proxy.example.com/web/sso/callback",
                "mappings":[{{"claim":"groups","value":"readers","roles":["viewer"]}}]
            }}"#
        )
    }

    #[test]
    fn every_connector_kind_round_trips_and_validates() -> TestResult {
        let fixtures = [
            oidc_json("generic"),
            r#"{
                "schema_version":1,
                "name":"okta",
                "revision":1,
                "kind":"okta_oidc",
                "issuer":"https://tenant.okta.com/oauth2/default",
                "client_id":"client",
                "client_secret":"secret/okta",
                "redirect_uri":"https://proxy.example.com/web/sso/callback",
                "mappings":[{"claim":"groups","value":"admins","roles":["admin"]}],
                "group_claim":"groups",
                "client_authentication":"client_secret_post"
            }"#
            .to_string(),
            r#"{
                "schema_version":1,
                "name":"github",
                "revision":1,
                "kind":"github",
                "client_id":"client",
                "client_secret":"secret/github",
                "redirect_uri":"https://proxy.example.com/web/sso/callback",
                "organization_roles":{"pathwarden":["viewer"]},
                "team_roles":{"pathwarden/platform":["admin"]}
            }"#
            .to_string(),
            r#"{
                "schema_version":1,
                "name":"saml",
                "revision":1,
                "kind":"saml",
                "metadata_url":"https://idp.example.com/metadata",
                "issuer":"https://idp.example.com",
                "audience":"pathwarden",
                "assertion_consumer_url":"https://proxy.example.com/web/sso/saml/callback",
                "signing_certificates":["secret/saml-cert"],
                "binding":"http_post",
                "username_attribute":"subject",
                "mappings":[{"claim":"groups","value":"readers","roles":["viewer"]}]
            }"#
            .to_string(),
        ];

        for fixture in fixtures {
            let resource: SsoConnectorResource = serde_json::from_str(&fixture)?;
            let encoded = resource.encode_for_storage(&roles())?;
            let decoded = SsoConnectorResource::decode_from_storage(&encoded, &roles())?;
            assert_eq!(decoded, resource);
        }
        Ok(())
    }

    #[test]
    fn rejects_duplicate_empty_and_invalid_names() -> TestResult {
        let first: SsoConnectorResource = serde_json::from_str(&oidc_json("same"))?;
        let second = first.clone();
        assert!(validate_resources(&[first, second], &roles()).is_err());
        for name in [String::new(), "contains/slash".to_string()] {
            let resource: SsoConnectorResource = serde_json::from_str(&oidc_json(&name))?;
            assert!(resource.validate(&roles()).is_err());
        }
        Ok(())
    }

    #[test]
    fn enforces_https_redirect_and_endpoint_rules() -> TestResult {
        let insecure =
            oidc_json("insecure").replace("https://idp.example.com", "http://idp.example.com");
        let resource: SsoConnectorResource = serde_json::from_str(&insecure)?;
        assert!(resource.validate(&roles()).is_err());

        let unsafe_redirect = oidc_json("unsafe").replace(
            "https://proxy.example.com/web/sso/callback",
            "https://user:password@proxy.example.com/web/sso/callback#fragment",
        );
        let resource: SsoConnectorResource = serde_json::from_str(&unsafe_redirect)?;
        assert!(resource.validate(&roles()).is_err());

        let test_mode = oidc_json("test")
            .replace("https://idp.example.com", "http://idp.example.com")
            .replace(
                "https://proxy.example.com/web/sso/callback",
                "http://127.0.0.1:3000/callback",
            )
            .replace("\"mappings\":", "\"test_mode\":true,\"mappings\":");
        let resource: SsoConnectorResource = serde_json::from_str(&test_mode)?;
        resource.validate(&roles())?;
        Ok(())
    }

    #[test]
    fn endpoint_credentials_cannot_enter_a_stored_connector() -> TestResult {
        for uri in ["https://fixture-user@idp.example.com", "https://fixture-user:fixture-secret@idp.example.com"] {
            let json = oidc_json("credential-boundary").replace("https://idp.example.com", uri);
            let resource: SsoConnectorResource = serde_json::from_str(&json)?;
            let Err(error) = resource.encode_for_storage(&roles()) else {
                return Err("credential-bearing issuer was accepted for storage".into());
            };
            assert!(!error.to_string().contains("fixture-user"));
        }
        Ok(())
    }

    #[test]
    fn rejects_empty_mapping_roles_missing_roles_and_unsupported_versions() -> TestResult {
        let empty_roles = oidc_json("empty").replace("[\"viewer\"]", "[]");
        let resource: SsoConnectorResource = serde_json::from_str(&empty_roles)?;
        assert!(resource.validate(&roles()).is_err());

        let missing = oidc_json("missing").replace("\"viewer\"", "\"nonexistent\"");
        let resource: SsoConnectorResource = serde_json::from_str(&missing)?;
        assert!(resource.validate(&roles()).is_err());

        let unsupported =
            oidc_json("future").replace("\"schema_version\":1", "\"schema_version\":2");
        let resource: SsoConnectorResource = serde_json::from_str(&unsupported)?;
        assert!(resource.validate(&roles()).is_err());
        Ok(())
    }

    #[test]
    fn rejects_partial_endpoints_and_unknown_fields() {
        let partial = oidc_json("partial").replace(
            "\"mappings\":",
            "\"endpoints\":{\"authorization\":\"https://idp.example.com/authorize\"},\"mappings\":",
        );
        assert!(serde_json::from_str::<SsoConnectorResource>(&partial).is_err());

        let unknown =
            oidc_json("unknown").replace("\"issuer\":", "\"unrecognized\":true,\"issuer\":");
        assert!(serde_json::from_str::<SsoConnectorResource>(&unknown).is_err());
    }

    #[test]
    fn trait_allowlist_rejects_protected_duplicate_and_invalid_keys() -> TestResult {
        for allowlist in [
            r#"["username"]"#,
            r#"["department","department"]"#,
            r#"["department/name"]"#,
        ] {
            let json = oidc_json("trait-boundary")
                .replace("\"mappings\":", &format!("\"trait_allowlist\":{allowlist},\"mappings\":"));
            let resource: SsoConnectorResource = serde_json::from_str(&json)?;
            assert!(resource.validate(&roles()).is_err(), "accepted {allowlist}");
        }
        Ok(())
    }

    #[test]
    fn explicit_subject_and_email_projection_fields_round_trip() -> TestResult {
        let json = oidc_json("projection")
            .replace("\"mappings\":", "\"stable_subject_claim\":\"employee_id\",\"verified_email_claim\":\"email\",\"trait_allowlist\":[\"department\"],\"mappings\":");
        let resource: SsoConnectorResource = serde_json::from_str(&json)?;
        resource.validate(&roles())?;
        let encoded = resource.encode_for_storage(&roles())?;
        let decoded = SsoConnectorResource::decode_from_storage(&encoded, &roles())?;
        assert_eq!(decoded, resource);
        Ok(())
    }

    #[test]
    fn saml_stable_subject_is_explicit_and_legacy_username_remains_valid() -> TestResult {
        let json = r#"{
            "schema_version":1,"name":"saml-stable","revision":1,"kind":"saml",
            "metadata_url":"https://idp.example.com/metadata",
            "issuer":"https://idp.example.com","audience":"pathwarden",
            "assertion_consumer_url":"https://proxy.example.com/saml",
            "signing_certificates":["secret/idp-cert"],"binding":"http_post",
            "username_attribute":"display_name",
            "stable_subject_attribute":"employee_id",
            "trusted_username_attribute":"display_name",
            "verified_email_attribute":"mail","allow_verified_email":true,
            "trait_allowlist":["department"],
            "mappings":[{"claim":"groups","value":"readers","roles":["viewer"]}]
        }"#;
        let resource: SsoConnectorResource = serde_json::from_str(json)?;
        resource.validate(&roles())?;
        Ok(())
    }

    #[test]
    fn summaries_and_debug_are_secret_free() -> TestResult {
        let resource: SsoConnectorResource = serde_json::from_str(&oidc_json("safe"))?;
        let summary = serde_json::to_string(&resource.summary())?;
        assert!(!summary.contains("secret/oidc"));
        assert!(!format!("{resource:?}").contains("secret/oidc"));
        assert_eq!(resource.summary().name, "safe");
        Ok(())
    }

    #[test]
    fn reviewed_credential_ttl_round_trips_and_zero_is_rejected() -> TestResult {
        let mut resource: SsoConnectorResource =
            serde_json::from_str(&oidc_json("reviewed"))?;
        assert!(resource.cap_by_evidence_expiry);
        resource.cap_by_evidence_expiry = false;
        assert!(resource.validate(&roles()).is_err());
        resource.credential_ttl_secs = Some(300);
        resource.validate(&roles())?;
        assert_eq!(resource.summary().credential_ttl_secs, Some(300));
        assert!(!resource.summary().cap_by_evidence_expiry);
        let encoded = resource.encode_for_storage(&roles())?;
        let restored = SsoConnectorResource::decode_from_storage(&encoded, &roles())?;
        assert_eq!(restored.credential_ttl_secs, Some(300));
        assert!(!restored.cap_by_evidence_expiry);
        resource.credential_ttl_secs = Some(0);
        assert!(resource.validate(&roles()).is_err());
        Ok(())
    }

    #[test]
    fn signed_saml_requests_require_key_and_certificate() -> TestResult {
        let json = r#"{
            "schema_version":1,"name":"saml","revision":1,"kind":"saml",
            "metadata_url":"https://idp.example.com/metadata",
            "issuer":"https://idp.example.com","audience":"pathwarden",
            "assertion_consumer_url":"https://proxy.example.com/saml",
            "signing_certificates":["secret/idp-cert"],"binding":"http_post",
            "username_attribute":"subject",
            "mappings":[{"claim":"groups","value":"readers","roles":["viewer"]}],
            "sign_requests":true
        }"#;
        let resource: SsoConnectorResource = serde_json::from_str(json)?;
        assert!(resource.validate(&roles()).is_err());
        Ok(())
    }
}
