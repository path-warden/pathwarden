use pw_errs::{Error, Result};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub const SSO_CONNECTOR_SCHEMA_VERSION: u32 = 1;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SecretRef(String);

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SsoConnectorResource {
    pub schema_version: u32,
    pub name: String,
    pub revision: u64,
    #[serde(default = "enabled_by_default")]
    pub enabled: bool,
    #[serde(default)]
    pub logout_policy: LogoutPolicy,
    #[serde(flatten)]
    pub spec: SsoConnectorSpec,
}

fn enabled_by_default() -> bool {
    true
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogoutPolicy {
    #[default]
    LocalOnly,
    OidcRpInitiated,
    SamlSingleLogout,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SsoConnectorSpec {
    Oidc(OidcSpec),
    OktaOidc(OktaOidcSpec),
    Github(GithubSpec),
    Saml(SamlSpec),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimMapping {
    pub claim: String,
    pub value: String,
    pub roles: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExplicitOidcEndpoints {
    pub authorization: String,
    pub token: String,
    pub jwks: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OidcClientAuthentication {
    ClientSecretPost,
    ClientSecretBasic,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcSpec {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: SecretRef,
    pub redirect_uri: String,
    #[serde(default = "default_scopes")]
    pub scopes: Vec<String>,
    #[serde(default = "default_username_claim")]
    pub username_claim: String,
    #[serde(default = "default_groups_claim")]
    pub groups_claim: String,
    #[serde(default)]
    pub mappings: Vec<ClaimMapping>,
    #[serde(default)]
    pub endpoints: Option<ExplicitOidcEndpoints>,
    #[serde(default)]
    pub allowed_signing_algorithms: Vec<String>,
    #[serde(default)]
    pub required_acr: Vec<String>,
    #[serde(default)]
    pub test_mode: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OktaOidcSpec {
    #[serde(flatten)]
    pub oidc: OidcSpec,
    #[serde(default = "default_groups_claim")]
    pub group_claim: String,
    pub client_authentication: OidcClientAuthentication,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GithubSpec {
    pub client_id: String,
    pub client_secret: SecretRef,
    pub redirect_uri: String,
    #[serde(default)]
    pub organization_roles: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub team_roles: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub required_acr: Vec<String>,
    #[serde(default)]
    pub test_mode: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SamlBinding {
    HttpPost,
    HttpRedirect,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SamlSpec {
    pub metadata_url: String,
    pub issuer: String,
    pub audience: String,
    pub assertion_consumer_url: String,
    pub signing_certificates: Vec<SecretRef>,
    /// Optional private key used to sign outbound AuthnRequests.
    #[serde(default)]
    pub signing_key: Option<SecretRef>,
    /// Certificate corresponding to `signing_key`, advertised in SP metadata.
    #[serde(default)]
    pub signing_certificate: Option<SecretRef>,
    /// Optional private key used to decrypt IdP EncryptedAssertions.
    #[serde(default)]
    pub decryption_key: Option<SecretRef>,
    /// Request signatures from the SP when enabled.
    #[serde(default)]
    pub sign_requests: bool,
    /// Require the signature on the assertion consumed by the mapper.
    #[serde(default)]
    pub require_signed_assertions: bool,
    pub binding: SamlBinding,
    /// Exactly one source: a named assertion attribute or the subject's email-format NameID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username_attribute: Option<String>,
    #[serde(default)]
    pub use_email_name_id: bool,
    #[serde(default)]
    pub mappings: Vec<ClaimMapping>,
    #[serde(default)]
    pub required_authn_context: Vec<String>,
    #[serde(default)]
    pub test_mode: bool,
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
        validate_name(&self.name)?;
        match (self.logout_policy, &self.spec) {
            (
                LogoutPolicy::OidcRpInitiated,
                SsoConnectorSpec::Oidc(_) | SsoConnectorSpec::OktaOidc(_),
            )
            | (LogoutPolicy::LocalOnly, _) => {}
            (LogoutPolicy::SamlSingleLogout, SsoConnectorSpec::Saml(_)) => {
                return Err(Error::bad_parameter(
                    "SAML single logout is unavailable without signed logout transactions",
                ));
            }
            _ => {
                return Err(Error::bad_parameter(
                    "connector logout policy is incompatible with its provider kind",
                ));
            }
        }
        match &self.spec {
            SsoConnectorSpec::Oidc(spec) => validate_oidc(spec, existing_roles),
            SsoConnectorSpec::OktaOidc(spec) => {
                validate_oidc(&spec.oidc, existing_roles)?;
                validate_okta_issuer(&spec.oidc.issuer)?;
                require_nonempty("Okta group claim", &spec.group_claim)
            }
            SsoConnectorSpec::Github(spec) => validate_github(spec, existing_roles),
            SsoConnectorSpec::Saml(spec) => validate_saml(spec, existing_roles),
        }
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

fn validate_oidc(spec: &OidcSpec, existing_roles: &BTreeSet<String>) -> Result<()> {
    require_nonempty("OIDC client ID", &spec.client_id)?;
    require_nonempty("OIDC username claim", &spec.username_claim)?;
    require_nonempty("OIDC groups claim", &spec.groups_claim)?;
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
    }
    validate_mappings(&spec.mappings, existing_roles)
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

fn validate_github(spec: &GithubSpec, existing_roles: &BTreeSet<String>) -> Result<()> {
    require_nonempty("GitHub client ID", &spec.client_id)?;
    validate_redirect(&spec.redirect_uri, spec.test_mode)?;
    if spec.organization_roles.is_empty() && spec.team_roles.is_empty() {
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

fn validate_saml(spec: &SamlSpec, existing_roles: &BTreeSet<String>) -> Result<()> {
    validate_endpoint(
        "SAML metadata URL",
        &spec.metadata_url,
        spec.test_mode,
        false,
    )?;
    require_nonempty("SAML issuer", &spec.issuer)?;
    require_nonempty("SAML audience", &spec.audience)?;
    if spec.username_attribute.is_some() == spec.use_email_name_id {
        return Err(Error::bad_parameter(
            "select exactly one SAML username attribute or email-format NameID",
        ));
    }
    if let Some(name) = &spec.username_attribute {
        require_nonempty("SAML username attribute", name)?;
    }
    validate_redirect(&spec.assertion_consumer_url, spec.test_mode)?;
    if spec.signing_certificates.is_empty() {
        return Err(Error::bad_parameter(
            "SAML connector requires at least one signing certificate reference",
        ));
    }
    if spec.sign_requests
        && (spec.signing_key.is_none() || spec.signing_certificate.is_none())
    {
        return Err(Error::bad_parameter(
            "SAML signed requests require signing key and certificate references",
        ));
    }
    validate_mappings(&spec.mappings, existing_roles)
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
    fn summaries_and_debug_are_secret_free() -> TestResult {
        let resource: SsoConnectorResource = serde_json::from_str(&oidc_json("safe"))?;
        let summary = serde_json::to_string(&resource.summary())?;
        assert!(!summary.contains("secret/oidc"));
        assert!(!format!("{resource:?}").contains("secret/oidc"));
        assert_eq!(resource.summary().name, "safe");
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
