//! Entra ID group resolution for verified OIDC/SAML identities.
//!
//! The Graph origin and tenant are selected from the enrolled [`EntraSpec`].
//! No URL supplied by a claim is ever used as network authority.

use crate::resource::SecretRef;
use pw_errs::{Error, Result};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::Value;

const MAX_PAGES: usize = 32;
const MAX_GROUPS: usize = 4096;
const GRAPH_V1: &str = "https://graph.microsoft.com/v1.0";
const LOGIN_V2: &str = "https://login.microsoftonline.com";

#[derive(schemars::JsonSchema)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntraCloud {
    #[default]
    Global,
    UsGovernment,
    China,
}

impl EntraCloud {
    fn graph_origin(self) -> &'static str {
        match self {
            Self::Global => GRAPH_V1,
            Self::UsGovernment => "https://graph.microsoft.us/v1.0",
            Self::China => "https://microsoftgraph.chinacloudapi.cn/v1.0",
        }
    }

    fn login_origin(self) -> &'static str {
        match self {
            Self::Global => LOGIN_V2,
            Self::UsGovernment => "https://login.microsoftonline.us",
            Self::China => "https://login.chinacloudapi.cn",
        }
    }
    fn graph_scope(self) -> &'static str {
        match self {
            Self::Global => "https://graph.microsoft.com/.default",
            Self::UsGovernment => "https://graph.microsoft.us/.default",
            Self::China => "https://microsoftgraph.chinacloudapi.cn/.default",
        }
    }
}

#[derive(schemars::JsonSchema)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntraGroupType {
    #[default]
    Security,
    Microsoft365,
    Any,
}

/// Read-only Graph enrollment. `client_id` and `credential` are dedicated to
/// directory reads and must not be reused as the login application's secret.
#[derive(schemars::JsonSchema)]
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntraSpec {
    pub tenant_id: String,
    pub client_id: String,
    pub credential: SecretRef,
    #[serde(default)]
    pub cloud: EntraCloud,
    #[serde(default)]
    pub group_type: EntraGroupType,
}

impl EntraSpec {
    pub fn validate(&self, issuer: &str, saml: bool) -> Result<()> {
        if !is_guid(&self.tenant_id) {
            return Err(Error::bad_parameter(
                "Entra requires a tenant GUID, not a shared issuer",
            ));
        }
        if !is_guid(&self.client_id) {
            return Err(Error::bad_parameter("Entra Graph client ID must be a GUID"));
        }
        self.credential.validate_env()?;
        let expected = if saml {
            // SAML entity ID is distinct from the browser/token endpoint.
            format!("https://sts.windows.net/{}/", self.tenant_id)
        } else {
            format!("{}/{}/v2.0", self.cloud.login_origin(), self.tenant_id)
        };
        if issuer != expected {
            return Err(Error::bad_parameter(
                "Entra issuer must exactly identify the enrolled tenant",
            ));
        }
        Ok(())
    }

    pub fn credential(&self) -> &SecretRef {
        &self.credential
    }

    pub(super) async fn groups(
        &self,
        http: &super::DirectoryHttp,
        secret: &str,
        verified: super::VerifiedInput<'_>,
    ) -> Result<Vec<String>> {
        self.groups_at(
            http,
            secret,
            verified,
            self.cloud.graph_origin(),
            self.cloud.login_origin(),
            self.cloud.graph_scope(),
        )
        .await
    }

    async fn groups_at(
        &self,
        http: &super::DirectoryHttp,
        secret: &str,
        verified: super::VerifiedInput<'_>,
        graph_origin: &str,
        login_origin: &str,
        graph_scope: &str,
    ) -> Result<Vec<String>> {
        let (tenant, user, inline, overage) = match verified {
            super::VerifiedInput::Oidc(claims) => oidc_identity(claims, &self.tenant_id)?,
            super::VerifiedInput::Saml(attributes) => saml_identity(attributes, &self.tenant_id)?,
        };
        if !overage {
            return bounded_groups(inline);
        }
        let (token, deadline) = self
            .graph_token(http, secret, &tenant, login_origin, graph_scope)
            .await?;
        tokio::time::timeout_at(deadline, self.graph_groups(http, &token, &user, graph_origin))
            .await
            .map_err(|_| Error::access_denied("Entra Graph token expired during lookup"))?
    }

    async fn graph_token(
        &self,
        http: &super::DirectoryHttp,
        secret: &str,
        tenant: &str,
        login_origin: &str,
        graph_scope: &str,
    ) -> Result<(String, tokio::time::Instant)> {
        if secret.is_empty() || secret.len() > 4096 {
            return Err(Error::access_denied("invalid Entra Graph credential"));
        }
        let url = Url::parse(&format!("{}/{}/oauth2/v2.0/token", login_origin, tenant))
            .map_err(|_| Error::bad_parameter("invalid Entra tenant endpoint"))?;
        let issued = tokio::time::Instant::now();
        let response: TokenResponse = http
            .json(http.post(url).form(&[
                ("client_id", self.client_id.as_str()),
                ("client_secret", secret),
                ("scope", graph_scope),
                ("grant_type", "client_credentials"),
            ]))
            .await?;
        if response.token_type.as_deref() != Some("Bearer")
            || response.expires_in == 0
            || response.access_token.is_empty()
            || response.access_token.len() > 16384
        {
            return Err(Error::access_denied("invalid Entra Graph access token"));
        }
        Ok((
            response.access_token,
            issued + std::time::Duration::from_secs(response.expires_in.min(3600)),
        ))
    }

    async fn graph_groups(
        &self,
        http: &super::DirectoryHttp,
        token: &str,
        user: &str,
        graph_origin: &str,
    ) -> Result<Vec<String>> {
        let initial = Url::parse(&format!("{graph_origin}/users/{user}/transitiveMemberOf/microsoft.graph.group?$select=id,groupTypes,securityEnabled&$count=true"))
            .map_err(|_| Error::bad_parameter("invalid Graph endpoint"))?;
        let mut next = initial.clone();
        let mut groups = Vec::new();
        let mut rows = 0;
        for _ in 0..MAX_PAGES {
            let page: GroupPage = http
                .json(
                    http.get(next)
                        .bearer_auth(token)
                        .header("ConsistencyLevel", "eventual"),
                )
                .await?;
            rows += page.value.len();
            if rows > MAX_GROUPS {
                return Err(Error::access_denied("Entra group membership is too large"));
            }
            for group in page.value {
                let selected = valid_group(&group, self.group_type);
                let id = group.id.ok_or_else(|| {
                    Error::access_denied("Entra Graph returned an incomplete group")
                })?;
                if !is_guid(&id) {
                    return Err(Error::access_denied(
                        "Entra Graph returned an invalid group ID",
                    ));
                }
                if selected {
                    groups.push(id.to_ascii_lowercase());
                }
            }
            match page.next_link {
                None => return Ok(groups),
                Some(link) => {
                    let candidate = Url::parse(&link)
                        .map_err(|_| Error::access_denied("invalid Graph continuation"))?;
                    if candidate.origin() != initial.origin()
                        || candidate.path() != initial.path()
                        || !candidate.username().is_empty()
                        || candidate.password().is_some()
                        || candidate.fragment().is_some()
                    {
                        return Err(Error::access_denied(
                            "Graph continuation left registered membership collection",
                        ));
                    }
                    next = candidate;
                }
            }
        }
        Err(Error::access_denied("Entra Graph membership is incomplete"))
    }
}

#[derive(Debug, Deserialize)]
struct TokenResponse {
    access_token: String,
    token_type: Option<String>,
    expires_in: u64,
}
#[derive(Debug, Deserialize)]
struct GroupPage {
    value: Vec<Group>,
    #[serde(rename = "@odata.nextLink")]
    next_link: Option<String>,
}
#[derive(Debug, Deserialize)]
struct Group {
    id: Option<String>,
    #[serde(rename = "groupTypes")]
    group_types: Vec<String>,
    #[serde(rename = "securityEnabled")]
    security_enabled: bool,
}

fn valid_group(group: &Group, kind: EntraGroupType) -> bool {
    match kind {
        EntraGroupType::Any => true,
        EntraGroupType::Security => group.security_enabled,
        EntraGroupType::Microsoft365 => group.group_types.iter().any(|v| v == "Unified"),
    }
}

fn bounded_groups(mut groups: Vec<String>) -> Result<Vec<String>> {
    if groups.len() > MAX_GROUPS {
        return Err(Error::access_denied(
            "inline Entra group membership is too large",
        ));
    }
    if groups
        .iter()
        .any(|g| g.is_empty() || g.len() > 128 || !is_guid(g))
    {
        return Err(Error::access_denied("invalid inline Entra group ID"));
    }
    for group in &mut groups {
        group.make_ascii_lowercase();
    }
    Ok(groups)
}

fn oidc_identity(claims: &Value, configured: &str) -> Result<(String, String, Vec<String>, bool)> {
    let tenant = claims
        .get("tid")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::access_denied("Entra tenant claim missing"))?
        .to_ascii_lowercase();
    if tenant != configured.to_ascii_lowercase() {
        return Err(Error::access_denied("Entra tenant mismatch"));
    }
    let user = claims
        .get("oid")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::access_denied("Entra immutable subject missing"))?;
    if !is_guid(user) {
        return Err(Error::access_denied("invalid Entra immutable subject"));
    }
    let groups = match claims.get("groups") {
        None => Vec::new(),
        Some(value) => value
            .as_array()
            .ok_or_else(|| Error::access_denied("malformed Entra groups claim"))?
            .iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| Error::access_denied("malformed Entra group ID"))
            })
            .collect::<Result<Vec<_>>>()?,
    };
    let marker = claims
        .get("_claim_names")
        .map(|names| {
            names
                .as_object()
                .ok_or_else(|| Error::access_denied("invalid distributed claims"))
        })
        .transpose()?
        .and_then(|names| names.get("groups"));
    if marker.is_some_and(|s| s.as_str().is_none_or(str::is_empty)) {
        return Err(Error::access_denied(
            "invalid Entra distributed groups indicator",
        ));
    }
    let has_groups = claims
        .get("hasgroups")
        .map(|v| {
            v.as_bool()
                .ok_or_else(|| Error::access_denied("invalid Entra group overage indicator"))
        })
        .transpose()?;
    let overage = marker.is_some() || has_groups == Some(true);
    if overage && claims.get("groups").is_some() {
        return Err(Error::access_denied("ambiguous Entra group evidence"));
    }
    Ok((tenant, user.to_owned(), groups, overage))
}

fn saml_identity(
    attributes: &opensaml::Attributes,
    configured: &str,
) -> Result<(String, String, Vec<String>, bool)> {
    let attribute = |names: &[&str]| -> Result<Option<&opensaml::Attribute>> {
        let mut matches = attributes
            .as_slice()
            .iter()
            .filter(|a| names.contains(&a.name()));
        let found = matches.next();
        if matches.next().is_some() {
            return Err(Error::access_denied("ambiguous Entra SAML attribute"));
        }
        Ok(found)
    };
    let guid = |names: &[&str]| -> Result<String> {
        let Some([value]) = attribute(names)?.map(|a| a.values()) else {
            return Err(Error::access_denied(
                "missing or ambiguous Entra SAML identity",
            ));
        };
        if !is_guid(value.as_str()) {
            return Err(Error::access_denied("invalid Entra SAML identity"));
        }
        Ok(value.as_str().to_ascii_lowercase())
    };
    let tenant = guid(&[
        "tid",
        "http://schemas.microsoft.com/identity/claims/tenantid",
    ])?;
    if !tenant.eq_ignore_ascii_case(configured) {
        return Err(Error::access_denied("Entra tenant mismatch"));
    }
    let user = guid(&[
        "oid",
        "http://schemas.microsoft.com/identity/claims/objectidentifier",
    ])?;
    let groups = attribute(&[
        "groups",
        "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups",
    ])?;
    let link = attribute(&["http://schemas.microsoft.com/claims/groups.link"])?;
    if let Some(link) = link {
        if groups.is_some() || !matches!(link.values(), [value] if !value.as_str().is_empty()) {
            return Err(Error::access_denied(
                "ambiguous Entra SAML overage evidence",
            ));
        }
        return Ok((tenant, user, Vec::new(), true));
    }
    let values = groups.map(|g| g.values()).unwrap_or_default();
    if values.len() > MAX_GROUPS {
        return Err(Error::access_denied("too many inline Entra groups"));
    }
    Ok((
        tenant,
        user,
        values.iter().map(|v| v.as_str().to_owned()).collect(),
        false,
    ))
}
fn is_guid(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 36
        && [8, 13, 18, 23].iter().all(|&i| bytes[i] == b'-')
        && bytes
            .iter()
            .enumerate()
            .all(|(i, b)| [8, 13, 18, 23].contains(&i) || b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inline_groups_are_complete_without_graph() -> Result<()> {
        let claims = serde_json::json!({
            "tid": "11111111-1111-1111-1111-111111111111",
            "oid": "22222222-2222-2222-2222-222222222222",
            "groups": ["33333333-3333-3333-3333-333333333333"]
        });
        let (_, _, groups, overage) =
            oidc_identity(&claims, "11111111-1111-1111-1111-111111111111")?;
        assert!(!overage);
        assert_eq!(
            bounded_groups(groups)?,
            ["33333333-3333-3333-3333-333333333333"]
        );
        Ok(())
    }

    #[test]
    fn mixed_inline_and_overage_evidence_is_rejected() {
        let claims = serde_json::json!({
            "tid": "11111111-1111-1111-1111-111111111111",
            "oid": "22222222-2222-2222-2222-222222222222",
            "groups": ["33333333-3333-3333-3333-333333333333"],
            "hasgroups": true
        });
        assert!(oidc_identity(&claims, "11111111-1111-1111-1111-111111111111").is_err());
    }
    #[test]
    fn saml_group_link_never_selects_the_directory_or_user() -> Result<()> {
        const TENANT: &str = "11111111-1111-1111-1111-111111111111";
        const USER: &str = "22222222-2222-2222-2222-222222222222";
        const GROUP: &str = "33333333-3333-3333-3333-333333333333";
        let attr = |name: &str, value: &str| {
            opensaml::Attribute::new(name, None, vec![opensaml::AttributeValue::new(value)])
        };
        let identity = vec![
            attr(
                "http://schemas.microsoft.com/identity/claims/tenantid",
                TENANT,
            ),
            attr(
                "http://schemas.microsoft.com/identity/claims/objectidentifier",
                USER,
            ),
        ];
        let evidence = |extra| {
            let mut attrs = identity.clone();
            attrs.push(extra);
            opensaml::Attributes::new(attrs)
        };
        let inline = evidence(attr(
            "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups",
            GROUP,
        ));
        let (_, _, groups, overage) = saml_identity(&inline, TENANT)?;
        assert_eq!(groups, [GROUP]);
        assert!(!overage);
        let link = evidence(attr(
            "http://schemas.microsoft.com/claims/groups.link",
            "https://unregistered.invalid/another-user",
        ));
        let (_, user, groups, overage) = saml_identity(&link, TENANT)?;
        assert!(groups.is_empty() && overage);
        assert_eq!(user, USER);
        assert!(saml_identity(&link, USER).is_err());
        assert!(saml_identity(&evidence(attr("oid", GROUP)), TENANT).is_err());
        Ok(())
    }
    #[tokio::test]
    async fn overage_fixture_resolves_with_bounded_graph_pages() -> pw_test_support::TestResult {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let origin = format!("http://{}", listener.local_addr()?);
        let continuation = format!("{origin}/users/44444444-4444-4444-4444-444444444444/transitiveMemberOf/microsoft.graph.group?$skiptoken=second");
        let task = tokio::spawn(async move {
            for step in 0..9 {
                let (mut stream, _) = listener.accept().await?;
                let mut request = [0_u8; 4096];
                let n = stream.read(&mut request).await?;
                let request = String::from_utf8_lossy(&request[..n]);
                let (status, body) = match step % 3 {
                    0 => {
                        assert!(request.starts_with("POST "));
                        (
                            200,
                            serde_json::json!({"access_token":"fixture-token","token_type":"Bearer","expires_in":300}),
                        )
                    }
                    1 => {
                        assert!(
                            request.starts_with("GET ") && !request.contains("$skiptoken=second")
                        );
                        (
                            200,
                            serde_json::json!({"value":[],"@odata.nextLink":continuation}),
                        )
                    }
                    _ => {
                        assert!(
                            request.contains("$skiptoken=second")
                                && request
                                    .to_ascii_lowercase()
                                    .contains("authorization: bearer fixture-token")
                        );
                        match step {
                            2 => (
                                200,
                                serde_json::json!({"value":[{"id":"33333333-3333-3333-3333-333333333333","groupTypes":[],"securityEnabled":true}]}),
                            ),
                            5 => (200, serde_json::json!({"value":[]})),
                            _ => (403, serde_json::json!({"error":"denied"})),
                        }
                    }
                };
                let body = body.to_string();
                let response = format!("HTTP/1.1 {status} Fixture\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
                stream.write_all(response.as_bytes()).await?;
            }
            std::io::Result::Ok(())
        });
        let spec = EntraSpec {
            tenant_id: "11111111-1111-1111-1111-111111111111".into(),
            client_id: "22222222-2222-2222-2222-222222222222".into(),
            credential: SecretRef::new("env:GRAPH_SECRET")?,
            cloud: EntraCloud::Global,
            group_type: EntraGroupType::Security,
        };
        let claims = serde_json::json!({
            "tid": spec.tenant_id.clone(),
            "oid": "44444444-4444-4444-4444-444444444444",
            "_claim_names": {"groups":"src"}
        });
        let http = super::super::DirectoryHttp::new(true)?;
        let groups = spec
            .groups_at(
                &http,
                "secret",
                super::super::VerifiedInput::Oidc(&claims),
                &origin,
                &origin,
                "https://graph.microsoft.com/.default",
            )
            .await?;
        assert_eq!(groups, vec!["33333333-3333-3333-3333-333333333333"]);
        assert!(spec
            .groups_at(
                &http,
                "secret",
                super::super::VerifiedInput::Oidc(&claims),
                &origin,
                &origin,
                "https://graph.microsoft.com/.default"
            )
            .await?
            .is_empty());
        assert!(spec
            .groups_at(
                &http,
                "secret",
                super::super::VerifiedInput::Oidc(&claims),
                &origin,
                &origin,
                "https://graph.microsoft.com/.default"
            )
            .await
            .is_err());
        task.await??;
        Ok(())
    }
}
