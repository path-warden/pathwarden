//! Google Workspace directory-group resolution.
//!
//! This adapter is deliberately read-only and on-demand.  It never follows a
//! URL returned by Google and it returns a complete result or an error.

use super::{DirectoryHttp, VerifiedInput};
use crate::resource::SecretRef;
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use pw_errs::{Error, Result};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::Value;

const ADMIN_ORIGIN: &str = "https://admin.googleapis.com";
const CLOUD_IDENTITY_ORIGIN: &str = "https://cloudidentity.googleapis.com";
const MAX_PAGES: usize = 32;
const MAX_GROUPS: usize = 4096;
#[derive(Debug, Clone, Copy)]
struct WorkspaceOrigins<'a> {
    admin: &'a str,
    cloud: &'a str,
    oauth: &'a str,
}

impl<'a> WorkspaceOrigins<'a> {
    const fn production() -> Self {
        Self {
            admin: ADMIN_ORIGIN,
            cloud: CLOUD_IDENTITY_ORIGIN,
            oauth: "https://oauth2.googleapis.com/token",
        }
    }
}

/// Which Google API membership semantics are used.
#[derive(schemars::JsonSchema)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceMembershipMode {
    /// Admin SDK Directory membership; nested groups are not traversed.
    Direct,
    /// Cloud Identity transitive membership; nested groups are traversed.
    Transitive,
}

/// Read-only Workspace directory configuration.
#[derive(schemars::JsonSchema)]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceSpec {
    /// Workspace customer ID (for example `C0123abc`).
    pub customer_id: String,
    /// The domain whose directory is authoritative for this connector.
    pub domain: String,
    /// Secret reference containing the enrolled service-account JSON key.
    pub delegated_credential: SecretRef,
    /// Service-account client email from the enrollment (not a secret).
    pub service_account_email: String,
    /// Workspace administrator subject for domain-wide delegation.
    pub delegated_admin: String,
    /// Membership semantics; this is never inferred from permissions.
    #[serde(default = "default_membership_mode")]
    pub membership_mode: WorkspaceMembershipMode,
}

fn default_membership_mode() -> WorkspaceMembershipMode {
    WorkspaceMembershipMode::Direct
}

impl WorkspaceSpec {
    /// Validate static configuration and the protocol path selected by a caller.
    pub fn validate(&self, issuer: &str, saml: bool) -> Result<()> {
        if saml || issuer != "https://accounts.google.com" {
            return Err(Error::bad_parameter(
                "Workspace requires the Google OIDC issuer",
            ));
        }
        if !self.customer_id.starts_with('C')
            || self.customer_id.len() < 2
            || self.customer_id.len() > 128
            || !self
                .customer_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(Error::bad_parameter("Workspace customer_id is invalid"));
        }
        let domain = self.domain.trim().to_ascii_lowercase();
        if domain.is_empty()
            || domain.len() > 253
            || domain.starts_with('.')
            || domain.ends_with('.')
            || !domain.contains('.')
            || domain.split('.').any(|part| {
                part.is_empty()
                    || part.starts_with('-')
                    || part.ends_with('-')
                    || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return Err(Error::bad_parameter("Workspace domain is invalid"));
        }
        if !mailbox_in(&self.delegated_admin, &domain)
            || !self.service_account_email.ends_with(".gserviceaccount.com")
            || !safe_mailbox(&self.service_account_email)
        {
            return Err(Error::bad_parameter(
                "invalid delegated Workspace reader or administrator",
            ));
        }
        self.delegated_credential.validate_env()
    }

    /// The enrolled credential reference (never the resolved secret).
    pub fn credential(&self) -> &SecretRef {
        &self.delegated_credential
    }

    /// Resolve complete group IDs and email addresses for the verified user.
    pub(super) async fn groups(
        &self,
        http: &DirectoryHttp,
        secret: &str,
        verified: VerifiedInput<'_>,
    ) -> Result<Vec<String>> {
        self.groups_at(http, secret, verified, WorkspaceOrigins::production())
            .await
    }

    async fn groups_at(
        &self,
        http: &DirectoryHttp,
        secret: &str,
        verified: VerifiedInput<'_>,
        origins: WorkspaceOrigins<'_>,
    ) -> Result<Vec<String>> {
        if secret.is_empty() {
            return Err(Error::unauthenticated(
                "Workspace delegated credential is empty",
            ));
        }
        let (subject, email, hosted_domain) = verified_identity(verified)?;
        if !hosted_domain
            .as_deref()
            .is_some_and(|hd| hd.eq_ignore_ascii_case(&self.domain))
            || !mailbox_in(&email, &self.domain)
        {
            return Err(Error::access_denied(
                "Workspace identity is outside the configured domain",
            ));
        }
        let (access_token, deadline) = self.exchange_token(http, secret, origins).await?;
        tokio::time::timeout_at(deadline, async {
            let user = self
                .lookup_user(http, &access_token, &subject, &email, origins)
                .await?;
            match self.membership_mode {
                WorkspaceMembershipMode::Direct => {
                    self.direct_groups(http, &access_token, &user, origins)
                        .await
                }
                WorkspaceMembershipMode::Transitive => {
                    self.transitive_groups(http, &access_token, &email, origins)
                        .await
                }
            }
        })
        .await
        .map_err(|_| Error::access_denied("Workspace delegation expired during lookup"))?
    }

    async fn exchange_token(
        &self,
        http: &DirectoryHttp,
        secret: &str,
        origins: WorkspaceOrigins<'_>,
    ) -> Result<(String, tokio::time::Instant)> {
        #[derive(Deserialize)]
        struct Key {
            client_email: String,
            private_key: String,
        }
        #[derive(Deserialize)]
        struct Token {
            access_token: String,
            token_type: String,
            expires_in: u64,
        }
        let key: Key = serde_json::from_str(secret)
            .map_err(|_| Error::unauthenticated("invalid service account key"))?;
        if key.client_email != self.service_account_email {
            return Err(Error::access_denied("service account identity mismatch"));
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| Error::internal("system clock before epoch"))?
            .as_secs();
        let scope = match self.membership_mode {
            WorkspaceMembershipMode::Direct => "https://www.googleapis.com/auth/admin.directory.user.readonly https://www.googleapis.com/auth/admin.directory.group.readonly",
            WorkspaceMembershipMode::Transitive => "https://www.googleapis.com/auth/admin.directory.user.readonly https://www.googleapis.com/auth/cloud-identity.groups.readonly",
        };
        let claims = serde_json::json!({"iss": key.client_email, "scope": scope, "aud": origins.oauth, "sub": self.delegated_admin, "iat": now, "exp": now + 300});
        let jwt = encode(
            &Header::new(Algorithm::RS256),
            &claims,
            &EncodingKey::from_rsa_pem(key.private_key.as_bytes())
                .map_err(|_| Error::unauthenticated("invalid service account key"))?,
        )
        .map_err(|_| Error::unauthenticated("service account assertion failed"))?;
        let token_url =
            Url::parse(origins.oauth).map_err(|_| Error::internal("invalid OAuth origin"))?;
        let issued = tokio::time::Instant::now();
        let token: Token = http
            .json(http.post(token_url).form(&[
                ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
                ("assertion", jwt.as_str()),
            ]))
            .await
            .map_err(|_| Error::unavailable("Workspace delegated token exchange failed"))?;
        if !token.token_type.eq_ignore_ascii_case("bearer")
            || token.expires_in == 0
            || token.access_token.is_empty()
            || token.access_token.len() > 16_384
        {
            return Err(Error::unavailable(
                "Workspace token exchange returned invalid token",
            ));
        }
        Ok((
            token.access_token,
            issued + std::time::Duration::from_secs(token.expires_in.min(3600)),
        ))
    }

    async fn lookup_user(
        &self,
        http: &DirectoryHttp,
        secret: &str,
        subject: &str,
        email: &str,
        origins: WorkspaceOrigins<'_>,
    ) -> Result<String> {
        let mut url =
            Url::parse(origins.admin).map_err(|_| Error::internal("invalid Admin SDK origin"))?;
        url.set_path(&format!("/admin/directory/v1/users/{}", subject));
        url.query_pairs_mut()
            .append_pair("fields", "id,customerId,primaryEmail,suspended");
        let user: DirectoryUser = http
            .json(http.get(url).bearer_auth(secret))
            .await
            .map_err(|_| Error::access_denied("Workspace user lookup failed"))?;
        let stable = user
            .id
            .ok_or_else(|| Error::access_denied("Workspace user has no stable ID"))?;
        if stable != subject || user.customer_id.as_deref() != Some(self.customer_id.as_str()) {
            return Err(Error::access_denied(
                "Workspace user identity or customer does not match",
            ));
        }
        if user.suspended != Some(false) {
            return Err(Error::access_denied("Workspace user is suspended"));
        }
        if user.primary_email.as_deref().map(str::to_ascii_lowercase)
            != Some(email.to_ascii_lowercase())
        {
            return Err(Error::access_denied(
                "Workspace user email does not match verified identity",
            ));
        }
        Ok(stable)
    }

    async fn direct_groups(
        &self,
        http: &DirectoryHttp,
        secret: &str,
        user: &str,
        origins: WorkspaceOrigins<'_>,
    ) -> Result<Vec<String>> {
        let mut url =
            Url::parse(origins.admin).map_err(|_| Error::internal("invalid Admin SDK origin"))?;
        url.set_path("/admin/directory/v1/groups");
        url.query_pairs_mut()
            .append_pair("userKey", user)
            .append_pair("domain", &self.domain)
            .append_pair("fields", "nextPageToken,groups(id,email)");
        let mut out = Vec::new();
        self.pages::<DirectoryGroups>(http, secret, &url, &mut out)
            .await?;
        Ok(out)
    }

    async fn transitive_groups(
        &self,
        http: &DirectoryHttp,
        secret: &str,
        user: &str,
        origins: WorkspaceOrigins<'_>,
    ) -> Result<Vec<String>> {
        let mut url = Url::parse(origins.cloud)
            .map_err(|_| Error::internal("invalid Cloud Identity origin"))?;
        url.set_path("/v1/groups/-/memberships:searchTransitiveGroups");
        // The input address was matched against users.get by immutable ID. safe_mailbox
        // forbids quotes and escapes before interpolation into the CEL string literal.
        url.query_pairs_mut().append_pair("query", &format!("member_key_id == '{user}' && 'cloudidentity.googleapis.com/groups.discussion_forum' in labels && parent == 'customers/{}'", self.customer_id));
        let mut out = Vec::new();
        self.pages::<CloudPage>(http, secret, &url, &mut out)
            .await?;
        Ok(out)
    }

    async fn pages<P: GroupPage>(
        &self,
        http: &DirectoryHttp,
        bearer: &str,
        base: &Url,
        out: &mut Vec<String>,
    ) -> Result<()> {
        let mut next = None::<String>;
        let mut rows = 0;
        for _ in 0..MAX_PAGES {
            let mut url = base.clone();
            if let Some(token) = next.take() {
                url.query_pairs_mut().append_pair("pageToken", &token);
            }
            let page: P = http.json(http.get(url).bearer_auth(bearer)).await?;
            let before = out.len();
            next = page.collect(out, &self.domain)?;
            rows += (out.len() - before) / 2;
            if rows > MAX_GROUPS {
                return Err(Error::unavailable("Workspace membership limit exceeded"));
            }
            if next.as_deref().is_none_or(str::is_empty) {
                return Ok(());
            }
            if next.as_ref().is_some_and(|t| t.len() > 4096) {
                return Err(Error::unavailable("invalid Workspace continuation"));
            }
        }
        Err(Error::unavailable("Workspace pagination limit exceeded"))
    }
}

fn safe_mailbox(email: &str) -> bool {
    email.len() <= 254
        && email.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty()
                && !domain.is_empty()
                && local
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
                && domain
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
        })
}
fn mailbox_in(email: &str, domain: &str) -> bool {
    safe_mailbox(email)
        && email
            .rsplit_once('@')
            .is_some_and(|(_, d)| d.eq_ignore_ascii_case(domain))
}
fn verified_identity(input: VerifiedInput<'_>) -> Result<(String, String, Option<String>)> {
    match input {
        VerifiedInput::Oidc(claims) => {
            let sub = claims
                .get("sub")
                .and_then(Value::as_str)
                .filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
                .ok_or_else(|| Error::access_denied("verified Google subject is missing"))?;
            let email = claims
                .get("email")
                .and_then(Value::as_str)
                .filter(|v| !v.is_empty())
                .ok_or_else(|| Error::access_denied("verified Google email is missing"))?;
            if claims.get("email_verified").and_then(Value::as_bool) != Some(true) {
                return Err(Error::access_denied("Google email is not verified"));
            }
            let hd = claims
                .get("hd")
                .and_then(Value::as_str)
                .filter(|v| !v.is_empty())
                .map(str::to_owned);
            Ok((sub.to_owned(), email.to_owned(), hd))
        }
        VerifiedInput::Saml(_) => Err(Error::bad_parameter(
            "Workspace SAML group resolution is not supported",
        )),
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DirectoryUser {
    id: Option<String>,
    customer_id: Option<String>,
    primary_email: Option<String>,
    suspended: Option<bool>,
}
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DirectoryGroups {
    #[serde(default)]
    groups: Vec<DirectoryGroup>,
    next_page_token: Option<String>,
}
#[derive(Debug, Deserialize)]
struct DirectoryGroup {
    id: String,
    email: String,
}
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CloudPage {
    #[serde(default)]
    memberships: Vec<CloudMembership>,
    next_page_token: Option<String>,
}
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CloudMembership {
    group: String,
    group_key: EntityKey,
}
#[derive(Debug, Deserialize)]
struct EntityKey {
    id: String,
    #[serde(default)]
    namespace: String,
}

trait GroupPage: serde::de::DeserializeOwned {
    fn collect(self, out: &mut Vec<String>, domain: &str) -> Result<Option<String>>;
}
fn add_group(out: &mut Vec<String>, id: String, mut email: String, domain: &str) -> Result<()> {
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        || !mailbox_in(&email, domain)
    {
        return Err(Error::access_denied(
            "invalid Workspace group identity or domain",
        ));
    }
    email.make_ascii_lowercase();
    out.extend([id, email]);
    Ok(())
}
impl GroupPage for DirectoryGroups {
    fn collect(self, out: &mut Vec<String>, domain: &str) -> Result<Option<String>> {
        for group in self.groups {
            add_group(out, group.id, group.email, domain)?;
        }
        Ok(self.next_page_token)
    }
}
impl GroupPage for CloudPage {
    fn collect(self, out: &mut Vec<String>, domain: &str) -> Result<Option<String>> {
        for group in self.memberships {
            let id = group
                .group
                .strip_prefix("groups/")
                .ok_or_else(|| Error::access_denied("invalid Cloud Identity group resource"))?;
            if !group.group_key.namespace.is_empty() {
                return Err(Error::access_denied("unexpected Cloud Identity namespace"));
            }
            add_group(out, id.to_owned(), group.group_key.id, domain)?;
        }
        Ok(self.next_page_token)
    }
}

#[cfg(test)]
mod tests {
    type TestResult = pw_test_support::TestResult;

    /// Real HTTP + signed service-account assertions; no Google credentials or DNS.
    async fn fixture(
        mode: WorkspaceMembershipMode,
        revoked: bool,
        last_status: u16,
        ttl: u64,
    ) -> pw_test_support::TestResult<Result<Vec<String>>> {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
        let origin = format!("http://{}", listener.local_addr()?);
        let oauth = format!("{origin}/token");
        let spec = WorkspaceSpec {
            domain: "example.com".into(),
            customer_id: "C123".into(),
            membership_mode: mode,
            delegated_admin: "admin@example.com".into(),
            service_account_email: "reader@fixture.iam.gserviceaccount.com".into(),
            delegated_credential: SecretRef::new("env:WORKSPACE_KEY")?,
        };
        let issuer = spec.service_account_email.clone();
        let aud = oauth.clone();
        let task = tokio::spawn(async move {
            use base64::Engine;
            for step in 0..if ttl == 0 { 1 } else { 4 } {
                let (stream, _) = listener.accept().await?;
                let mut reader = BufReader::new(stream);
                let mut request = String::new();
                reader.read_line(&mut request).await?;
                let mut length = 0;
                let mut authorized = false;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).await?;
                    if line.trim().is_empty() {
                        break;
                    }
                    let lower = line.to_ascii_lowercase();
                    if let Some(n) = lower.strip_prefix("content-length:") {
                        length = n.trim().parse()?;
                    }
                    if lower.trim() == "authorization: bearer fixture" {
                        authorized = true;
                    }
                }
                let status = if step == 3 { last_status } else { 200 };
                let body = match step {
                    0 => {
                        assert!(request.starts_with("POST /token "));
                        let mut bytes = vec![0; length];
                        reader.read_exact(&mut bytes).await?;
                        let jwt = form_urlencoded::parse(&bytes).find(|(k, _)| k == "assertion").ok_or("missing assertion")?.1;
                        let payload = jwt.split('.').nth(1).ok_or("missing JWT payload")?;
                        let claims: Value = serde_json::from_slice(&base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload)?)?;
                        assert_eq!(claims["iss"], issuer);
                        assert_eq!(claims["sub"], "admin@example.com");
                        assert_eq!(claims["aud"], aud);
                        let scope = claims["scope"].as_str().ok_or("missing scope")?;
                        assert!(scope.contains("/auth/admin.directory.user.readonly"));
                        assert_eq!(scope.contains("/auth/cloud-identity.groups.readonly"), mode == WorkspaceMembershipMode::Transitive);
                        json!({"access_token":"fixture","token_type":"Bearer","expires_in":ttl})
                    }
                    1 => {
                        assert!(authorized && request.starts_with("GET /admin/directory/v1/users/1234?"));
                        json!({"id":"1234","customerId":"C123","primaryEmail":"member@example.com","suspended":false})
                    }
                    _ => {
                        assert!(authorized);
                        let url = Url::parse(&format!("http://fixture{}", request.split_ascii_whitespace().nth(1).ok_or("missing path")?))?;
                        let query = url.query_pairs().collect::<std::collections::BTreeMap<_, _>>();
                        if step == 3 { assert_eq!(query.get("pageToken").map(|x|x.as_ref()), Some("next")); }
                        let mut page = if mode == WorkspaceMembershipMode::Direct {
                            assert_eq!(url.path(), "/admin/directory/v1/groups");
                            assert_eq!(query.get("userKey").map(|s|s.as_ref()), Some("1234"));
                            json!({"groups":[]})
                        } else {
                            assert_eq!(url.path(), "/v1/groups/-/memberships:searchTransitiveGroups");
                            let filter = query.get("query").ok_or("missing query")?;
                            assert!(filter.contains("member@example.com") && filter.contains("customers/C123") && filter.contains("in labels"));
                            if step == 3 && !revoked { json!({"memberships":[{"group":"groups/nested","groupKey":{"id":"Nested@Example.com"},"relationType":"INDIRECT"}]}) }
                            else { json!({"memberships":[]}) }
                        };
                        if step == 2 { page["nextPageToken"] = json!("next"); }
                        page
                    }
                }.to_string();
                reader.get_mut().write_all(format!("HTTP/1.1 {status} Fixture\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).await?;
            }
            TestResult::Ok(())
        });
        let key = json!({"client_email":spec.service_account_email,"private_key":include_str!("../../../../vendor/saml-rs/tests/fixtures/key/idp/provider_matrix_privkey.pkcs8.pem")}).to_string();
        let claims = json!({"sub":"1234","hd":"example.com","email":"member@example.com","email_verified":true});
        let http = DirectoryHttp::new(true)?;
        let origins = WorkspaceOrigins {
            admin: &origin,
            cloud: &origin,
            oauth: &oauth,
        };
        let mut foreign = claims.clone();
        foreign["hd"] = json!("outside.example");
        assert!(matches!(
            spec.groups_at(&http, &key, VerifiedInput::Oidc(&foreign), origins)
                .await,
            Err(Error::AccessDenied(_))
        ));
        let groups = spec
            .groups_at(&http, &key, VerifiedInput::Oidc(&claims), origins)
            .await;
        if last_status == 200 && ttl > 0 {
            if let Err(error) = groups {
                task.abort();
                return Err(error.into());
            }
        }
        tokio::time::timeout(std::time::Duration::from_secs(3), task).await???;
        Ok(groups)
    }

    #[tokio::test]
    async fn nested_membership_requires_complete_current_transitive_evidence() -> TestResult {
        use WorkspaceMembershipMode::{Direct, Transitive};
        assert!(fixture(Direct, false, 200, 300).await??.is_empty());
        assert_eq!(
            fixture(Transitive, false, 200, 300).await??,
            ["nested", "nested@example.com"]
        );
        assert!(fixture(Transitive, true, 200, 300).await??.is_empty());
        assert!(fixture(Transitive, false, 403, 300).await?.is_err());
        assert!(fixture(Transitive, false, 200, 0).await?.is_err());
        Ok(())
    }
    use super::*;
    use serde_json::json;

    #[test]
    fn google_identity_requires_verified_numeric_subject_and_hosted_domain() {
        let claims = json!({"sub":"12345","email":"alice@example.com","email_verified":true,"hd":"example.com"});
        let identity = verified_identity(VerifiedInput::Oidc(&claims));
        assert!(identity.as_ref().is_ok_and(|value| value.0 == "12345"));
        let unverified = json!({"sub":"12345","email":"alice@example.com","email_verified":false,"hd":"example.com"});
        assert!(verified_identity(VerifiedInput::Oidc(&unverified)).is_err());
        let non_numeric = json!({"sub":"pairwise","email":"alice@example.com","email_verified":true,"hd":"example.com"});
        assert!(verified_identity(VerifiedInput::Oidc(&non_numeric)).is_err());
    }

    #[test]
    fn workspace_validation_rejects_non_google_and_saml() {
        let credential = SecretRef::new("env:WORKSPACE_KEY").ok();
        assert!(credential.is_some());
        let Some(credential) = credential else { return };
        let spec = WorkspaceSpec {
            customer_id: "C0123".to_owned(),
            domain: "example.com".to_owned(),
            delegated_credential: credential,
            service_account_email: "reader@example.iam.gserviceaccount.com".to_owned(),
            delegated_admin: "admin@example.com".to_owned(),
            membership_mode: WorkspaceMembershipMode::Direct,
        };
        assert!(spec.validate("https://accounts.google.com", false).is_ok());
        assert!(spec.validate("https://accounts.google.com", true).is_err());
        assert!(spec.validate("https://evil.example", false).is_err());
    }
}
