//! OIDC ID-token verification: discovery, JWKS, signature/claims validation (Requirement 16.2, 16.4).
//!
//! Authorization-code flow only. The ID token is verified against the IdP's JWKS (discovered from
//! `<issuer>/.well-known/openid-configuration`). Every string/string-array claim is then surfaced
//! into [`Traits`] so [`crate::map_roles`] can map any claim (not just `groups`) to roles.

use base64::Engine;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{decode, decode_header, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use pw_errs::{Error, Result};
use pw_identity::Traits;
use reqwest::redirect::{Attempt, Policy};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientAuthentication {
    ClientSecretBasic,
    ClientSecretPost,
}

pub struct TokenExchangeRequest<'a> {
    pub endpoint: &'a str,
    pub authentication: ClientAuthentication,
    pub client_id: &'a str,
    pub client_secret: &'a str,
    pub code: &'a str,
    pub redirect_uri: &'a str,
    pub pkce_verifier: Option<&'a str>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenExchangeResponse {
    pub id_token: String,
    pub access_token: Option<String>,
}

// OAuth Basic uses form-encoded UTF-8 components before HTTP Basic, not
// the raw client ID and secret (RFC 6749 §2.3.1).
struct BasicComponent<'a>(&'a str);

impl std::fmt::Display for BasicComponent<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for part in form_urlencoded::byte_serialize(self.0.as_bytes()) {
            f.write_str(part)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct Discovery {
    pub endpoints: OidcEndpoints,
    pub token_endpoint_auth_methods: Vec<String>,
}

#[derive(Clone)]
pub struct ProviderClient {
    client: reqwest::Client,
    max_response_bytes: usize,
    jwks_cache: Arc<Mutex<HashMap<String, JwksCacheEntry>>>,
    jwks_ttl: Duration,
}

#[derive(Clone)]
struct JwksCacheEntry {
    set: JwkSet,
    fetched_at: Instant,
}
#[derive(Deserialize)]
struct DiscoveryDocument {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    #[serde(default)]
    userinfo_endpoint: Option<String>,
    #[serde(default)]
    end_session_endpoint: Option<String>,
    #[serde(default)]
    token_endpoint_auth_methods_supported: Vec<String>,
}

pub(crate) fn with_deployment_roots(mut builder: reqwest::ClientBuilder) -> Result<reqwest::ClientBuilder> {
    if let Some(path) = std::env::var_os("PATHWARD_IDP_CA_FILE") {
        let bytes = std::fs::read(path).map_err(|_| Error::bad_parameter("cannot read SSO CA bundle"))?;
        let roots = reqwest::Certificate::from_pem_bundle(&bytes)
            .map_err(|_| Error::bad_parameter("invalid SSO CA bundle"))?;
        if roots.is_empty() {
            return Err(Error::bad_parameter("SSO CA bundle contains no certificates"));
        }
        for root in roots {
            builder = builder.add_root_certificate(root);
        }
    }
    Ok(builder)
}

impl ProviderClient {
    pub fn new(test_mode: bool) -> Result<Self> {
        Self::build(test_mode, true)
    }
    /// OAuth secrets and membership bearer credentials must not follow redirects.
    pub fn github(test_mode: bool) -> Result<Self> {
        Self::build(test_mode, false)
    }
    // Both protocol and directory clients use the deployment trust bundle, not peer-supplied roots.
    fn build(test_mode: bool, follow: bool) -> Result<Self> {
        let redirect = Policy::custom(move |attempt: Attempt<'_>| {
            if !follow {
                return attempt.stop();
            }
            if attempt.previous().len() >= 3 {
                return attempt.stop();
            }
            if !attempt.previous().first().is_some_and(|start| {
                start.origin() == attempt.url().origin()
                    && attempt.url().username().is_empty()
                    && attempt.url().password().is_none()
            }) {
                return attempt.error("SSO redirect left its configured authority");
            }
            if !test_mode && attempt.url().scheme() != "https" {
                return attempt.error("OIDC redirect changed to a non-HTTPS URL");
            }
            attempt.follow()
        });
        let builder = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(2))
            .timeout(Duration::from_secs(5))
            .redirect(redirect)
            .https_only(!test_mode);
        let client = with_deployment_roots(builder)?
            .build()
            .map_err(|_| Error::internal("build OIDC HTTP client"))?;
        Ok(Self {
            client,
            max_response_bytes: MAX_RESPONSE_BYTES,
            jwks_cache: Arc::new(Mutex::new(HashMap::new())),
            jwks_ttl: Duration::from_secs(300),
        })
    }

    #[cfg(test)]
    fn with_limit(test_mode: bool, max_response_bytes: usize) -> Result<Self> {
        let mut client = Self::new(test_mode)?;
        client.max_response_bytes = max_response_bytes;
        Ok(client)
    }

    pub async fn discover(&self, issuer: &str) -> Result<Discovery> {
        let url = format!(
            "{}/.well-known/openid-configuration",
            issuer.trim_end_matches('/')
        );
        let document: DiscoveryDocument = self.get_json(&url, "OIDC discovery").await?;
        if document.issuer != issuer {
            return Err(Error::bad_parameter("OIDC discovery issuer mismatch"));
        }
        Ok(Discovery {
            endpoints: OidcEndpoints {
                authorization_endpoint: document.authorization_endpoint,
                token_endpoint: document.token_endpoint,
                jwks_uri: document.jwks_uri,
                userinfo_endpoint: document.userinfo_endpoint,
                end_session_endpoint: document.end_session_endpoint,
            },
            token_endpoint_auth_methods: document.token_endpoint_auth_methods_supported,
        })
    }

    fn token_request(&self, request: TokenExchangeRequest<'_>) -> reqwest::RequestBuilder {
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", request.code),
            ("redirect_uri", request.redirect_uri),
        ];
        if matches!(
            request.authentication,
            ClientAuthentication::ClientSecretPost
        ) {
            form.push(("client_id", request.client_id));
            form.push(("client_secret", request.client_secret));
        }
        if let Some(verifier) = request.pkce_verifier {
            form.push(("code_verifier", verifier));
        }
        let mut request_builder = self.client.post(request.endpoint).form(&form);
        if matches!(
            request.authentication,
            ClientAuthentication::ClientSecretBasic
        ) {
            request_builder = request_builder.basic_auth(
                BasicComponent(request.client_id),
                Some(BasicComponent(request.client_secret)),
            );
        }
        request_builder
    }

    pub async fn exchange_code(&self, request: TokenExchangeRequest<'_>) -> Result<String> {
        self.exchange_code_with_access_token(request)
            .await
            .map(|response| response.id_token)
    }

    pub async fn exchange_code_with_access_token(
        &self,
        request: TokenExchangeRequest<'_>,
    ) -> Result<TokenExchangeResponse> {
        let request_builder = self.token_request(request);
        let response = request_builder
            .send()
            .await
            .map_err(|_| Error::unavailable("OIDC token endpoint unavailable"))?;
        let value: serde_json::Value = self.decode_response(response, "OIDC token").await?;
        let id_token = value
            .get("id_token")
            .and_then(|token| token.as_str())
            .map(str::to_string)
            .ok_or_else(|| Error::access_denied("OIDC token response omitted ID token"))?;
        let access_token = value
            .get("access_token")
            .and_then(|token| token.as_str())
            .map(str::to_string);
        Ok(TokenExchangeResponse { id_token, access_token })
    }

    pub async fn fetch_userinfo(
        &self,
        endpoint: &str,
        access_token: &str,
    ) -> Result<serde_json::Value> {
        let response = self
            .client
            .get(endpoint)
            .bearer_auth(access_token)
            .send()
            .await
            .map_err(|_| Error::unavailable("OIDC UserInfo endpoint unavailable"))?;
        self.decode_response(response, "OIDC UserInfo").await
    }

    pub fn github_endpoints(server: &str) -> Result<(String, String, String)> {
        let base = reqwest::Url::parse(&format!("https://{}", server.trim_end_matches('/')))
            .map_err(|_| Error::bad_parameter("invalid GitHub server URL"))?;
        if base.scheme() != "https"
            || base.host_str().is_none()
            || base.username() != ""
            || base.password().is_some()
            || base.query().is_some()
            || base.fragment().is_some()
        {
            return Err(Error::bad_parameter(
                "GitHub server must be an HTTPS origin",
            ));
        }
        let path = base.path().trim_end_matches('/');
        let web = format!("{}{}", base.origin().ascii_serialization(), path);
        let auth = format!("{web}/login/oauth/authorize");
        let token = format!("{web}/login/oauth/access_token");
        let api = if base.origin().ascii_serialization() == "https://github.com" && path.is_empty()
        {
            "https://api.github.com".to_string()
        } else {
            format!("{web}/api/v3")
        };
        Ok((auth, token, api))
    }

    pub async fn github_exchange_at(
        &self,
        endpoint: &str,
        client_id: &str,
        client_secret: &str,
        code: &str,
        redirect_uri: &str,
    ) -> Result<String> {
        let response = self
            .client
            .post(endpoint)
            .header(reqwest::header::ACCEPT, "application/json")
            .form(&[
                ("client_id", client_id),
                ("client_secret", client_secret),
                ("code", code),
                ("redirect_uri", redirect_uri),
            ])
            .send()
            .await
            .map_err(|_| Error::unavailable("GitHub token endpoint unavailable"))?;
        let value: serde_json::Value = self.decode_response(response, "GitHub token").await?;
        value
            .get("access_token")
            .and_then(|token| token.as_str())
            .map(str::to_string)
            .ok_or_else(|| Error::access_denied("GitHub token response omitted access token"))
    }

    pub async fn github_get_page<T: DeserializeOwned>(
        &self,
        uri: &str,
        token: &str,
        expected_origin: &str,
    ) -> Result<(T, Option<String>)> {
        let url = reqwest::Url::parse(uri)
            .map_err(|_| Error::bad_parameter("GitHub continuation URL is malformed"))?;
        let origin = reqwest::Url::parse(expected_origin)
            .map_err(|_| Error::bad_parameter("GitHub API origin is malformed"))?;
        let expected_path = origin.path().trim_end_matches('/');
        if url.origin() != origin.origin()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
            || !(url.path() == expected_path
                || url
                    .path()
                    .strip_prefix(expected_path)
                    .is_some_and(|suffix| suffix.starts_with('/')))
        {
            return Err(Error::access_denied(
                "GitHub pagination left the registered API origin",
            ));
        }
        let response = self
            .client
            .get(url)
            .bearer_auth(token)
            .header(reqwest::header::ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .send()
            .await
            .map_err(|_| Error::unavailable("GitHub API unavailable"))?;
        if response.headers().contains_key("X-GitHub-SSO") {
            return Err(Error::unavailable(
                "GitHub membership read is restricted; approve the organization SSO authorization",
            ));
        }
        if response.status().as_u16() == 429
            || (response.status().as_u16() == 403
                && (response
                    .headers()
                    .get("x-ratelimit-remaining")
                    .is_some_and(|v| v == "0")
                    || response.headers().contains_key("retry-after")))
        {
            return Err(Error::unavailable(
                "GitHub membership rate limit reached; retry after quota reset",
            ));
        }
        if response.status().as_u16() == 403 {
            return Err(Error::access_denied(
                "GitHub membership restricted; verify read:org scope and organization visibility",
            ));
        }
        let mut next = None;
        for header in response.headers().get_all(reqwest::header::LINK) {
            let value = header
                .to_str()
                .map_err(|_| Error::bad_parameter("invalid GitHub Link header"))?;
            if let Some(uri) = Self::parse_github_next_link(value)? {
                if next.replace(uri).is_some() {
                    return Err(Error::bad_parameter("ambiguous GitHub continuation"));
                }
            }
        }
        let value = self.decode_response(response, "GitHub API").await?;
        Ok((value, next))
    }

    fn parse_github_next_link(value: &str) -> Result<Option<String>> {
        let invalid = || Error::bad_parameter("malformed GitHub pagination Link header");
        let mut next = None;
        for part in value.split(',') {
            let mut fields = part.split(';');
            let target = fields
                .next()
                .and_then(|s| s.trim().strip_prefix('<'))
                .and_then(|s| s.strip_suffix('>'))
                .ok_or_else(invalid)?;
            let mut relation = None;
            for field in fields {
                let (key, val) = field.trim().split_once('=').ok_or_else(invalid)?;
                if key.trim().eq_ignore_ascii_case("rel") {
                    let val = val.trim();
                    let val = if val.starts_with('"') {
                        val.strip_prefix('"')
                            .and_then(|v| v.strip_suffix('"'))
                            .ok_or_else(invalid)?
                    } else {
                        val
                    };
                    if val.contains('"') || relation.replace(val).is_some() {
                        return Err(invalid());
                    }
                }
            }
            let rel = relation.filter(|s| !s.is_empty()).ok_or_else(invalid)?;
            if !rel
                .split_ascii_whitespace()
                .all(|r| matches!(r, "next" | "prev" | "last" | "first"))
            {
                return Err(invalid());
            }
            reqwest::Url::parse(target).map_err(|_| invalid())?;
            if rel.split_ascii_whitespace().any(|r| r == "next") {
                if next.replace(target.to_string()).is_some() {
                    return Err(invalid());
                }
            }
        }
        Ok(next)
    }

    pub async fn fetch_text(&self, uri: &str, operation: &str) -> Result<String> {
        let response = self
            .client
            .get(uri)
            .send()
            .await
            .map_err(|_| Error::unavailable(format!("{operation} unavailable")))?;
        let bytes = self.response_bytes(response, operation).await?;
        String::from_utf8(bytes.to_vec())
            .map_err(|_| Error::bad_parameter(format!("{operation} was not UTF-8")))
    }

    pub async fn fetch_jwks(&self, uri: &str) -> Result<JwkSet> {
        let mut cache = self.jwks_cache.lock().await;
        if cache
            .get(uri)
            .is_some_and(|entry| entry.fetched_at.elapsed() < self.jwks_ttl)
        {
            return cache
                .get(uri)
                .map(|entry| entry.set.clone())
                .ok_or_else(|| Error::internal("OIDC JWKS cache entry disappeared while locked"));
        }
        let set: JwkSet = self.get_json(uri, "OIDC JWKS").await?;
        cache.insert(
            uri.to_string(),
            JwksCacheEntry {
                set: set.clone(),
                fetched_at: Instant::now(),
            },
        );
        Ok(set)
    }

    pub async fn jwks_for_token(&self, uri: &str, token: &str) -> Result<JwkSet> {
        let kid = decode_header(token)
            .map_err(|_| Error::bad_parameter("ID token header is malformed"))?
            .kid
            .ok_or_else(|| Error::bad_parameter("ID token has no kid"))?;
        let set = self.fetch_jwks(uri).await?;
        if set.find(&kid).is_some() {
            return Ok(set);
        }
        let mut cache = self.jwks_cache.lock().await;
        if cache
            .get(uri)
            .is_some_and(|entry| entry.set.find(&kid).is_some())
        {
            return cache
                .get(uri)
                .map(|entry| entry.set.clone())
                .ok_or_else(|| Error::internal("OIDC JWKS cache entry disappeared while locked"));
        }
        let refreshed: JwkSet = self.get_json(uri, "OIDC JWKS").await?;
        cache.insert(
            uri.to_string(),
            JwksCacheEntry {
                set: refreshed.clone(),
                fetched_at: Instant::now(),
            },
        );
        Ok(refreshed)
    }

    async fn get_json<T: DeserializeOwned>(&self, uri: &str, category: &str) -> Result<T> {
        let response = self
            .client
            .get(uri)
            .send()
            .await
            .map_err(|_| Error::unavailable(format!("{category} endpoint unavailable")))?;
        self.decode_response(response, category).await
    }

    async fn response_bytes(
        &self,
        mut response: reqwest::Response,
        category: &str,
    ) -> Result<Vec<u8>> {
        if !response.status().is_success() {
            return Err(Error::unavailable(format!(
                "{category} endpoint returned {}",
                response.status().as_u16()
            )));
        }
        if response
            .content_length()
            .is_some_and(|length| length > self.max_response_bytes as u64)
        {
            return Err(Error::bad_parameter(format!(
                "{category} response exceeds size limit"
            )));
        }
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| Error::unavailable(format!("{category} response interrupted")))?
        {
            if body.len().saturating_add(chunk.len()) > self.max_response_bytes {
                return Err(Error::bad_parameter(format!(
                    "{category} response exceeds size limit"
                )));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }

    async fn decode_response<T: DeserializeOwned>(
        &self,
        response: reqwest::Response,
        category: &str,
    ) -> Result<T> {
        let body = self.response_bytes(response, category).await?;
        serde_json::from_slice(&body)
            .map_err(|_| Error::bad_parameter(format!("{category} response is malformed")))
    }
}

/// The IdP endpoints needed for the authorization-code flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcEndpoints {
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    pub userinfo_endpoint: Option<String>,
    pub end_session_endpoint: Option<String>,
}

/// Percent-encode a query-parameter value (RFC 3986 unreserved are left as-is).
fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// A pinned signer for one connector revision. No key lookup during login.
pub struct RequestSigner {
    header: Header,
    key: EncodingKey,
}

impl RequestSigner {
    pub fn new(kid: &str, algorithm: &str, pem: &str) -> Result<Self> {
        let (algorithm, key) = match algorithm {
            "RS256" => (Algorithm::RS256, EncodingKey::from_rsa_pem(pem.as_bytes())),
            "ES256" => (Algorithm::ES256, EncodingKey::from_ec_pem(pem.as_bytes())),
            _ => return Err(Error::bad_parameter("unsupported request signing algorithm")),
        };
        let key = key.map_err(|_| Error::bad_parameter("invalid request signing key"))?;
        let mut header = Header::new(algorithm);
        header.typ = Some("oauth-authz-req+jwt".to_owned());
        header.kid = Some(kid.to_owned());
        Ok(Self { header, key })
    }

    pub fn sign(&self, claims: &serde_json::Value) -> Result<String> {
        encode(&self.header, claims, &self.key).map_err(|_| Error::internal("sign OIDC request object"))
    }
}

/// Build the IdP authorization-code redirect URL (`response_type=code`).
pub fn authorization_url(
    authorization_endpoint: &str,
    client_id: &str,
    redirect_uri: &str,
    scopes: &str,
    state: &str,
    nonce: &str,
    pkce_verifier: &str,
) -> String {
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(ring::digest::digest(
        &ring::digest::SHA256,
        pkce_verifier.as_bytes(),
    ));
    format!(
        "{authorization_endpoint}?response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&nonce={}&code_challenge={}&code_challenge_method=S256",
        percent_encode(client_id),
        percent_encode(redirect_uri),
        percent_encode(scopes),
        percent_encode(state),
        percent_encode(nonce),
        percent_encode(&challenge),
    )
}

/// Verify an ID token's signature and standard claims against `jwks`, returning its claims.
pub fn verify_id_token(
    token: &str,
    jwks: &JwkSet,
    issuer: &str,
    audiences: &[String],
    allowed_algorithms: &[Algorithm],
) -> Result<serde_json::Value> {
    let header =
        decode_header(token).map_err(|e| Error::bad_parameter(format!("id token header: {e}")))?;
    let kid = header
        .kid
        .ok_or_else(|| Error::bad_parameter("id token has no kid"))?;
    if !allowed_algorithms.contains(&header.alg)
        || matches!(
            header.alg,
            Algorithm::HS256 | Algorithm::HS384 | Algorithm::HS512
        )
    {
        return Err(Error::access_denied(
            "ID token signing algorithm is not allowed",
        ));
    }
    let jwk = jwks
        .find(&kid)
        .ok_or_else(|| Error::access_denied("id token kid not in JWKS"))?;
    let key = DecodingKey::from_jwk(jwk)
        .map_err(|e| Error::internal(format!("jwk decoding key: {e}")))?;
    let mut validation = Validation::new(header.alg);
    // The header algorithm was admitted above. Verify with that algorithm alone:
    // jsonwebtoken requires every algorithm in one Validation to match the key family.
    validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
    validation.validate_nbf = true;
    validation.set_issuer(&[issuer]);
    if audiences.is_empty() {
        return Err(Error::bad_parameter("OIDC client has no trusted audience"));
    }
    validation.set_audience(audiences);
    let data = decode::<serde_json::Value>(token, &key, &validation)
        .map_err(|e| Error::access_denied(format!("id token verify: {e}")))?;
    if data.claims["iss"].as_str() != Some(issuer) {
        return Err(Error::access_denied("ID token issuer mismatch"));
    }
    // JWT audience validation requires only one match. OIDC also checks the
    // authorized party and disallows additional audiences the client does not trust.
    let trusted = |value: &str| audiences.iter().any(|audience| audience == value);
    let recipients = data.claims["aud"].as_array();
    if recipients.is_some_and(|list| {
        list.iter().any(|aud| !aud.as_str().is_some_and(trusted))
    }) {
        return Err(Error::access_denied("ID token contains an untrusted audience"));
    }
    match data.claims.get("azp") {
        Some(party) if !party.as_str().is_some_and(trusted) => {
            return Err(Error::access_denied("ID token authorized party mismatch"));
        }
        None if recipients.is_some_and(|list| list.len() > 1) => {
            return Err(Error::access_denied("ID token lacks an authorized party"));
        }
        _ => {}
    }
    Ok(data.claims)
}

/// Preserve only verified claims explicitly needed by connector mappings.
pub fn claims_to_traits(claims: &serde_json::Value, approved_claims: &BTreeSet<String>) -> Traits {
    const MAX_VALUES: usize = 32;
    const MAX_VALUE_BYTES: usize = 256;
    let mut traits = Traits::new();
    if let Some(map) = claims.as_object() {
        for (key, value) in map.iter().filter(|(key, _)| approved_claims.contains(*key)) {
            match value {
                serde_json::Value::String(value)
                    if !value.is_empty() && value.len() <= MAX_VALUE_BYTES =>
                {
                    traits.insert(key.clone(), vec![value.clone()]);
                }
                serde_json::Value::Array(values) => {
                    let strings = values
                        .iter()
                        .filter_map(|value| value.as_str())
                        .filter(|value| !value.is_empty() && value.len() <= MAX_VALUE_BYTES)
                        .take(MAX_VALUES)
                        .map(String::from)
                        .collect::<Vec<_>>();
                    if !strings.is_empty() {
                        traits.insert(key.clone(), strings);
                    }
                }
                _ => {}
            }
        }
    }
    traits
}

    #[test]
    fn claims_projection_bounds_values_and_arrays() {
        let approved = ["department".to_string()].into_iter().collect();
        let claims = serde_json::json!({
            "department": ["engineering", "x".repeat(257), "finance"]
        });
        let traits = claims_to_traits(&claims, &approved);
        assert_eq!(traits["department"], ["engineering", "finance"]);
    }

#[cfg(test)]
mod tests {
    use super::*;
    use pw_test_support::{required, TestResult};
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
    use std::io;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    const KID: &str = "test-key-1";

    fn b64url(b: &[u8]) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
    }

    /// Build (private_pem, jwk_json) for an ES256 key.
    fn make_key() -> TestResult<(String, serde_json::Value)> {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|_| io::Error::other("failed to generate OIDC test key"))?;
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
            .map_err(|_| io::Error::other("failed to parse OIDC test key"))?;
        let sec1 = key.public_key().as_ref(); // 0x04 || x || y
        let x = b64url(&sec1[1..33]);
        let y = b64url(&sec1[33..65]);
        let private_pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            base64::engine::general_purpose::STANDARD.encode(pkcs8.as_ref())
        );
        let jwk = serde_json::json!({
            "kty": "EC", "crv": "P-256", "x": x, "y": y,
            "use": "sig", "alg": "ES256", "kid": KID,
        });
        Ok((private_pem, jwk))
    }

    fn sign_token(private_pem: &str, claims: &serde_json::Value) -> TestResult<String> {
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
        header.kid = Some(KID.to_string());
        let key = jsonwebtoken::EncodingKey::from_ec_pem(private_pem.as_bytes())?;
        Ok(jsonwebtoken::encode(&header, claims, &key)?)
    }

    fn now_plus(secs: i64) -> TestResult<i64> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::SystemTime::UNIX_EPOCH)?
            .as_secs() as i64;
        Ok(now + secs)
    }

    #[test]
    fn verify_valid_token_and_map_claims_to_roles() -> TestResult {
        let (priv_pem, jwk) = make_key()?;
        let jwks: JwkSet = serde_json::from_value(serde_json::json!({"keys": [jwk]}))?;
        let claims = serde_json::json!({
            "sub": "alice", "iss": "https://idp.example.com", "aud": "client-1",
            "exp": now_plus(3600)?, "groups": ["engineering", "oncall"], "email": "alice@example.com",
        });
        let token = sign_token(&priv_pem, &claims)?;
        let verified = verify_id_token(
            &token,
            &jwks,
            "https://idp.example.com",
            &["client-1".to_string()],
            &[Algorithm::RS256, Algorithm::ES256],
        )?;
        assert_eq!(
            required(verified.get("sub"), "verified subject claim")?,
            "alice"
        );
        let approved_claims = BTreeSet::from(["groups".to_string()]);
        let traits = claims_to_traits(&verified, &approved_claims);
        assert_eq!(
            required(traits.get("groups"), "groups trait")?,
            &vec!["engineering", "oncall"]
        );
        let rules = vec![crate::ClaimMapping {
            claim: "groups".into(),
            value: "engineering".into(),
            roles: vec!["dev".into()],
        }];
        assert_eq!(crate::map_roles(&rules, &traits), vec!["dev"]);
        Ok(())
    }

    #[test]
    fn wrong_issuer_is_rejected() -> TestResult {
        let (priv_pem, jwk) = make_key()?;
        let jwks: JwkSet = serde_json::from_value(serde_json::json!({"keys": [jwk]}))?;
        let claims = serde_json::json!({
            "sub": "a", "iss": "https://evil.example.com", "aud": "client-1", "exp": now_plus(3600)?,
        });
        let token = sign_token(&priv_pem, &claims)?;
        assert!(verify_id_token(
            &token,
            &jwks,
            "https://idp.example.com",
            &["client-1".into()],
            &[Algorithm::ES256],
        )
        .is_err());
        Ok(())
    }

    #[test]
    fn signed_token_must_belong_to_the_enrolled_client() -> TestResult {
        let (key, jwk) = make_key()?;
        let jwks = serde_json::from_value(serde_json::json!({"keys": [jwk]}))?;
        let mut claims = serde_json::json!({
            "sub": "alice", "iss": "issuer", "aud": "client", "exp": now_plus(60)?
        });
        let verify = |token: &str| {
            verify_id_token(token, &jwks, "issuer", &["client".into()], &[Algorithm::ES256])
        };
        claims["azp"] = "other".into();
        assert!(verify(&sign_token(&key, &claims)?).is_err());
        claims["azp"] = "client".into();
        assert!(verify(&sign_token(&key, &claims)?).is_ok());
        for claim in ["iss", "aud", "sub"] {
            let mut missing = claims.clone();
            required(missing.as_object_mut(), "claims object")?.remove(claim);
            assert!(verify(&sign_token(&key, &missing)?).is_err());
        }
        claims["aud"] = serde_json::json!(["client", "untrusted"]);
        assert!(verify(&sign_token(&key, &claims)?).is_err());
        Ok(())
    }

    #[test]
    fn unknown_key_and_disallowed_algorithm_are_rejected() -> TestResult {
        let (priv_pem, _jwk) = make_key()?;
        let (_other_pem, mut other_jwk) = make_key()?;
        other_jwk["kid"] = serde_json::json!("different-kid");
        let jwks: JwkSet = serde_json::from_value(serde_json::json!({"keys": [other_jwk]}))?;
        let claims = serde_json::json!({"sub":"a","iss":"i","aud":"c","exp":now_plus(60)?});
        let token = sign_token(&priv_pem, &claims)?;
        assert!(verify_id_token(&token, &jwks, "i", &["c".into()], &[Algorithm::ES256],).is_err());
        assert!(verify_id_token(&token, &jwks, "i", &["c".into()], &[Algorithm::RS256]).is_err());
        Ok(())
    }

    #[test]
    fn authorization_url_encodes_params() {
        let url = authorization_url(
            "https://idp.example.com/authorize",
            "client-1",
            "https://proxy.example.com/web/sso/oidc/default/callback",
            "openid email groups",
            "state-abc",
            "nonce-xyz",
            "pkce-verifier",
        );
        assert!(url.starts_with("https://idp.example.com/authorize?response_type=code"));
        assert!(url.contains("client_id=client-1"));
        assert!(url.contains("scope=openid%20email%20groups"));
        assert!(url.contains("state=state-abc"));
        assert!(url.contains("nonce=nonce-xyz"));
        assert!(url.contains("code_challenge_method=S256"));
    }

    #[test]
    fn okta_token_authentication_encodes_each_credential_exactly_once() -> TestResult {
        let client = ProviderClient::new(false)?;
        for authentication in [ClientAuthentication::ClientSecretBasic, ClientAuthentication::ClientSecretPost] {
            let request = client.token_request(TokenExchangeRequest {
                endpoint: "https://org.test/oauth2/default/v1/token",
                authentication,
                client_id: "id:1",
                client_secret: "test+ /%",
                code: "code",
                redirect_uri: "https://pw.test/callback",
                pkce_verifier: Some("proof"),
            }).build()?;
            let bytes = request.body().and_then(reqwest::Body::as_bytes)
                .ok_or_else(|| io::Error::other("missing form body"))?;
            let fields: HashMap<_, _> = form_urlencoded::parse(bytes).collect();
            let auth = request.headers().get(reqwest::header::AUTHORIZATION);
            assert_eq!(fields.get("code_verifier").map(|v| v.as_ref()), Some("proof"));
            match authentication {
                ClientAuthentication::ClientSecretBasic => {
                    let header = auth.ok_or_else(|| io::Error::other("missing Basic credentials"))?.to_str()?;
                    let encoded = header.strip_prefix("Basic ").ok_or_else(|| io::Error::other("not Basic"))?;
                    assert_eq!(base64::engine::general_purpose::STANDARD.decode(encoded)?, b"id%3A1:test%2B+%2F%25");
                    assert!(!fields.contains_key("client_id") && !fields.contains_key("client_secret"));
                }
                ClientAuthentication::ClientSecretPost => {
                    assert!(auth.is_none());
                    assert_eq!(fields.get("client_id").map(|v| v.as_ref()), Some("id:1"));
                    assert_eq!(fields.get("client_secret").map(|v| v.as_ref()), Some("test+ /%"));
                }
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn exchange_code_against_mock_token_endpoint() -> TestResult {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let server_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await?;
            let mut buf = [0u8; 2048];
            let bytes_read = sock.read(&mut buf).await?;
            if bytes_read == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "OIDC client closed before sending token request",
                )
                .into());
            }
            let body =
                serde_json::json!({"id_token": "header.payload.sig", "token_type": "Bearer"})
                    .to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes()).await?;
            Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
        });
        let token_endpoint = format!("http://127.0.0.1:{port}/token");
        let id_token = ProviderClient::new(true)?
            .exchange_code(TokenExchangeRequest {
                endpoint: &token_endpoint,
                authentication: ClientAuthentication::ClientSecretPost,
                client_id: "client-1",
                client_secret: "secret",
                code: "auth-code",
                redirect_uri: "https://cb",
                pkce_verifier: Some("verifier"),
            })
            .await?;
        server_task.await??;
        assert_eq!(id_token, "header.payload.sig");
        Ok(())
    }

    #[tokio::test]
    async fn discovery_and_jwks_fetch_against_mock_idp() -> TestResult {
        let (_priv, jwk) = make_key()?;
        let jwks_body = serde_json::json!({"keys": [jwk]}).to_string();

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let issuer = format!("http://127.0.0.1:{port}");
        let disco_body = serde_json::json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/authorize"),
            "token_endpoint": format!("{issuer}/token"),
            "jwks_uri": format!("{issuer}/jwks"),
            "token_endpoint_auth_methods_supported": ["client_secret_post"]
        })
        .to_string();

        let server_task = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await?;
                let mut buf = [0u8; 1024];
                let bytes_read = sock.read(&mut buf).await?;
                if bytes_read == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "OIDC client closed before sending discovery request",
                    )
                    .into());
                }
                let req = String::from_utf8_lossy(&buf[..bytes_read]);
                let body = if req.contains("/jwks") {
                    &jwks_body
                } else {
                    &disco_body
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                sock.write_all(resp.as_bytes()).await?;
            }
            Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
        });

        let client = ProviderClient::new(true)?;
        let discovery = client.discover(&issuer).await?;
        assert!(discovery.endpoints.jwks_uri.ends_with("/jwks"));
        let jwks = client.fetch_jwks(&discovery.endpoints.jwks_uri).await?;
        server_task.await??;
        assert!(jwks.find(KID).is_some());
        Ok(())
    }
    #[tokio::test]
    async fn provider_client_rejects_non_success_malformed_and_oversized_responses() -> TestResult {
        for (status, body, limit) in [
            ("500 Internal Server Error", "{}", 1024),
            ("200 OK", "not-json", 1024),
            ("200 OK", r#"{"keys":[]} trailing-padding"#, 8),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let address = listener.local_addr()?;
            let response_body = body.to_string();
            let status_line = status.to_string();
            let server = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await?;
                let mut request = [0_u8; 1024];
                let _ = socket.read(&mut request).await?;
                let response = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response_body}",
                    response_body.len()
                );
                socket.write_all(response.as_bytes()).await?;
                Ok::<(), io::Error>(())
            });
            let client = ProviderClient::with_limit(true, limit)?;
            assert!(client
                .fetch_jwks(&format!("http://{address}/jwks"))
                .await
                .is_err());
            server.await??;
        }
        Ok(())
    }

    #[tokio::test]
    async fn provider_client_rejects_discovery_issuer_mismatch() -> TestResult {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let body = format!(
            r#"{{"issuer":"http://wrong.example","authorization_endpoint":"http://{address}/authorize","token_endpoint":"http://{address}/token","jwks_uri":"http://{address}/jwks","token_endpoint_auth_methods_supported":["client_secret_post"]}}"#
        );
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await?;
            let mut request = [0_u8; 1024];
            let _ = socket.read(&mut request).await?;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            socket.write_all(response.as_bytes()).await?;
            Ok::<(), io::Error>(())
        });
        let issuer = format!("http://{address}");
        assert!(ProviderClient::new(true)?.discover(&issuer).await.is_err());
        server.await??;
        Ok(())
    }
}

#[cfg(test)]
mod github_fixture_tests {
    use super::*;
    use pw_test_support::TestResult;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn server(
        routes: Vec<(
            &'static str,
            &'static str,
            &'static str,
            Option<&'static str>,
        )>,
    ) -> TestResult<(String, tokio::task::JoinHandle<std::io::Result<()>>)> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let base = format!("http://{address}");
        let server_base = base.clone();
        let handle = tokio::spawn(async move {
            for (path, status, body, next) in routes {
                let (mut socket, _) = listener.accept().await?;
                let mut buffer = [0; 4096];
                let size = socket.read(&mut buffer).await?;
                let request = String::from_utf8_lossy(&buffer[..size]).to_string();
                assert!(request.starts_with(&format!("GET {path} ")));
                assert!(request.contains("authorization: Bearer fixture"));

                let link = next
                    .map(|next| format!("Link: <{server_base}{next}>; rel=\"next\"\r\n"))
                    .unwrap_or_default();
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n{link}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                socket.write_all(response.as_bytes()).await?;
            }
            Ok(())
        });
        Ok((base, handle))
    }

    #[tokio::test]
    async fn page_two_match_and_empty_final_are_traversed() -> TestResult {
        let (base, server) = server(vec![
            ("/page1", "200 OK", r#"[{"login":"other"}]"#, Some("/page2")),
            (
                "/page2",
                "200 OK",
                r#"[{"login":"matching"}]"#,
                Some("/page3"),
            ),
            ("/page3", "200 OK", "[]", None),
        ])
        .await?;
        let client = ProviderClient::new(true)?;
        let mut next = Some(format!("{base}/page1"));
        let mut all = Vec::new();
        while let Some(uri) = next {
            let (mut page, continuation) = client
                .github_get_page::<Vec<serde_json::Value>>(&uri, "fixture", &base)
                .await?;
            all.append(&mut page);
            next = continuation;
        }
        assert_eq!(all[1]["login"], "matching");
        assert_eq!(all.len(), 2);
        server.await??;
        Ok(())
    }

    #[tokio::test]
    async fn late_denial_and_foreign_continuation_fail_closed() -> TestResult {
        let (base, server) = server(vec![
            (
                "/page1",
                "200 OK",
                r#"[{"login":"prefix"}]"#,
                Some("/page2"),
            ),
            (
                "/page2",
                "403 Forbidden",
                r#"{"message":"restricted"}"#,
                None,
            ),
        ])
        .await?;
        let client = ProviderClient::new(true)?;
        let first = client
            .github_get_page::<Vec<serde_json::Value>>(&format!("{base}/page1"), "fixture", &base)
            .await?;
        assert_eq!(first.0[0]["login"], "prefix");
        let second = client
            .github_get_page::<Vec<serde_json::Value>>(&format!("{base}/page2"), "fixture", &base)
            .await;
        assert!(second.is_err());
        server.await??;
        assert!(client
            .github_get_page::<Vec<serde_json::Value>>(
                "https://foreign.example/page2",
                "fixture",
                &base,
            )
            .await
            .is_err());
        Ok(())
    }

    #[test]
    fn continuation_rejects_malformed_or_ambiguous_relations() -> TestResult {
        for header in [
            "<https://gh.test/2>; rel=\"next",
            "<https://gh.test/2>; rel=sideways",
            "<https://gh.test/2>",
            "<https://gh.test/2>; rel=next, <https://gh.test/3>; rel=next",
        ] {
            assert!(ProviderClient::parse_github_next_link(header).is_err());
        }
        assert_eq!(
            ProviderClient::parse_github_next_link(
                "<https://gh.test/2>; rel=next, <https://gh.test/3>; rel=last"
            )?
            .as_deref(),
            Some("https://gh.test/2")
        );
        Ok(())
    }

    #[tokio::test]
    async fn github_redirect_does_not_deliver_bearer_to_another_listener() -> TestResult {
        let target = TcpListener::bind("127.0.0.1:0").await?;
        let dest = target.local_addr()?;
        let source = TcpListener::bind("127.0.0.1:0").await?;
        let origin = format!("http://{}", source.local_addr()?);
        let redirect = tokio::spawn(async move {
            let (mut s, _) = source.accept().await?;
            let mut b = [0; 4096];
            s.readable().await?;
            let _n = s.read(&mut b).await?;
            s.write_all(format!("HTTP/1.1 307 Temporary Redirect\r\nLocation: http://{dest}/outside\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes()).await
        });
        let result = ProviderClient::github(true)?
            .github_get_page::<Vec<String>>(&format!("{origin}/user"), "fixture", &origin)
            .await;
        redirect.await??;
        assert!(result.is_err());
        assert!(
            tokio::time::timeout(Duration::from_millis(20), target.accept())
                .await
                .is_err()
        );
        Ok(())
    }
}
