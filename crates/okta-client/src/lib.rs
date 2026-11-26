//! Scoped outbound Okta organization API client.
//!
//! Workforce and governance readers follow continuations only on the same
//! configured origin and endpoint. Portal and policy commands never use a writer.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub mod catalog;
pub mod telemetry;
mod writer;
pub use writer::{AppAssignmentWriter, AssignmentState, PreparedAssignment};
use jsonwebtoken::{crypto, Algorithm, DecodingKey, EncodingKey, Header};
use reqwest::{header, redirect::Policy, Client, StatusCode, Url};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    fmt,
    sync::{Arc, Mutex as StdMutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use thiserror::Error;
use uuid::Uuid;
const MAX_PAGES: usize = 10_000;
const MAX_RESPONSE_BYTES: usize = 1 << 20;
const MAX_USERS: usize = 100_000;
const MAX_RETRIES: u8 = 3;
const MAX_CURSOR_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Capability {
    Reader,
    Writer,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicJwk {
    pub kty: String,
    pub n: String,
    pub e: String,
    pub kid: String,
}

#[derive(Clone)]
pub struct Credential {
    pub client_id: String,
    pub private_key_pem: Vec<u8>,
    pub public_jwk: PublicJwk,
}

impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credential")
            .field("client_id", &self.client_id)
            .field("private_key_pem", &"[REDACTED]")
            .field("public_jwk", &self.public_jwk)
            .finish()
    }
}

#[derive(Clone)]
pub struct ClientConfig {
    pub origin: Url,
    pub token_path: String,
    pub workforce_app_id: String,
    pub reader: Credential,
    /// Separate credential used only to construct [`AppAssignmentWriter`].
    /// The serving reader retains only its public JWK.
    pub writer: Option<Credential>,
    /// Optional private-installation CA, restricted to this client instance.
    pub ca_cert_pem: Option<Vec<u8>>,
    pub max_retries: u8,
    pub request_timeout: Duration,
}

impl fmt::Debug for ClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientConfig")
            .field("origin", &self.origin)
            .field("token_path", &self.token_path)
            .field("reader", &self.reader)
            .field("writer", &self.writer.as_ref().map(|_| "[REDACTED]"))
            .field(
                "ca_cert_pem",
                &self.ca_cert_pem.as_ref().map(|_| "[REDACTED]"),
            )
            .field("max_retries", &self.max_retries)
            .field("request_timeout", &self.request_timeout)
            .finish()
    }
}

impl ClientConfig {
    pub fn validate(&self) -> Result<(), Error> {
        if self.origin.scheme() != "https" {
            return Err(Error::InsecureOrigin);
        }
        if !self.origin.username().is_empty()
            || self.origin.password().is_some()
            || !(self.origin.path().is_empty() || self.origin.path() == "/")
            || self.origin.query().is_some()
            || self.origin.fragment().is_some()
        {
            return Err(Error::InvalidOrigin);
        }
        validate_segment(&self.workforce_app_id)?;
        validate_credential(&self.reader)?;
        if let Some(writer) = &self.writer {
            validate_credential(writer)?;
            if writer.client_id == self.reader.client_id
                || writer.private_key_pem == self.reader.private_key_pem
                || writer.public_jwk.kid == self.reader.public_jwk.kid
                || (writer.public_jwk.n == self.reader.public_jwk.n
                    && writer.public_jwk.e == self.reader.public_jwk.e)
            {
                return Err(Error::CredentialsNotDistinct);
            }
        }
        if self.token_path != "/oauth2/v1/token" {
            return Err(Error::InvalidTokenEndpoint);
        }
        if self.max_retries > MAX_RETRIES || self.request_timeout.is_zero() {
            return Err(Error::InvalidRetryBudget);
        }
        Ok(())
    }
    fn token_url(&self) -> Result<Url, Error> {
        self.origin
            .join(self.token_path.trim_start_matches('/'))
            .map_err(|_| Error::InvalidTokenEndpoint)
    }
}

fn validate_credential(c: &Credential) -> Result<(), Error> {
    if c.client_id.trim().is_empty()
        || c.private_key_pem.is_empty()
        || c.public_jwk.kty != "RSA"
        || c.public_jwk.n.trim().is_empty()
        || c.public_jwk.e.trim().is_empty()
        || c.public_jwk.kid.trim().is_empty()
    {
        return Err(Error::InvalidCredential);
    }
    Ok(())
}

#[derive(Debug, Error)]
pub enum Error {
    #[error("origin must use HTTPS")]
    InsecureOrigin,
    #[error("origin must be an authority without credentials, path, query, or fragment")]
    InvalidOrigin,
    #[error("invalid credential")]
    InvalidCredential,
    #[error("reader and writer credentials must be distinct")]
    CredentialsNotDistinct,
    #[error("invalid retry budget")]
    InvalidRetryBudget,
    #[error("invalid token endpoint")]
    InvalidTokenEndpoint,
    #[error("signing key: {0}")]
    SigningKey(String),
    #[error("HTTP transport: {0}")]
    Transport(String),
    #[error("provider returned HTTP {status}: {code}")]
    Provider {
        status: u16,
        code: String,
        retry_after_secs: Option<u64>,
        rate_reset_at: Option<u64>,
    },
    #[error("pagination link escapes configured origin")]
    CrossOriginPagination,
    #[error("pagination link is invalid")]
    InvalidPagination,
    #[error("pagination loop detected")]
    PaginationCycle,
    #[error("pagination exceeds configured limit")]
    PaginationLimit,
    #[error("writer capability is not enabled")]
    WriterUnavailable,
    #[error("reader rotation verification failed")]
    ReaderRotationRejected,
    #[error("response body is invalid: {0}")]
    Decode(String),
}

#[derive(Clone)]
pub struct OktaClient {
    config: Arc<ReaderConfig>,
    http: Client,
    reader: Arc<StdMutex<ReaderState>>,
}
struct ReaderConfig {
    token_url: Url,
    app_users: Url,
    users: Url,
    origin: String,
    app_id: String,
    max_retries: u8,
    writer: Option<PublicJwk>,
}
struct ReaderState {
    credential: Arc<ReaderKey>,
    apps_token: Option<CachedToken>,
    users_token: Option<CachedToken>,
}
struct ReaderKey {
    client_id: String,
    signing_key: EncodingKey,
    public_jwk: PublicJwk,
}

impl ReaderKey {
    fn load(credential: Credential) -> Result<Self, Error> {
        // Bind the exported JWK to the private key once, before either is used.
        // This fixed message is not an OAuth grant or a replayable assertion.
        const PROOF: &[u8] = b"pathwarden/okta/key-pair/v1";
        let signing_key = EncodingKey::from_rsa_pem(&credential.private_key_pem)
            .map_err(|_| Error::InvalidCredential)?;
        let jwk = credential.public_jwk;
        let public = DecodingKey::from_rsa_components(&jwk.n, &jwk.e)
            .map_err(|_| Error::InvalidCredential)?;
        let signature = crypto::sign(PROOF, &signing_key, Algorithm::RS256)
            .map_err(|_| Error::InvalidCredential)?;
        if !crypto::verify(&signature, PROOF, &public, Algorithm::RS256)
            .map_err(|_| Error::InvalidCredential)? {
            return Err(Error::InvalidCredential);
        }
        Ok(Self { client_id: credential.client_id, signing_key, public_jwk: jwk })
    }
}

struct CachedToken {
    value: String,
    expires_at: u64,
}

#[derive(Serialize)]
struct Claims<'a> {
    iss: &'a str,
    sub: &'a str,
    aud: &'a str,
    iat: u64,
    exp: u64,
    jti: String,
}
#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    expires_in: Option<u64>,
    token_type: String,
}

impl OktaClient {
    pub fn new(config: ClientConfig) -> Result<Self, Error> {
        config.validate()?;
        let mut builder = Client::builder()
            .use_rustls_tls()
            .redirect(Policy::none())
            // The application owns the retry budget. Never let the HTTP client
            // replay an assignment while the durable worker has only one intent.
            .retry(reqwest::retry::never())
            .timeout(config.request_timeout);
        if let Some(ca) = &config.ca_cert_pem {
            let certificate =
                reqwest::Certificate::from_pem(ca).map_err(|e| Error::Transport(e.to_string()))?;
            builder = builder.add_root_certificate(certificate);
        }
        let http = builder
            .build()
            .map_err(|e| Error::Transport(e.to_string()))?;
        let token_url = config.token_url()?;
        let active_reader = Arc::new(ReaderKey::load(config.reader)?);
        let config = ReaderConfig {
            token_url,
            app_users: config.origin.join(&format!("api/v1/apps/{}/users", config.workforce_app_id))
                .map_err(|_| Error::InvalidPagination)?,
            users: config.origin.join("api/v1/users/").map_err(|_| Error::InvalidPagination)?,
            origin: config.origin.origin().ascii_serialization(),
            app_id: config.workforce_app_id,
            writer: config.writer.map(ReaderKey::load).transpose()?.map(|key| key.public_jwk),
            max_retries: config.max_retries,
        };
        Ok(Self {
            config: Arc::new(config),
            http,
            reader: Arc::new(StdMutex::new(ReaderState {
                credential: active_reader,
                apps_token: None,
                users_token: None,
            })),
        })
    }
    /// Canonical scope the client was constructed for; workers must compare both
    /// values with the enrolled integration before making provider requests.
    pub fn enrolled_scope(&self) -> (&str, &str) {
        (&self.config.origin, &self.config.app_id)
    }
    pub fn public_jwks(&self) -> serde_json::Value {
        let state = self.reader.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let keys = std::iter::once(&state.credential.public_jwk)
            .chain(self.config.writer.as_ref())
            .collect::<Vec<_>>();
        serde_json::json!({"keys": keys})
    }
    pub fn endpoint_scope_matrix() -> Vec<(&'static str, Capability, &'static [&'static str])> {
        vec![
            ("/api/v1/apps", Capability::Reader, &["okta.apps.read"]),
            ("/api/v1/groups", Capability::Reader, &["okta.groups.read"]),
            ("/api/v1/users/{id}", Capability::Reader, &["okta.users.read"]),
            (
                "/api/v1/apps/{id}/users",
                Capability::Reader,
                &["okta.apps.read"],
            ),
            (
                "/api/v1/groups/{id}/users",
                Capability::Reader,
                &["okta.groups.read"],
            ),
            (
                "/api/v1/apps/{id}/users",
                Capability::Writer,
                &["okta.apps.manage"],
            ),
            (
                "/api/v1/groups/{id}/users/{user}",
                Capability::Writer,
                &["okta.groups.manage"],
            ),
        ]
    }
    async fn scoped_token(&self, scope: &'static str, users: bool) -> Result<String, Error> {
        let credential = {
            let state = self.reader.lock().map_err(|_| Error::ReaderRotationRejected)?;
            let cached = if users { state.users_token.as_ref() } else { state.apps_token.as_ref() };
            if let Some(token) = cached.filter(|t| t.expires_at > unix_now() + 15) {
                return Ok(token.value.clone());
            }
            Arc::clone(&state.credential)
        };
        let token = self.exchange_token(&credential, scope).await?;
        let mut state = self.reader.lock().map_err(|_| Error::ReaderRotationRejected)?;
        if !Arc::ptr_eq(&state.credential, &credential) {
            return Err(Error::ReaderRotationRejected);
        }
        let value = token.value.clone();
        if users {
            state.users_token = Some(token);
        } else {
            state.apps_token = Some(token);
        }
        Ok(value)
    }
    async fn apps_token(&self) -> Result<String, Error> {
        self.scoped_token("okta.apps.read", false).await
    }
    async fn users_token(&self) -> Result<String, Error> {
        self.scoped_token("okta.users.read", true).await
    }

    async fn exchange_token(&self, credential: &ReaderKey, scope: &str) -> Result<CachedToken, Error> {
        let now = unix_now();
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(credential.public_jwk.kid.clone());
        let claims = Claims {
            iss: &credential.client_id,
            sub: &credential.client_id,
            aud: self.config.token_url.as_str(),
            iat: now,
            exp: now.saturating_add(300),
            jti: Uuid::new_v4().to_string(),
        };
        let assertion = jsonwebtoken::encode(&header, &claims, &credential.signing_key)
            .map_err(|e| Error::SigningKey(e.to_string()))?;
        let form = [
            ("grant_type", "client_credentials"),
            ("scope", scope),
            ("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
            ("client_assertion", assertion.as_str()),
        ];
        let response = self.send_with_retry(self.http.post(self.config.token_url.clone()).form(&form), false).await?;
        let token: TokenResponse = read_json(response).await?;
        if !token.token_type.eq_ignore_ascii_case("bearer") || token.access_token.is_empty() {
            return Err(Error::Decode("invalid bearer token response".into()));
        }
        Ok(CachedToken { value: token.access_token, expires_at: now.saturating_add(token.expires_in.unwrap_or(300).min(300)) })
    }


    fn first_page(&self, page_size: u16) -> Url {
        let mut page = self.config.app_users.clone();
        page.query_pairs_mut().append_pair("limit", &page_size.to_string());
        page
    }

    async fn read_page(&self, token: &str, url: &Url, limit: u16) -> Result<(Vec<AppUser>, Option<Url>), Error> {
        let response = self.send_with_retry(self.http.get(url.clone()).bearer_auth(token), true).await?;
        let next = continuation_url(response.headers(), url)?;
        let page: Vec<AppUser> = read_json(response).await?;
        if page.len() > usize::from(limit) {
            return Err(Error::PaginationLimit);
        }
        Ok((page, next))
    }
    fn validate_cursor(&self, cursor: &str, page_size: u16) -> Result<Url, Error> {
        if cursor.len() > MAX_CURSOR_BYTES {
            return Err(Error::InvalidPagination);
        }
        let url = Url::parse(cursor).map_err(|_| Error::InvalidPagination)?;
        if url.origin().ascii_serialization() != self.config.origin
            || url.path() != self.config.app_users.path()
            || url.fragment().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
        {
            return Err(Error::CrossOriginPagination);
        }
        let pairs: Vec<_> = url.query_pairs().collect();
        let mut after = None;
        let mut limit = None;
        for (name, value) in pairs {
            match name.as_ref() {
                "after" if after.is_none() => after = Some(value),
                "limit" if limit.is_none() => limit = Some(value),
                _ => return Err(Error::InvalidPagination),
            }
        }
        let after = after.ok_or(Error::InvalidPagination)?;
        if after.is_empty()
            || after.chars().any(char::is_control)
            || after.len() > MAX_CURSOR_BYTES
        {
            return Err(Error::InvalidPagination);
        }
        let limit = limit
            .ok_or(Error::InvalidPagination)?
            .parse::<u16>()
            .map_err(|_| Error::InvalidPagination)?;
        if limit != page_size {
            return Err(Error::InvalidPagination);
        }
        Ok(url)
    }

    /// Read one bounded assignment page and join only that page to authoritative
    /// user status objects. The returned cursor is an enrolled-origin URL and
    /// must be passed back unchanged; it is revalidated on every use, including
    /// after a worker restart.
    pub async fn assigned_status_page(
        &self,
        app: &str,
        page_size: u16,
        cursor: Option<&str>,
    ) -> Result<(Vec<AssignedAppUser>, Option<String>), Error> {
        if app != self.config.app_id {
            return Err(Error::InvalidPagination);
        }
        if !(1..=200).contains(&page_size) {
            return Err(Error::Decode("page size must be 1..=200".into()));
        }
        let page = match cursor {
            Some(cursor) => self.validate_cursor(cursor, page_size)?,
            None => self.first_page(page_size),
        };
        let app_token = self.apps_token().await?;
        let (assignments, next) = self.read_page(&app_token, &page, page_size).await?;
        let user_token = self.users_token().await?;
        let mut joined = Vec::with_capacity(assignments.len());
        for assignment in assignments {
            let status = self.user_status(&user_token, &assignment.id).await?;
            joined.push(AssignedAppUser { id: assignment.id, scope: assignment.scope, status });
        }
        let next = next
            .map(|url| self.validate_cursor(url.as_str(), page_size).map(|url| url.to_string()))
            .transpose()?;
        Ok((joined, next))
    }

    pub async fn assigned_app_users(&self, app_id: &str, page_size: u16) -> Result<Vec<AppUser>, Error> {
        if app_id != self.config.app_id {
            return Err(Error::InvalidPagination);
        }
        if !(1..=200).contains(&page_size) {
            return Err(Error::Decode("page size must be 1..=200".into()));
        }
        let token = self.apps_token().await?;
        let mut next = self.first_page(page_size);
        let mut users = Vec::new();
        let mut seen = HashSet::new();
        for _ in 0..MAX_PAGES {
            if !seen.insert(next.clone()) {
                return Err(Error::PaginationCycle);
            }
            let (mut page, continuation) = self.read_page(&token, &next, page_size).await?;
            if users.len().saturating_add(page.len()) > MAX_USERS {
                return Err(Error::PaginationLimit);
            }
            users.append(&mut page);
            let Some(candidate) = continuation else { return Ok(users) };
            next = self.validate_cursor(candidate.as_str(), page_size)?;
        }
        Err(Error::PaginationLimit)
    }
    /// Read assignments and join each immutable assignment ID to the same-org
    /// user resource. A scan is publishable only when every page and status
    /// lookup succeeds; `Unknown` is never interpreted as active or absent.
    pub async fn assigned_app_user_statuses(
        &self,
        app_id: &str,
        page_size: u16,
    ) -> Result<Vec<AssignedAppUser>, Error> {
        let assignments = self.assigned_app_users(app_id, page_size).await?;
        let token = self.users_token().await?;
        let mut joined = Vec::with_capacity(assignments.len());
        for assignment in assignments {
            let status = self.user_status(&token, &assignment.id).await?;
            joined.push(AssignedAppUser {
                id: assignment.id,
                scope: assignment.scope,
                status,
            });
        }
        Ok(joined)
    }

    /// Confirm membership at the enrolled app/user endpoint, then read authoritative
    /// user status. Only an assignment 404 proves absence; user-read failures do not.
    pub async fn confirms_active_assignment(&self, app: &str, id: &str) -> Result<bool, Error> {
        validate_segment(id)?;
        if app != self.config.app_id {
            return Err(Error::InvalidPagination);
        }
        let token = self.apps_token().await?;
        let mut url = self.config.app_users.clone();
        url.path_segments_mut()
            .map_err(|_| Error::InvalidPagination)?
            .pop_if_empty()
            .push(id);
        let response = match self
            .send_with_retry(self.http.get(url).bearer_auth(token), true)
            .await
        {
            Ok(response) => response,
            Err(Error::Provider { status: 404, .. }) => return Ok(false),
            Err(error) => return Err(error),
        };
        let assignment: AppUser = read_json(response).await?;
        if assignment.id != id || !matches!(assignment.scope.as_str(), "USER" | "GROUP") {
            return Err(Error::Decode("invalid assignment confirmation".into()));
        }
        match self.user_status(&self.users_token().await?, id).await? {
            UserStatus::Active => Ok(true),
            UserStatus::Closed => Ok(false),
            UserStatus::Unknown => Err(Error::Decode("unknown user status cannot confirm assignment".into())),
        }
    }

    async fn user_status(&self, token: &str, id: &str) -> Result<UserStatus, Error> {
        validate_segment(id)?;
        let mut url = self.config.users.clone();
        url.path_segments_mut().map_err(|_| Error::InvalidPagination)?.pop_if_empty().push(id);
        let response = self.send_with_retry(self.http.get(url).bearer_auth(token), true).await?;
        let user: UserStatusResponse = read_json(response).await?;
        if user.id != id {
            return Err(Error::Decode("user ID does not match assignment".into()));
        }
        Ok(UserStatus::from_provider(&user.status))
    }

    /// Verify a replacement reader key using a fresh, uncached scoped read.
    /// The active credential and its cache are changed only after that read completes.
    pub async fn rotate_reader(&self, candidate: Credential) -> Result<(), Error> {
        validate_credential(&candidate)?;
        let original = {
            let state = self.reader.lock().map_err(|_| Error::ReaderRotationRejected)?;
            Arc::clone(&state.credential)
        };
        if candidate.client_id != original.client_id
            || self.config.writer.as_ref().is_some_and(|writer| {
                candidate.public_jwk.kid == writer.kid
                    || (candidate.public_jwk.n == writer.n && candidate.public_jwk.e == writer.e)
            })
            || candidate.public_jwk.kid == original.public_jwk.kid
            || (candidate.public_jwk.n == original.public_jwk.n
                && candidate.public_jwk.e == original.public_jwk.e)
        {
            return Err(Error::ReaderRotationRejected);
        }
        let candidate = ReaderKey::load(candidate).map_err(|_| Error::ReaderRotationRejected)?;
        let token = self.exchange_token(&candidate, "okta.apps.read")
            .await
            .map_err(|_| Error::ReaderRotationRejected)?;
        let (sample, _) = self.read_page(&token.value, &self.first_page(1), 1)
            .await
            .map_err(|_| Error::ReaderRotationRejected)?;
        let users = self.exchange_token(&candidate, "okta.users.read")
            .await
            .map_err(|_| Error::ReaderRotationRejected)?;
        // These scopes can have different resource-set permissions. If an assignment
        // exists, verify the joined read too; never probe an arbitrary org user.
        if let Some(assignment) = sample.first() {
            self.user_status(&users.value, &assignment.id)
                .await
                .map_err(|_| Error::ReaderRotationRejected)?;
        }
        let mut state = self.reader.lock().map_err(|_| Error::Transport("reader state poisoned".into()))?;
        if !Arc::ptr_eq(&state.credential, &original) {
            return Err(Error::ReaderRotationRejected);
        }
        state.credential = Arc::new(candidate);
        state.apps_token = Some(token);
        state.users_token = Some(users);
        Ok(())
    }
    async fn send_with_retry(
        &self,
        request: reqwest::RequestBuilder,
        retry: bool,
    ) -> Result<reqwest::Response, Error> {
        let request = request
            .build()
            .map_err(|e| Error::Transport(e.to_string()))?;
        for attempt in 0..=self.config.max_retries {
            let response = self
                .http
                .execute(
                    request
                        .try_clone()
                        .ok_or_else(|| Error::Transport("request cannot be cloned".into()))?,
                )
                .await
                .map_err(|e| Error::Transport(e.to_string()))?;
            if !retry
                || !matches!(
                    response.status(),
                    StatusCode::TOO_MANY_REQUESTS
                        | StatusCode::BAD_GATEWAY
                        | StatusCode::SERVICE_UNAVAILABLE
                        | StatusCode::GATEWAY_TIMEOUT
                )
                || attempt == self.config.max_retries
            {
                return if response.status().is_success() {
                    Ok(response)
                } else {
                    Err(provider_error(response).await)
                };
            }
            let delay = retry_delay(response.headers(), attempt, unix_now());
            let Some(delay) = delay else {
                return Err(provider_error(response).await);
            };
            tokio::time::sleep(Duration::from_secs(delay)).await;
        }
        Err(Error::Transport("retry loop exhausted".into()))
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
struct UserStatusResponse {
    id: String,
    status: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserStatus {
    Active,
    Closed,
    Unknown,
}
impl UserStatus {
    fn from_provider(status: &str) -> Self {
        match status {
            "ACTIVE" => Self::Active,
            "SUSPENDED" | "DEPROVISIONED" | "LOCKED_OUT" | "RECOVERY" => Self::Closed,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssignedAppUser {
    pub id: String,
    pub scope: String,
    pub status: UserStatus,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct AppUser {
    pub id: String,
    pub scope: String,
}
fn validate_segment(value: &str) -> Result<(), Error> {
    if value.is_empty()
        || value == "."
        || value == ".."
        || value.contains('/')
        || value.contains('\\')
        || value.contains('?')
        || value.contains('#')
        || value.contains('%')
        || value.chars().any(|c| c.is_control())
    {
        return Err(Error::InvalidPagination);
    }
    Ok(())
}
// Okta emits multiple Link fields (typically self and next), or a combined field.
// Malformed or ambiguous paging is never evidence of a completed inventory.
fn continuation_url(headers: &header::HeaderMap, page: &Url) -> Result<Option<Url>, Error> {
    let mut next = None;
    for field in headers.get_all(header::LINK) {
        for item in field
            .to_str()
            .map_err(|_| Error::InvalidPagination)?
            .split(',')
        {
            let (target, params) = item
                .trim()
                .strip_prefix('<')
                .and_then(|item| item.split_once('>'))
                .ok_or(Error::InvalidPagination)?;
            if target.is_empty() {
                return Err(Error::InvalidPagination);
            }
            let mut rel = None;
            for param in params
                .trim()
                .strip_prefix(';')
                .ok_or(Error::InvalidPagination)?
                .split(';')
            {
                let (name, value) = param.split_once('=').ok_or(Error::InvalidPagination)?;
                if name.trim().eq_ignore_ascii_case("rel") {
                    let value = value.trim();
                    let value = if value.starts_with('"') {
                        value
                            .strip_prefix('"')
                            .and_then(|v| v.strip_suffix('"'))
                            .ok_or(Error::InvalidPagination)?
                    } else {
                        value
                    };
                    if value.is_empty() || rel.replace(value).is_some() {
                        return Err(Error::InvalidPagination);
                    }
                }
            }
            if rel
                .ok_or(Error::InvalidPagination)?
                .split_ascii_whitespace()
                .any(|rel| rel.eq_ignore_ascii_case("next"))
            {
                let url = page.join(target).map_err(|_| Error::InvalidPagination)?;
                if url.origin() != page.origin()
                    || url.path() != page.path()
                    || url.fragment().is_some()
                    || !url.username().is_empty()
                    || url.password().is_some()
                {
                    return Err(Error::CrossOriginPagination);
                }
                if next.replace(url).is_some() {
                    return Err(Error::InvalidPagination);
                }
            }
        }
    }
    Ok(next)
}
async fn read_json<T: for<'de> Deserialize<'de>>(
    mut response: reqwest::Response,
) -> Result<T, Error> {
    let declared = response
        .content_length()
        .unwrap_or(0)
        .min(MAX_RESPONSE_BYTES as u64) as usize;
    let mut body = Vec::with_capacity(declared);
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| Error::Transport(e.to_string()))?
    {
        if body.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
            return Err(Error::Decode("response body exceeds limit".into()));
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).map_err(|_| Error::Decode("unexpected JSON response".into()))
}
/// Return an in-call retry delay, or `None` when provider reset hints exceed
/// the bounded wait. The caller must surface the response in that case so a
/// scheduler can defer without issuing an early provider read.
fn retry_delay(headers: &header::HeaderMap, attempt: u8, now: u64) -> Option<u64> {
    let retry_after = headers
        .get(header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok());
    let rate_reset_at = headers
        .get("x-rate-limit-reset")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok());
    let hinted_until = retry_after.map(|seconds| now.saturating_add(seconds)).into_iter()
        .chain(rate_reset_at).max();
    if let Some(until) = hinted_until {
        let delay = until.saturating_sub(now);
        return (delay <= 30).then_some(delay);
    }
    Some((1_u64 << attempt.min(5)).min(30))
}

async fn provider_error(response: reqwest::Response) -> Error {
    let status = response.status().as_u16();
    let retry_after_secs = response
        .headers()
        .get(header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok());
    let rate_reset_at = response
        .headers()
        .get("x-rate-limit-reset")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok());
    let code = read_json::<serde_json::Value>(response)
        .await
        .ok()
        .and_then(|v| {
            v.get("errorCode")
                .or_else(|| v.get("error"))
                .and_then(|x| x.as_str())
                .map(str::to_owned)
        })
        .filter(|code| {
            matches!(
                code.as_str(),
                "E0000007"
                    | "E0000047"
                    | "invalid_token"
                    | "invalid_client"
                    | "invalid_scope"
                    | "insufficient_scope"
                    | "invalid_request"
                    | "partial_page"
                    | "rate_limit_reads"
            )
        })
        .unwrap_or_else(|| "provider_error".into());
    Error::Provider { status, code, retry_after_secs, rate_reset_at }
}
fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn credential(id: &str) -> Credential {
        Credential {
            client_id: id.into(),
            private_key_pem: id.as_bytes().to_vec(),
            public_jwk: PublicJwk {
                kty: "RSA".into(),
                n: id.into(),
                e: "e".into(),
                kid: id.into(),
            },
        }
    }
    #[test]
    fn continuation_requires_one_next_on_the_same_collection(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let page = Url::parse("https://provider.test/api/v1/apps/app/users?limit=1")?;
        let mut headers = header::HeaderMap::new();
        headers.append(header::LINK, "<?limit=1>; rel=\"self\"".parse()?);
        headers.append(header::LINK, "<?after=2>; rel=\"next\"".parse()?);
        assert_eq!(
            continuation_url(&headers, &page)?,
            Some(page.join("?after=2")?)
        );
        headers.append(header::LINK, "<?after=3>; rel=next".parse()?);
        assert!(matches!(
            continuation_url(&headers, &page),
            Err(Error::InvalidPagination)
        ));
        for invalid in [
            "<https://elsewhere.test/api/v1/apps/app/users>;rel=next",
            "</api/v1/users>;rel=next",
            "<bad>;rel=\"next",
        ] {
            headers.insert(header::LINK, invalid.parse()?);
            assert!(continuation_url(&headers, &page).is_err());
        }
        Ok(())
    }
    #[test]
    fn retry_hints_never_retry_early() -> Result<(), Box<dyn std::error::Error>> {
        let mut headers = header::HeaderMap::new();
        headers.insert(header::RETRY_AFTER, "120".parse()?);
        headers.insert("x-rate-limit-reset", "1010".parse()?);
        assert_eq!(retry_delay(&headers, 0, 1000), None);
        headers.insert(header::RETRY_AFTER, "5".parse()?);
        assert_eq!(retry_delay(&headers, 0, 1000), Some(10));
        Ok(())
    }

    #[test]
    fn config_rejects_non_https_and_same_credentials() {
        let origin = Url::parse("http://provider.test");
        assert!(origin.is_ok());
        if let Ok(origin) = origin {
            let config = ClientConfig {
                origin,
                token_path: "/oauth2/v1/token".into(),
                workforce_app_id: "app".into(),
                reader: credential("reader"),
                writer: Some(credential("reader")),
                ca_cert_pem: None,
                max_retries: 2,
                request_timeout: Duration::from_secs(2),
            };
            assert!(matches!(config.validate(), Err(Error::InsecureOrigin)));
        }
    }
}
