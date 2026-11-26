//! GET-only Okta telemetry. The only POST is the org service-app token exchange.
use super::{unix_now, validate_credential, Claims, Credential, ReaderKey};
use reqwest::{header, redirect::Policy, Client, Response, Url};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{collections::BTreeSet, time::Duration};
use thiserror::Error;
use uuid::Uuid;

const MAX_FACTS: usize = 4096;
const MAX_BODY: usize = 1 << 20;
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub struct Event {
    pub uuid: String,
    pub published: u64,
    pub event_type: String,
    pub actor: Option<String>,
    pub targets: Vec<String>,
}
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub struct Fact {
    pub kind: String,
    pub from: String,
    pub to: String,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LogPage {
    pub events: Vec<Event>,
    pub next: String,
}
#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid telemetry enrollment")]
    Configuration,
    #[error("telemetry cursor invalid or expired")]
    Cursor,
    #[error("telemetry response invalid or exceeds a collection limit")]
    Coverage,
    #[error("telemetry provider unavailable or unauthorized")]
    Unavailable,
}
impl Error {
    pub fn gap(&self) -> bool {
        matches!(self, Self::Cursor | Self::Coverage)
    }
}
#[derive(Deserialize)]
struct Token {
    access_token: String,
    token_type: String,
    scope: Option<String>,
}
#[derive(Deserialize)]
struct Object {
    id: Option<String>,
    #[serde(rename = "type")]
    kind: Option<String>,
}
impl Object {
    fn project(self) -> Option<String> {
        // Some events carry an email or URL instead of an opaque object ID. Do not retain them.
        let id = self.id.filter(|s| identifier(s))?;
        let kind = self.kind.filter(|s| identifier(s))?;
        Some(format!("{kind}:{id}"))
    }
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawEvent {
    uuid: Uuid,
    published: chrono::DateTime<chrono::Utc>,
    event_type: String,
    actor: Option<Object>,
    target: Option<Vec<Object>>,
}
#[derive(Deserialize)]
struct Assignment {
    id: String,
    scope: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Role {
    id: String,
    status: String,
    assignment_type: String,
    #[serde(rename = "type")]
    kind: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ApiToken {
    id: String,
    user_id: String,
}
fn identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
}
fn id(s: &str) -> Result<&str, Error> {
    identifier(s).then_some(s).ok_or(Error::Coverage)
}
async fn json<T: DeserializeOwned>(mut response: Response) -> Result<T, Error> {
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| Error::Unavailable)? {
        if chunk.len() > MAX_BODY - bytes.len() {
            return Err(Error::Coverage);
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(|_| Error::Coverage)
}
// In both streams a next link may change only the opaque cursor and documented paging options.
fn continuation(page: &Url, raw: &str, log: bool) -> Result<Url, Error> {
    if raw.is_empty() || raw.len() > 4096 || raw.chars().any(char::is_control) {
        return Err(Error::Cursor);
    }
    let u = page.join(raw).map_err(|_| Error::Cursor)?;
    if u.origin() != page.origin()
        || u.path() != page.path()
        || !u.username().is_empty()
        || u.password().is_some()
        || u.fragment().is_some()
    {
        return Err(Error::Cursor);
    }
    let (mut after, mut limit, mut order) = (false, false, false);
    for (k, v) in u.query_pairs() {
        match k.as_ref() {
            "after" if !after && !v.is_empty() && !v.chars().any(char::is_control) => after = true,
            "limit"
                if !limit
                    && v.parse::<u16>()
                        .is_ok_and(|n| n > 0 && n <= if log { 100 } else { 500 }) =>
            {
                limit = true
            }
            "sortOrder" if log && !order && v == "ASCENDING" => order = true,
            _ => return Err(Error::Cursor),
        }
    }
    if !after {
        return Err(Error::Cursor);
    }
    Ok(u)
}
fn next_link(response: &Response, log: bool) -> Result<Option<Url>, Error> {
    let mut next = None;
    for field in response.headers().get_all(header::LINK) {
        for part in field.to_str().map_err(|_| Error::Cursor)?.split(',') {
            let (raw, params) = part
                .trim()
                .strip_prefix('<')
                .and_then(|s| s.split_once('>'))
                .ok_or(Error::Cursor)?;
            if params
                .split(';')
                .filter_map(|p| p.trim().strip_prefix("rel="))
                .any(|r| {
                    r.trim_matches('"')
                        .split_ascii_whitespace()
                        .any(|v| v.eq_ignore_ascii_case("next"))
                })
            {
                if next.is_some() {
                    return Err(Error::Cursor);
                }
                next = Some(continuation(response.url(), raw, log)?);
            }
        }
    }
    Ok(next)
}
pub struct Reader {
    origin: Url,
    key: ReaderKey,
    http: Client,
}
impl Reader {
    pub fn new(origin: Url, credential: Credential, ca: Option<&[u8]>) -> Result<Self, Error> {
        if origin.scheme() != "https"
            || origin.host().is_none()
            || !origin.username().is_empty()
            || origin.password().is_some()
            || origin.path() != "/"
            || origin.query().is_some()
            || origin.fragment().is_some()
        {
            return Err(Error::Configuration);
        }
        validate_credential(&credential).map_err(|_| Error::Configuration)?;
        let key = ReaderKey::load(credential).map_err(|_| Error::Configuration)?;
        let mut builder = Client::builder()
            .use_rustls_tls()
            .https_only(true)
            .no_proxy()
            .redirect(Policy::none())
            .timeout(Duration::from_secs(20));
        if let Some(pem) = ca {
            builder = builder.add_root_certificate(
                reqwest::Certificate::from_pem(pem).map_err(|_| Error::Configuration)?,
            );
        }
        Ok(Self {
            origin,
            key,
            http: builder.build().map_err(|_| Error::Configuration)?,
        })
    }
    fn url(&self, path: &str) -> Result<Url, Error> {
        self.origin.join(path).map_err(|_| Error::Configuration)
    }
    async fn token(&self, scope: &'static str) -> Result<String, Error> {
        let url = self.url("oauth2/v1/token")?;
        let now = unix_now();
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
        header.kid = Some(self.key.public_jwk.kid.clone());
        let claims = Claims {
            iss: &self.key.client_id,
            sub: &self.key.client_id,
            aud: url.as_str(),
            iat: now,
            exp: now + 300,
            jti: Uuid::new_v4().to_string(),
        };
        let assertion = jsonwebtoken::encode(&header, &claims, &self.key.signing_key)
            .map_err(|_| Error::Configuration)?;
        let response = self
            .http
            .post(url)
            .form(&[
                ("grant_type", "client_credentials"),
                ("scope", scope),
                (
                    "client_assertion_type",
                    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                ),
                ("client_assertion", &assertion),
            ])
            .send()
            .await
            .map_err(|_| Error::Unavailable)?;
        if !response.status().is_success() {
            return Err(Error::Unavailable);
        }
        let t: Token = json(response).await?;
        if t.access_token.is_empty()
            || !t.token_type.eq_ignore_ascii_case("bearer")
            || t.scope.is_some_and(|v| v != scope)
        {
            return Err(Error::Unavailable);
        }
        Ok(t.access_token)
    }
    async fn get(&self, url: Url, token: &str, cursor: bool) -> Result<Response, Error> {
        let r = self
            .http
            .get(url)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|_| Error::Unavailable)?;
        match r.status().as_u16() {
            200 => Ok(r),
            400 | 404 | 410 if cursor => Err(Error::Cursor),
            _ => Err(Error::Unavailable),
        }
    }
    pub async fn logs(&self, cursor: Option<&str>, since: u64) -> Result<LogPage, Error> {
        let mut url = self.url("api/v1/logs")?;
        if let Some(c) = cursor {
            url = continuation(&url, c, true)?;
        } else {
            let t = chrono::DateTime::from_timestamp(
                since.try_into().map_err(|_| Error::Configuration)?,
                0,
            )
            .ok_or(Error::Configuration)?;
            url.query_pairs_mut()
                .append_pair(
                    "since",
                    &t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                )
                .append_pair("sortOrder", "ASCENDING")
                .append_pair("limit", "100");
        }
        let token = self.token("okta.logs.read").await?;
        let r = self.get(url, &token, cursor.is_some()).await?;
        let next = next_link(&r, true)?.ok_or(Error::Cursor)?;
        let rows: Vec<RawEvent> = json(r).await?;
        if rows.len() > 100 {
            return Err(Error::Coverage);
        }
        if !rows.is_empty() && Some(next.as_str()) == cursor {
            return Err(Error::Cursor);
        }
        let mut events = Vec::with_capacity(rows.len());
        for row in rows {
            let targets = row.target.unwrap_or_default();
            if targets.len() > 32
                || row.event_type.is_empty()
                || row.event_type.len() > 128
                || !row
                    .event_type
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            {
                return Err(Error::Coverage);
            }
            events.push(Event {
                uuid: row.uuid.to_string(),
                published: row
                    .published
                    .timestamp()
                    .try_into()
                    .map_err(|_| Error::Coverage)?,
                event_type: row.event_type,
                actor: row.actor.and_then(Object::project),
                targets: targets.into_iter().filter_map(Object::project).collect(),
            });
        }
        Ok(LogPage {
            events,
            next: next.into(),
        })
    }
    async fn array<T: DeserializeOwned>(&self, url: Url, token: &str) -> Result<Vec<T>, Error> {
        let r = self.get(url, token, false).await?;
        if next_link(&r, false)?.is_some() {
            return Err(Error::Coverage);
        }
        json(r).await
    }
    pub async fn inventory(&self, apps: &[String]) -> Result<Vec<Fact>, Error> {
        if apps.is_empty() || apps.len() > 32 || apps.iter().any(|a| !identifier(a)) {
            return Err(Error::Configuration);
        }
        let mut facts = Vec::new();
        let mut users = BTreeSet::new();
        let token = self.token("okta.apps.read").await?;
        let mut budget = 256usize;
        for app in apps {
            let mut url = self.url(&format!("api/v1/apps/{app}/users"))?;
            let mut seen = BTreeSet::new();
            loop {
                if budget == 0 || !seen.insert(url.clone()) {
                    return Err(Error::Coverage);
                }
                budget -= 1;
                let r = self.get(url, &token, false).await?;
                let next = next_link(&r, false)?;
                for a in json::<Vec<Assignment>>(r).await? {
                    id(&a.id)?;
                    let kind = match a.scope.as_str() {
                        "USER" => "app_direct",
                        "GROUP" => "app_group",
                        _ => return Err(Error::Coverage),
                    };
                    facts.push(Fact {
                        kind: kind.into(),
                        from: format!("user:{}", a.id),
                        to: format!("app:{app}"),
                    });
                    users.insert(a.id);
                    if facts.len() > MAX_FACTS {
                        return Err(Error::Coverage);
                    }
                }
                match next {
                    Some(n) => url = n,
                    None => break,
                }
            }
        }
        let token = self.token("okta.apiTokens.read").await?;
        for t in self
            .array::<ApiToken>(self.url("api/v1/api-tokens")?, &token)
            .await?
        {
            id(&t.id)?;
            id(&t.user_id)?;
            facts.push(Fact {
                kind: "token_owner".into(),
                from: format!("token:{}", t.id),
                to: format!("user:{}", t.user_id),
            });
            users.insert(t.user_id);
            if facts.len() > MAX_FACTS {
                return Err(Error::Coverage);
            }
        }
        if !users.is_empty() {
            let token = self.token("okta.roles.read").await?;
            for user in users {
                if budget == 0 {
                    return Err(Error::Coverage);
                }
                budget -= 1;
                for r in self
                    .array::<Role>(self.url(&format!("api/v1/users/{user}/roles"))?, &token)
                    .await?
                {
                    match r.status.as_str() {
                        "INACTIVE" => continue,
                        "ACTIVE" => (),
                        _ => return Err(Error::Coverage),
                    }
                    let kind = match r.assignment_type.as_str() {
                        "USER" => "assigned_role",
                        "GROUP" => "role_via_group",
                        _ => return Err(Error::Coverage),
                    };
                    facts.push(Fact {
                        kind: kind.into(),
                        from: format!("user:{user}"),
                        to: format!("role:{}:{}", id(&r.id)?, id(&r.kind)?),
                    });
                    if facts.len() > MAX_FACTS {
                        return Err(Error::Coverage);
                    }
                }
            }
        }
        Ok(facts)
    }
}
#[cfg(test)]
mod tests;
