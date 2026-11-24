//! Complete, read-only observations of the service app's authorized resource set.
use super::{continuation_url, read_json, Error, OktaClient, Url};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashSet},
    sync::Arc,
};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    App,
    Group,
}
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Basis {
    Direct,
    Inherited,
}
#[derive(Debug, Deserialize, Serialize)]
pub struct Target {
    pub kind: Kind,
    pub id: String,
    pub name: String,
    pub members: BTreeMap<String, Basis>,
    pub launch_url: Option<String>,
}
#[derive(Deserialize)]
struct App {
    id: String,
    label: String,
    status: String,
    #[serde(default, rename = "_links")]
    links: Links,
}
#[derive(Deserialize, Default)]
struct Links {
    #[serde(default, rename = "appLinks")]
    apps: Vec<Link>,
}
#[derive(Deserialize)]
struct Link {
    href: String,
}
#[derive(Deserialize)]
struct Group {
    id: String,
    profile: Profile,
}
#[derive(Deserialize)]
struct Profile {
    name: String,
}
#[derive(Deserialize)]
struct Member {
    id: String,
}

fn id_ok(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}
fn safe_link(origin: &str, id: &str, href: &str) -> bool {
    if href.len() > 2048 || href.contains(['%', '\\']) || href.chars().any(char::is_whitespace) {
        return false;
    }
    let Ok(url) = Url::parse(href) else {
        return false;
    };
    if url.scheme() != "https"
        || url.origin().ascii_serialization() != origin
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.query().is_some()
        || url.as_str() != href
    {
        return false;
    }
    let Some(mut parts) = url.path_segments() else {
        return false;
    };
    match (parts.next(), parts.next(), parts.next()) {
        (Some("home" | "app"), Some(app), Some(target)) if id_ok(app) && target == id => {
            parts.all(id_ok)
        }
        _ => false,
    }
}
impl OktaClient {
    async fn collect<T: DeserializeOwned>(
        &self,
        token: &str,
        path: &str,
        max: usize,
        pages: &mut usize,
    ) -> Result<Vec<T>, Error> {
        let mut url = self
            .config
            .token_url
            .join(path)
            .map_err(|_| Error::InvalidPagination)?;
        url.query_pairs_mut().append_pair("limit", "200");
        let mut seen = HashSet::new();
        let mut rows = Vec::new();
        loop {
            *pages = pages.checked_sub(1).ok_or(Error::PaginationLimit)?;
            if !seen.insert(url.clone()) {
                return Err(Error::PaginationCycle);
            }
            let response = self
                .send_with_retry(self.http.get(url.clone()).bearer_auth(token), true)
                .await?;
            let next = continuation_url(response.headers(), &url)?;
            let mut chunk: Vec<T> = read_json(response).await?;
            if chunk.len() > 200 || rows.len() + chunk.len() > max {
                return Err(Error::PaginationLimit);
            }
            rows.append(&mut chunk);
            let Some(next) = next else { return Ok(rows) };
            url = next;
        }
    }
    pub async fn catalog(&self) -> Result<Vec<Target>, Error> {
        let reader = Arc::clone(
            &self
                .reader
                .lock()
                .map_err(|_| Error::ReaderRotationRejected)?
                .credential,
        );
        let apps_token = self.exchange_token(&reader, "okta.apps.read").await?;
        let groups_token = self.exchange_token(&reader, "okta.groups.read").await?;
        let mut pages = 4096;
        let apps = self
            .collect::<App>(&apps_token.value, "/api/v1/apps", 1024, &mut pages)
            .await?;
        let groups = self
            .collect::<Group>(
                &groups_token.value,
                "/api/v1/groups",
                1024 - apps.len(),
                &mut pages,
            )
            .await?;
        let mut targets = Vec::with_capacity(apps.len() + groups.len());
        let mut remaining = 50_000;
        for app in apps {
            if !id_ok(&app.id) || !name_ok(&app.label) {
                return Err(invalid());
            }
            if app.status != "ACTIVE" {
                continue;
            }
            let rows = self
                .collect::<super::AppUser>(
                    &apps_token.value,
                    &format!("/api/v1/apps/{}/users", app.id),
                    remaining,
                    &mut pages,
                )
                .await?;
            remaining -= rows.len();
            let mut members = BTreeMap::new();
            for row in rows {
                let basis = match row.scope.as_str() {
                    "USER" => Basis::Direct,
                    "GROUP" => Basis::Inherited,
                    _ => return Err(invalid()),
                };
                if !id_ok(&row.id) || members.insert(row.id, basis).is_some() {
                    return Err(invalid());
                }
            }
            let launch_url = app
                .links
                .apps
                .into_iter()
                .find(|l| safe_link(&self.config.origin, &app.id, &l.href))
                .map(|l| l.href);
            targets.push(Target {
                kind: Kind::App,
                id: app.id,
                name: app.label,
                members,
                launch_url,
            });
        }
        for group in groups {
            if !id_ok(&group.id) || !name_ok(&group.profile.name) {
                return Err(invalid());
            }
            let rows = self
                .collect::<Member>(
                    &groups_token.value,
                    &format!("/api/v1/groups/{}/users", group.id),
                    remaining,
                    &mut pages,
                )
                .await?;
            remaining -= rows.len();
            let mut members = BTreeMap::new();
            for row in rows {
                if !id_ok(&row.id) || members.insert(row.id, Basis::Direct).is_some() {
                    return Err(invalid());
                }
            }
            targets.push(Target {
                kind: Kind::Group,
                id: group.id,
                name: group.profile.name,
                members,
                launch_url: None,
            });
        }
        targets.sort_unstable_by(|a, b| (&a.kind, &a.id).cmp(&(&b.kind, &b.id)));
        if targets
            .windows(2)
            .any(|w| w[0].kind == w[1].kind && w[0].id == w[1].id)
        {
            return Err(invalid());
        }
        if !Arc::ptr_eq(
            &reader,
            &self
                .reader
                .lock()
                .map_err(|_| Error::ReaderRotationRejected)?
                .credential,
        ) {
            return Err(Error::ReaderRotationRejected);
        }
        Ok(targets)
    }
}
fn name_ok(s: &str) -> bool {
    !s.trim().is_empty() && s.len() <= 512 && !s.chars().any(char::is_control)
}
fn invalid() -> Error {
    Error::Decode("invalid catalog entry".into())
}

#[cfg(test)]
mod tests {
    use super::safe_link;
    #[test]
    fn a05_launch_links_are_bound_to_provider_app() {
        let origin = "https://only.example";
        assert!(safe_link(
            origin,
            "abc",
            "https://only.example/home/workforce/abc/1"
        ));
        for href in [
            "https://other.example/home/workforce/abc/1",
            "https://only.example/home/workforce/other/1",
            "https://only.example/redirect?to=abc",
            "https://only.example/home/workforce/abc/1?to=elsewhere",
            "https://only.example/home/workforce/abc/%2f",
            "https://user@only.example/home/workforce/abc/1",
        ] {
            assert!(!safe_link(origin, "abc", href));
        }
    }
}
