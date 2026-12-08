use jiff::Timestamp;
use super::{guid, Reader};
use pw_adminops::workforce::{GraphCheckpoint, GraphObservation, Group, Store, User};
use pw_audit::{AuditEvent, AuditIntent, Log, ReleaseRef};
use pw_backend::{Backend, Batch, Condition, Item, Mutation};
use pw_errs::{Error, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::Arc,
};
const DELTA: &str = "/v1.0/groups/delta";
const LIMIT: usize = 1024;
#[derive(Serialize, Deserialize, Clone)]
enum Query {
    Delta,
    Assignments,
    Direct(String),
    User(String),
    List(usize),
}
#[derive(Serialize, Deserialize)]
struct Progress {
    base: u64,
    started: i64,
    pages: usize,
    queue: VecDeque<Query>,
    next: Option<String>,
    delta: Option<String>,
    live: BTreeSet<String>,
    assigned: BTreeSet<String>,
    direct_groups: BTreeSet<String>,
    users: BTreeMap<String, User>,
    groups: BTreeMap<String, Group>,
}
#[derive(Serialize, Deserialize)]
struct Journal<T> {
    fingerprint: String,
    progress: T,
    release: ReleaseRef,
}
#[derive(Deserialize)]
struct Page {
    value: Vec<serde_json::Value>,
    #[serde(rename = "@odata.nextLink")]
    next: Option<String>,
    #[serde(rename = "@odata.deltaLink")]
    delta: Option<String>,
}
pub(super) struct Sync {
    backend: Arc<dyn Backend>,
    audit: Arc<dyn Log>,
    store: Store,
}
fn invalid() -> Error {
    Error::bad_parameter("incomplete or invalid Graph observation")
}
fn field<'a>(v: &'a serde_json::Value, k: &str) -> Result<&'a str> {
    v.get(k).and_then(|v| v.as_str()).ok_or_else(invalid)
}
fn id<'a>(v: &'a serde_json::Value, k: &str) -> Result<&'a str> {
    let s = field(v, k)?;
    if !guid(s) {
        return Err(invalid());
    }
    Ok(s)
}
impl Sync {
    pub(super) fn new(backend: Arc<dyn Backend>, audit: Arc<dyn Log>) -> Self {
        Self {
            store: Store::new(backend.clone(), audit.clone()),
            backend,
            audit,
        }
    }
    async fn body<T: DeserializeOwned>(mut response: reqwest::Response) -> Result<T> {
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| Error::unavailable("partial Graph response"))?
        {
            if chunk.len() > 1024 * 1024 - bytes.len() {
                return Err(invalid());
            }
            bytes.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&bytes).map_err(|_| invalid())
    }
    async fn token(&self, r: &Reader) -> Result<String> {
        #[derive(Deserialize)]
        struct Token {
            access_token: String,
            token_type: String,
        }
        let res = r
            .http
            .post(&r.token_url)
            .form(&[
                ("grant_type", "client_credentials"),
                ("scope", "https://graph.microsoft.com/.default"),
                ("client_id", r.config.client_id.as_str()),
                ("client_secret", r.secret.as_str()),
            ])
            .send()
            .await
            .map_err(|_| Error::unavailable("workforce token transport"))?;
        if !res.status().is_success() {
            return Err(Error::unauthenticated("workforce token denied"));
        }
        let t: Token = Self::body(res).await?;
        if !t.token_type.eq_ignore_ascii_case("bearer") || t.access_token.is_empty() {
            return Err(invalid());
        }
        Ok(t.access_token)
    }
    async fn read<T: DeserializeOwned>(r: &Reader, token: &str, url: reqwest::Url) -> Result<T> {
        let res = r
            .http
            .get(url)
            .bearer_auth(token)
            .header("ConsistencyLevel", "eventual")
            .send()
            .await
            .map_err(|_| Error::unavailable("Graph transport"))?;
        match res.status().as_u16() {
            200 => Self::body(res).await,
            410 => Err(Error::history_unavailable("expired Graph cursor")),
            401 => Err(Error::unauthenticated("Graph token expired")),
            403 => Err(Error::access_denied("Graph consent unavailable")),
            400 => {
                // Some expired directory cursors return 400 rather than 410. Never reset on arbitrary validation errors.
                let error: serde_json::Value = Self::body(res).await?;
                if error
                    .pointer("/error/code")
                    .and_then(|c| c.as_str())
                    .is_some_and(|c| c.eq_ignore_ascii_case("syncStateNotFound"))
                {
                    Err(Error::history_unavailable(
                        "lost Graph synchronization state",
                    ))
                } else {
                    Err(invalid())
                }
            }
            _ => Err(Error::unavailable("Graph observation incomplete")),
        }
    }
    async fn load(&self, r: &Reader, key: &str) -> Result<(Option<Progress>, Condition)> {
        let item = match self.backend.get(key).await {
            Ok(i) => i,
            Err(Error::NotFound(_)) => return Ok((None, Condition::Absent { key: key.into() })),
            Err(e) => return Err(e),
        };
        let j: Journal<Progress> = serde_json::from_slice(&item.value).map_err(|_| invalid())?;
        if j.fingerprint != r.fingerprint
            || self
                .audit
                .check_release(&j.release)
                .await?
                .committed_revision
                != item.revision
        {
            return Err(Error::access_denied("unaccepted Graph checkpoint"));
        }
        Ok((
            Some(j.progress),
            Condition::Revision {
                key: item.key,
                revision: item.revision,
            },
        ))
    }
    async fn stage(
        &self,
        r: &Reader,
        key: &str,
        p: &Progress,
        previous: Condition,
    ) -> Result<Condition> {
        let mut e = AuditEvent::new("workforce.graph.page")
            .with("cluster", &r.scope.cluster)
            .with("tenant", &r.scope.tenant)
            .with("integration", &r.scope.integration)
            .with("page", p.pages.to_string());
        e.phase = "commit".into();
        let data = serde_json::to_vec(&Journal {
            fingerprint: r.fingerprint.clone(),
            progress: p,
            release: e.release_ref(),
        })
        .map_err(|_| invalid())?;
        if data.len() > 160 * 1024 {
            return Err(Error::bad_parameter("workforce scan capacity exceeded"));
        }
        let checks = vec![previous];
        let batch = Batch {
            operation_id: e.operation_id.clone(),
            checks: checks.clone(),
            writes: vec![Mutation::Put(Item::new(key, data))],
        };
        let receipt = self
            .audit
            .commit(AuditIntent::new(e, checks, None), batch)
            .await?;
        Ok(Condition::Revision {
            key: key.into(),
            revision: receipt.committed_revision,
        })
    }
    pub(super) async fn run(&self, r: &Reader) -> Result<()> {
        // Capture authority *before* network reads. A delayed older replica must never replace a newer observation.
        let (base, cursor) = self.store.graph_baseline(&r.scope, &r.fingerprint).await?;
        let key = format!("/workforce_graph_pages/{}", r.fingerprint);
        let (old, mut predicate) = self.load(r, &key).await?;
        let now = Timestamp::now().as_second();
        let ceiling = r.config.stale_after_secs as i64;
        let mut p = old
            .filter(|p| p.base == base && p.started <= now && p.started + ceiling > now)
            .unwrap_or_else(|| Progress {
                base,
                started: now,
                pages: 0,
                queue: [Query::Delta, Query::Assignments].into(),
                next: cursor.as_ref().map(|c| c.delta_link.clone()),
                delta: None,
                live: cursor.map_or_else(BTreeSet::new, |c| c.live_groups),
                assigned: BTreeSet::new(),
                direct_groups: BTreeSet::new(),
                users: BTreeMap::new(),
                groups: BTreeMap::new(),
            });
        let token = self.token(r).await?;
        while let Some(query) = p.queue.front().cloned() {
            if p.pages >= 2048 || p.started + ceiling <= Timestamp::now().as_second() {
                return Err(Error::unavailable(
                    "Graph pass exceeds freshness or page limit",
                ));
            }
            match Self::advance(r, &token, &mut p, query).await {
                Ok(()) => {}
                Err(e @ (Error::HistoryUnavailable(_) | Error::AccessDenied(_))) => {
                    self.store
                        .reset_graph(&r.scope, base, &r.fingerprint)
                        .await?;
                    return Err(e);
                }
                Err(e) => return Err(e),
            }
            p.pages += 1;
            predicate = self.stage(r, &key, &p, predicate).await?;
        }
        let checkpoint = GraphCheckpoint {
            delta_link: p.delta.ok_or_else(invalid)?,
            live_groups: p.live,
        };
        self.store
            .commit_graph(
                &r.scope,
                base,
                &r.fingerprint,
                GraphObservation {
                    users: p.users,
                    groups: p.groups,
                    fresh_until: p.started + ceiling,
                    checkpoint: Some(checkpoint),
                },
                "graph-reader",
            )
            .await?;
        Ok(())
    }
    async fn advance(r: &Reader, token: &str, p: &mut Progress, q: Query) -> Result<()> {
        let path = match &q {
            Query::Delta => DELTA.into(),
            Query::Assignments => format!(
                "/v1.0/servicePrincipals/{}/appRoleAssignedTo",
                r.config.service_principal_id
            ),
            Query::Direct(g) => format!("/v1.0/groups/{g}/members/microsoft.graph.user"),
            Query::User(u) => format!("/v1.0/users/{u}"),
            Query::List(i) => format!(
                "/v1.0/groups/{}/transitiveMembers/microsoft.graph.user",
                r.config
                    .list_bindings
                    .get(*i)
                    .ok_or_else(invalid)?
                    .external_id
            ),
        };
        let url = if let Some(n) = p.next.take() {
            r.continuation(&path, &n)?
        } else {
            let mut url = r.url(&path)?;
            let mut args = url.query_pairs_mut();
            match &q {
                Query::Delta => {
                    args.append_pair("$select", "id,members").append_pair(
                        "$filter",
                        &r.config
                            .list_bindings
                            .iter()
                            .map(|b| format!("id eq '{}'", b.external_id))
                            .collect::<Vec<_>>()
                            .join(" or "),
                    );
                }
                Query::Assignments => {
                    args.append_pair("$select", "principalId,principalType,resourceId");
                }
                Query::User(_) => {
                    args.append_pair("$select", "id,userPrincipalName,accountEnabled");
                }
                _ => {
                    args.append_pair("$select", "id")
                        .append_pair("$count", "true");
                }
            };
            drop(args);
            url
        };
        if let Query::User(expected) = &q {
            let v: serde_json::Value = Self::read(r, token, url).await?;
            let uid = id(&v, "id")?;
            if uid != expected {
                return Err(invalid());
            }
            p.users.insert(
                uid.into(),
                User {
                    id: uid.into(),
                    external_id: uid.into(),
                    user_name: field(&v, "userPrincipalName")?.into(),
                    active: v
                        .get("accountEnabled")
                        .and_then(|v| v.as_bool())
                        .ok_or_else(invalid)?,
                },
            );
            p.queue.pop_front();
            return Ok(());
        }
        let page: Page = Self::read(r, token, url).await?;
        for v in page.value {
            match &q {
                Query::Delta => {
                    let g = id(&v, "id")?;
                    if !r.config.list_bindings.iter().any(|b| b.external_id == g) {
                        return Err(invalid());
                    }
                    if v.get("@removed").is_some() {
                        p.live.remove(g);
                    } else {
                        p.live.insert(g.into());
                    }
                }
                Query::Assignments => {
                    if id(&v, "resourceId")? != r.config.service_principal_id {
                        return Err(invalid());
                    }
                    let principal = id(&v, "principalId")?;
                    match field(&v, "principalType")? {
                        "User" => {
                            p.assigned.insert(principal.into());
                        }
                        "Group" => {
                            p.direct_groups.insert(principal.into());
                        }
                        "ServicePrincipal" => {}
                        _ => return Err(invalid()),
                    }
                }
                Query::Direct(_) => {
                    p.assigned.insert(id(&v, "id")?.into());
                }
                Query::List(i) => {
                    let b = &r.config.list_bindings[*i];
                    let member = id(&v, "id")?;
                    if p.users.get(member).is_some_and(|u| u.active) {
                        let g = p.groups.entry(b.id.clone()).or_insert_with(|| Group {
                            id: b.id.clone(),
                            display_name: b.title.clone(),
                            external_id: Some(b.external_id.clone()),
                            members: vec![],
                        });
                        if !g.members.iter().any(|m| m == member) {
                            g.members.push(member.into());
                        }
                    }
                }
                Query::User(_) => return Err(invalid()),
            }
            if p.assigned.len() + p.direct_groups.len() > LIMIT {
                return Err(Error::bad_parameter(
                    "workforce assignment capacity exceeded",
                ));
            }
        }
        if let Some(n) = page.next {
            r.continuation(&path, &n)?;
            p.next = Some(n);
            return Ok(());
        }
        p.queue.pop_front();
        match q {
            Query::Delta => {
                let d = page.delta.ok_or_else(invalid)?;
                r.continuation(&path, &d)?;
                p.delta = Some(d);
            }
            Query::Assignments => p
                .queue
                .extend(p.direct_groups.iter().cloned().map(Query::Direct)),
            _ => {}
        }
        if p.queue.is_empty() && matches!(q, Query::Assignments | Query::Direct(_)) {
            p.queue.extend(p.assigned.iter().cloned().map(Query::User));
            p.queue.extend(
                r.config
                    .list_bindings
                    .iter()
                    .enumerate()
                    .filter(|(_, b)| p.live.contains(&b.external_id))
                    .map(|(i, _)| Query::List(i)),
            );
        }
        if let Query::List(i) = q {
            if let Some(g) = p.groups.get_mut(&r.config.list_bindings[i].id) {
                g.members.sort_unstable();
            }
        }
        Ok(())
    }
}
