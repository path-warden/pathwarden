//! Independent Okta observations. No role, session or assignment records are writable here.
use pw_audit::{AuditEvent, AuditIntent, Log};
use pw_backend::{Backend, Batch, Condition, Item, Mutation};
use pw_errs::{Error, Result};
use pw_okta_client::telemetry::{Event, Fact, LogPage};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const MAX_EVENTS: usize = 256;
const MAX_FACTS: usize = 4096;
const MAX_PATHS: usize = 4096;
// Backend batches have a 1 MiB *serialized* limit, including JSON serialization of byte arrays.
const MAX_PAGE_BYTES: usize = 160 * 1024;
#[cfg(test)]
mod tests;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scope {
    pub cluster: String,
    pub tenant: String,
    pub integration: String,
}
impl Scope {
    pub fn new(cluster: &str, tenant: &str, integration: &str) -> Result<Self> {
        let scope = Self {
            cluster: cluster.into(),
            tenant: tenant.into(),
            integration: integration.into(),
        };
        scope.validate()?;
        Ok(scope)
    }
    fn validate(&self) -> Result<()> {
        if [&self.cluster, &self.tenant, &self.integration]
            .into_iter()
            .any(|s| {
                s.len() > 128
                    || s.is_empty()
                    || s == "."
                    || s == ".."
                    || !s
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
            })
        {
            return Err(Error::bad_parameter("invalid telemetry scope"));
        }
        Ok(())
    }
    fn root(&self) -> Result<String> {
        self.validate()?;
        Ok(format!(
            "/telemetry/okta/{}/{}/{}",
            self.cluster, self.tenant, self.integration
        ))
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    pub fingerprint: String,
    pub retention_secs: u64,
    pub stale_secs: u64,
}
#[derive(Clone, Copy, Debug)]
pub enum Stream {
    Log,
    Inventory,
}
#[derive(Clone, Copy, Debug)]
pub enum Command {
    Disable,
    Purge,
}
#[derive(Clone)]
pub struct Work {
    pub cursor: Option<String>,
    pub last_log: u64,
    pub last_inventory: u64,
    control: Condition,
    log: Checked<Progress>,
    inventory: Checked<Progress>,
    retention: u64,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Path {
    pub from: String,
    pub via: String,
    pub to: String,
}
#[derive(Clone, Debug, Serialize)]
pub struct Health {
    pub last_success: Option<u64>,
    pub stale: bool,
    pub gap: bool,
}
#[derive(Clone, Debug, Serialize)]
pub struct View {
    pub revision: u64,
    pub enabled: bool,
    pub purged: bool,
    pub retention_secs: u64,
    pub stale_secs: u64,
    pub log: Health,
    pub inventory: Health,
    pub events: Vec<Event>,
    pub facts: Vec<Fact>,
    pub paths: Vec<Path>,
    pub paths_truncated: bool,
}
#[derive(Serialize, Deserialize)]
struct Control {
    revision: u64,
    enabled: bool,
    purged: bool,
    policy: Policy,
}
#[derive(Clone, Default, Serialize, Deserialize)]
struct Progress {
    attempt: u64,
    success: Option<u64>,
    failed: bool,
    gap: bool,
    cursor: Option<String>,
}
impl Progress {
    fn health(&self, now: u64, stale: u64) -> Health {
        Health {
            last_success: self.success,
            stale: self.failed || self.success.is_none_or(|t| now.saturating_sub(t) >= stale),
            gap: self.gap,
        }
    }
}
#[derive(Clone)]
struct Checked<T> {
    value: T,
    check: Condition,
}
fn encode(v: &impl Serialize) -> Result<Vec<u8>> {
    serde_json::to_vec(v).map_err(|_| Error::internal("telemetry encoding failed"))
}
fn decode<T: DeserializeOwned>(v: &[u8]) -> Result<T> {
    serde_json::from_slice(v).map_err(|_| Error::unavailable("invalid stored telemetry"))
}
fn checked<T: DeserializeOwned>(item: Item) -> Result<Checked<T>> {
    Ok(Checked {
        value: decode(&item.value)?,
        check: Condition::Revision {
            key: item.key,
            revision: item.revision,
        },
    })
}
fn put(key: &str, v: &impl Serialize) -> Result<Mutation> {
    Ok(Mutation::Put(Item::new(key, encode(v)?)))
}
fn expiry(t: u64) -> Result<SystemTime> {
    UNIX_EPOCH
        .checked_add(Duration::from_secs(t))
        .ok_or_else(|| Error::bad_parameter("invalid observation expiry"))
}
fn now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::unavailable("invalid telemetry clock"))?
        .as_secs())
}
#[derive(Clone)]
pub struct Store {
    backend: Arc<dyn Backend>,
    audit: Arc<dyn Log>,
}
impl Store {
    pub fn new(backend: Arc<dyn Backend>, audit: Arc<dyn Log>) -> Self {
        Self { backend, audit }
    }
    async fn control(&self, root: &str) -> Result<Checked<Control>> {
        checked(self.backend.get(root).await?)
    }
    async fn progress(&self, key: String) -> Result<Checked<Progress>> {
        match self.backend.get(&key).await {
            Ok(item) => checked(item),
            Err(Error::NotFound(_)) => Ok(Checked {
                value: Progress::default(),
                check: Condition::Absent { key },
            }),
            Err(e) => Err(e),
        }
    }
    async fn events(&self, root: &str) -> Result<Vec<Item>> {
        let prefix = format!("{root}/events/");
        let rows = self
            .backend
            .get_range(&prefix, &format!("{prefix}\u{10ffff}"), MAX_EVENTS + 1)
            .await?;
        if rows.len() > MAX_EVENTS {
            return Err(Error::unavailable(
                "telemetry event capacity invariant violated",
            ));
        }
        Ok(rows)
    }
    pub async fn enroll(&self, s: &Scope, p: &Policy) -> Result<()> {
        let root = s.root()?;
        if p.fingerprint.is_empty()
            || !(86_400..=2_592_000).contains(&p.retention_secs)
            || !(1..=p.retention_secs).contains(&p.stale_secs)
        {
            return Err(Error::bad_parameter("invalid telemetry policy"));
        }
        let item = Item::new(
            &root,
            encode(&Control {
                revision: 1,
                enabled: true,
                purged: false,
                policy: p.clone(),
            })?,
        );
        match self.backend.create(item).await {
            Ok(_) => Ok(()),
            Err(Error::AlreadyExists(_)) if self.control(&root).await?.value.policy == *p => Ok(()),
            Err(Error::AlreadyExists(_)) => Err(Error::bad_parameter(
                "telemetry enrollment binding changed; use a new integration ID",
            )),
            Err(e) => Err(e),
        }
    }
    pub async fn work(&self, s: &Scope, p: &Policy) -> Result<Option<Work>> {
        let root = s.root()?;
        let c = self.control(&root).await?;
        if &c.value.policy != p {
            return Err(Error::access_denied("telemetry binding mismatch"));
        }
        if !c.value.enabled {
            return Ok(None);
        }
        let log = self.progress(format!("{root}/log")).await?;
        let inventory = self.progress(format!("{root}/inventory")).await?;
        Ok(Some(Work {
            cursor: log.value.cursor.clone(),
            last_log: log.value.attempt,
            last_inventory: inventory.value.attempt,
            control: c.check,
            log,
            inventory,
            retention: p.retention_secs,
        }))
    }
    async fn publish(
        &self,
        root: &str,
        work: Work,
        stream: Stream,
        mut writes: Vec<Mutation>,
        update: impl FnOnce(&mut Progress),
    ) -> Result<()> {
        if !matches!(&work.control, Condition::Revision{key,..} if key==root) {
            return Err(Error::access_denied("telemetry work scope mismatch"));
        }
        let (mut progress, kind) = match stream {
            Stream::Log => (work.log, "log"),
            Stream::Inventory => (work.inventory, "inventory"),
        };
        update(&mut progress.value);
        writes.push(put(&format!("{root}/{kind}"), &progress.value)?);
        self.backend
            .conditional_batch(Batch {
                operation_id: crate::random_token()?,
                checks: vec![work.control, progress.check],
                writes,
            })
            .await?;
        Ok(())
    }
    pub async fn commit_log(&self, s: &Scope, work: Work, page: LogPage, now: u64) -> Result<()> {
        let root = s.root()?;
        if page.next.is_empty() || page.next.len() > 4096 || page.events.len() > 100 {
            return self.failure(s, work, Stream::Log, true, now).await;
        }
        let mut existing = BTreeMap::new();
        for item in self.events(&root).await? {
            let e: Event = decode(&item.value)?;
            existing.insert(e.uuid, (e.published, item.key));
        }
        let mut added = BTreeMap::new();
        for e in page.events {
            if e.published.saturating_add(work.retention) <= now
                || existing.contains_key(&e.uuid)
                || added.contains_key(&e.uuid)
            {
                continue;
            }
            let digest = ring::digest::digest(&ring::digest::SHA256, e.uuid.as_bytes());
            let key = format!("{root}/events/{}", hex::encode(digest));
            let expires = expiry(now.min(e.published).saturating_add(work.retention))?;
            let item = Item::new(key, encode(&e)?).with_expiry(expires);
            added.insert(e.uuid, (e.published, item));
        }
        let mut writes = Vec::new();
        let mut gap = false;
        // Evict oldest observations first, including late-arriving members of this page.
        if existing.len() + added.len() > MAX_EVENTS {
            gap = true;
            let mut order: Vec<_> = existing
                .iter()
                .map(|(id, (t, _))| (*t, id.clone()))
                .chain(added.iter().map(|(id, (t, _))| (*t, id.clone())))
                .collect();
            order.sort_unstable();
            for (_, id) in order.iter().take(order.len() - MAX_EVENTS) {
                if let Some((_, key)) = existing.remove(id) {
                    writes.push(Mutation::Delete {
                        key,
                        expected_revision: None,
                    });
                } else {
                    added.remove(id);
                }
            }
        }
        let mut bytes = 0;
        for (_, (_, item)) in added {
            bytes += item.value.len();
            if bytes > MAX_PAGE_BYTES {
                gap = true;
                break;
            }
            writes.push(Mutation::Put(item));
        }
        self.publish(&root, work, Stream::Log, writes, |p| {
            p.success = Some(now);
            p.attempt = now;
            p.failed = false;
            p.cursor = Some(page.next);
            p.gap |= gap;
        })
        .await
    }
    pub async fn commit_inventory(
        &self,
        s: &Scope,
        work: Work,
        mut facts: Vec<Fact>,
        now: u64,
    ) -> Result<()> {
        let root = s.root()?;
        facts.sort_unstable();
        facts.dedup();
        let bytes = encode(&facts)?;
        if facts.len() > MAX_FACTS || bytes.len() > MAX_PAGE_BYTES {
            return self.failure(s, work, Stream::Inventory, true, now).await;
        }
        let item = Item::new(format!("{root}/facts"), bytes)
            .with_expiry(expiry(now.saturating_add(work.retention))?);
        self.publish(
            &root,
            work,
            Stream::Inventory,
            vec![Mutation::Put(item)],
            |p| {
                p.attempt = now;
                p.success = Some(now);
                p.failed = false;
            },
        )
        .await
    }
    pub async fn failure(
        &self,
        s: &Scope,
        work: Work,
        stream: Stream,
        gap: bool,
        now: u64,
    ) -> Result<()> {
        self.publish(&s.root()?, work, stream, vec![], |p| {
            p.attempt = now;
            p.failed = true;
            p.gap |= gap;
        })
        .await
    }
    pub async fn view(&self, s: &Scope, now: u64) -> Result<View> {
        let root = s.root()?;
        let c = self.control(&root).await?;
        let log = self.progress(format!("{root}/log")).await?;
        let inv = self.progress(format!("{root}/inventory")).await?;
        let retention = c.value.policy.retention_secs;
        let stale = c.value.policy.stale_secs;
        let mut events = Vec::new();
        for row in self.events(&root).await? {
            let e: Event = decode(&row.value)?;
            if e.published.saturating_add(retention) > now {
                events.push(e);
            }
        }
        events.sort_unstable_by(|a, b| b.published.cmp(&a.published).then(a.uuid.cmp(&b.uuid)));
        let facts: Vec<Fact> = if inv
            .value
            .success
            .is_some_and(|t| t.saturating_add(retention) > now)
        {
            match self.backend.get(&format!("{root}/facts")).await {
                Ok(item) => decode(&item.value)?,
                Err(Error::NotFound(_)) => vec![],
                Err(e) => return Err(e),
            }
        } else {
            vec![]
        };
        self.backend
            .watermark(&[c.check, log.check, inv.check])
            .await?;
        let (paths, paths_truncated) = infer(&facts);
        Ok(View {
            revision: c.value.revision,
            enabled: c.value.enabled,
            purged: c.value.purged,
            retention_secs: retention,
            stale_secs: stale,
            log: log.value.health(now, stale),
            inventory: inv.value.health(now, stale),
            events,
            facts,
            paths,
            paths_truncated,
        })
    }
    pub async fn change(
        &self,
        s: &Scope,
        expected_revision: u64,
        command: Command,
        actor: &str,
        mut checks: Vec<Condition>,
    ) -> Result<View> {
        let root = s.root()?;
        let Checked {
            value: mut c,
            check,
        } = self.control(&root).await?;
        if c.revision != expected_revision {
            return Err(Error::already_exists("telemetry revision changed"));
        }
        checks.push(check);
        let mut writes = Vec::new();
        let action = match command {
            Command::Disable if c.enabled => {
                c.enabled = false;
                "telemetry.disable"
            }
            Command::Purge if !c.enabled && !c.purged => {
                for item in self.events(&root).await? {
                    writes.push(Mutation::Delete {
                        key: item.key,
                        expected_revision: None,
                    });
                }
                for key in ["facts", "inventory", "log"] {
                    let key = format!("{root}/{key}");
                    match self.backend.get(&key).await {
                        Ok(_) => writes.push(Mutation::Delete {
                            key,
                            expected_revision: None,
                        }),
                        Err(Error::NotFound(_)) => (),
                        Err(e) => return Err(e),
                    }
                }
                c.purged = true;
                "telemetry.purge"
            }
            _ => {
                return Err(Error::bad_parameter(
                    "invalid telemetry lifecycle transition",
                ))
            }
        };
        c.revision += 1;
        writes.push(put(&root, &c)?);
        let mut event = AuditEvent::new(action)
            .with("cluster", &s.cluster)
            .with("tenant", &s.tenant)
            .with("integration", &s.integration)
            .with("actor", actor);
        event.phase = "commit".into();
        let batch = Batch {
            operation_id: event.operation_id.clone(),
            checks: checks.clone(),
            writes,
        };
        if !self.audit.is_bound_to(self.backend.as_ref()) {
            return Err(Error::unavailable("telemetry audit unavailable"));
        }
        self.audit
            .commit(AuditIntent::new(event, checks, None), batch)
            .await?;
        self.view(s, now()?).await
    }
}
fn infer(facts: &[Fact]) -> (Vec<Path>, bool) {
    let mut targets: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for f in facts {
        if matches!(
            f.kind.as_str(),
            "app_direct" | "app_group" | "assigned_role" | "role_via_group"
        ) {
            targets.entry(&f.from).or_default().insert(&f.to);
        }
    }
    let mut paths = Vec::new();
    for f in facts.iter().filter(|f| f.kind == "token_owner") {
        if let Some(edges) = targets.get(f.to.as_str()) {
            for &to in edges {
                if paths.len() == MAX_PATHS {
                    return (paths, true);
                }
                paths.push(Path {
                    from: f.from.clone(),
                    via: f.to.clone(),
                    to: to.into(),
                });
            }
        }
    }
    (paths, false)
}
