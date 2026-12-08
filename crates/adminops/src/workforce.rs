//! A workforce enrollment owns one login source, never a global username or a role definition.
//! Restrictive changes rotate a *source-scoped* signing ancestor. This deliberately invalidates
//! all credentials of that source, without touching another integration or trusting an IdP token.
use jiff::Timestamp;
use pw_audit::{AuditEvent, AuditIntent, Log, ReleaseRef};
use pw_backend::{Backend, Batch, Condition, Item, Mutation};
use pw_errs::{Error, Result};
use pw_locks::revocation::{revoke_subject, subject_key};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scope {
    pub cluster: String,
    pub tenant: String,
    pub integration: String,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Mode {
    Scim,
    Entra,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct List {
    pub id: String,
    pub title: String,
    pub roles: Vec<String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Enrollment {
    pub scope: Scope,
    pub connector: String,
    pub issuer: String,
    pub mode: Mode,
    pub lists: Vec<List>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    pub id: String,
    pub external_id: String,
    pub user_name: String,
    pub active: bool,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Group {
    pub id: String,
    pub external_id: Option<String>,
    pub display_name: String,
    pub members: Vec<String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub revision: u64,
    pub enabled: bool,
    pub users: BTreeMap<String, User>,
    pub groups: BTreeMap<String, Group>,
    pub fresh_until: i64,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    PutUser(User),
    DeleteUser(String),
    PutGroup(Group),
    DeleteGroup(String),
}
#[derive(Serialize, Deserialize)]
struct Record {
    enrollment: Enrollment,
    source_publication: Vec<Condition>,
    snapshot: Snapshot,
    adopted: BTreeMap<String, String>,
    release: ReleaseRef,
    epoch: ReleaseRef,
    reader: String,
    checkpoint: Option<GraphCheckpoint>,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct GraphCheckpoint {
    pub delta_link: String,
    pub live_groups: BTreeSet<String>,
}
pub struct GraphObservation {
    pub users: BTreeMap<String, User>,
    pub groups: BTreeMap<String, Group>,
    pub fresh_until: i64,
    pub checkpoint: Option<GraphCheckpoint>,
}
#[derive(Serialize, Deserialize)]
struct Owner {
    scope: Scope,
    release: ReleaseRef,
}
#[derive(Debug, Serialize)]
pub struct DisconnectReceipt {
    pub revision: u64,
    pub retained_users: usize,
    pub retained_groups: usize,
    pub release: ReleaseRef,
}
pub struct LoginDecision {
    pub grant: Option<LoginGrant>,
    pub checks: Vec<Condition>,
}
pub struct LoginGrant {
    pub username: String,
    pub roles: Vec<String>,
    pub fresh_until: i64,
}
pub struct Store {
    backend: Arc<dyn Backend>,
    audit: Arc<dyn Log>,
}
fn valid(s: &str) -> bool {
    !s.is_empty() && s.len() <= 2048 && s.trim() == s && !s.chars().any(char::is_control)
}
fn scope_key(s: &Scope) -> Result<String> {
    if [&s.cluster, &s.tenant, &s.integration]
        .iter()
        .any(|v| !valid(v) || v.len() > 255 || v.contains('/'))
    {
        return Err(Error::bad_parameter("invalid workforce scope"));
    }
    Ok(format!(
        "/workforce_authorities/{}/{}/{}",
        s.cluster, s.tenant, s.integration
    ))
}
fn source(cluster: &str, connector: &str) -> String {
    format!("workforce-source:{}:{cluster}:{connector}", cluster.len())
}
fn owner_key(source: &str) -> String {
    format!(
        "/workforce_owners/{}",
        hex::encode(ring::digest::digest(
            &ring::digest::SHA256,
            source.as_bytes()
        ))
    )
}
fn valid_title(s: &str) -> bool {
    s.len() <= 2048 && !s.trim().is_empty() && !s.chars().any(char::is_control)
}
fn normalized(name: &str) -> String {
    name.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}
fn encode(v: &impl Serialize) -> Result<Vec<u8>> {
    serde_json::to_vec(v).map_err(|_| Error::internal("workforce record encoding"))
}
fn revision(i: Item) -> Condition {
    Condition::Revision {
        key: i.key,
        revision: i.revision,
    }
}
impl Store {
    pub fn new(backend: Arc<dyn Backend>, audit: Arc<dyn Log>) -> Self {
        Self { backend, audit }
    }
    async fn accepted<T: serde::de::DeserializeOwned>(
        &self,
        key: &str,
        release: impl FnOnce(&T) -> &ReleaseRef,
    ) -> Result<(T, Condition)> {
        let item = self.backend.get(key).await?;
        if !self.audit.is_bound_to(self.backend.as_ref()) {
            return Err(Error::unavailable("workforce audit unavailable"));
        }
        let row: T = serde_json::from_slice(&item.value)
            .map_err(|_| Error::access_denied("invalid workforce authority"))?;
        let r = release(&row);
        if r.phase != "commit"
            || self.audit.check_release(r).await?.committed_revision != item.revision
        {
            return Err(Error::access_denied("unaccepted workforce authority"));
        }
        Ok((row, revision(item)))
    }
    async fn load(&self, s: &Scope) -> Result<(Record, Condition)> {
        let (r, c) = self
            .accepted(&scope_key(s)?, |r: &Record| &r.release)
            .await?;
        if r.enrollment.scope != *s {
            return Err(Error::access_denied("workforce scope mismatch"));
        }
        Ok((r, c))
    }
    pub async fn authority(&self, s: &Scope, mode: Mode, registration: &str) -> Result<Condition> {
        let (r, c) = self.load(s).await?;
        if !r.snapshot.enabled || r.enrollment.mode != mode || r.reader != registration {
            return Err(Error::access_denied("workforce enrollment unavailable"));
        }
        Ok(c)
    }
    pub async fn snapshot(&self, s: &Scope) -> Result<Snapshot> {
        Ok(self.load(s).await?.0.snapshot)
    }
    /// Same accepted read for lifecycle state and its cleanup receipt, including after restart.
    pub async fn status(&self, s: &Scope) -> Result<(Snapshot, Option<ReleaseRef>)> {
        let (r, _) = self.load(s).await?;
        let cleanup = (!r.snapshot.enabled).then_some(r.release);
        Ok((r.snapshot, cleanup))
    }
    pub async fn enroll(&self, e: &Enrollment, actor: &str) -> Result<Snapshot> {
        self.enroll_reader(e, "", actor).await
    }
    pub async fn enroll_reader(
        &self,
        e: &Enrollment,
        reader: &str,
        actor: &str,
    ) -> Result<Snapshot> {
        self.enroll_checked(e, reader, actor, Vec::new()).await
    }
    /// Fence the source connector publication through the enrollment commit.
    pub async fn enroll_checked(
        &self,
        e: &Enrollment,
        reader: &str,
        actor: &str,
        mut checks: Vec<Condition>,
    ) -> Result<Snapshot> {
        let key = scope_key(&e.scope)?;
        if !valid(&e.connector) || !valid(&e.issuer) || e.lists.is_empty() || e.lists.len() > 256 {
            return Err(Error::bad_parameter("invalid workforce enrollment"));
        }
        let mut ids = BTreeSet::new();
        for l in &e.lists {
            if !valid(&l.id)
                || !valid_title(&l.title)
                || !ids.insert(&l.id)
                || l.roles.is_empty()
                || l.roles.iter().any(|r| !valid(r))
            {
                return Err(Error::bad_parameter("invalid governed list"));
            }
        }
        match self.load(&e.scope).await {
            Ok((r, revision))
                if r.enrollment == *e && r.reader == reader && r.source_publication == checks =>
            {
                checks.push(revision);
                self.backend.watermark(&checks).await?;
                return Ok(r.snapshot);
            }
            Ok(_) => return Err(Error::already_exists("enrollment differs")),
            Err(Error::NotFound(_)) => {}
            Err(err) => return Err(err),
        }
        let src = source(&e.scope.cluster, &e.connector);
        let index = owner_key(&src);
        let event = Self::event(e, actor, "workforce.enrolled");
        let release = event.release_ref();
        let row = Record {
            enrollment: e.clone(),
            source_publication: checks.clone(),
            snapshot: Snapshot {
                revision: 1,
                enabled: true,
                users: BTreeMap::new(),
                groups: BTreeMap::new(),
                fresh_until: if e.mode == Mode::Entra { 0 } else { i64::MAX },
            },
            adopted: BTreeMap::new(),
            release: release.clone(),
            epoch: release.clone(),
            reader: reader.into(),
            checkpoint: None,
        };
        let owner = Owner {
            scope: e.scope.clone(),
            release,
        };
        checks.extend([
            Condition::Absent { key: key.clone() },
            Condition::Absent { key: index.clone() },
        ]);
        let writes = vec![
            Mutation::Put(Item::new(index, encode(&owner)?)),
            Mutation::Put(Item::new(key, encode(&row)?)),
        ];
        self.publish(event, checks, writes, Some(&src)).await?;
        Ok(row.snapshot)
    }
    fn event(e: &Enrollment, actor: &str, action: &str) -> AuditEvent {
        let mut event = AuditEvent::new(action)
            .with("cluster", &e.scope.cluster)
            .with("tenant", &e.scope.tenant)
            .with("integration", &e.scope.integration)
            .with("actor", actor);
        event.phase = "commit".into();
        event
    }
    async fn publish(
        &self,
        event: AuditEvent,
        checks: Vec<Condition>,
        writes: Vec<Mutation>,
        rotate: Option<&str>,
    ) -> Result<()> {
        let batch = Batch {
            operation_id: event.operation_id.clone(),
            checks: checks.clone(),
            writes,
        };
        let intent = AuditIntent::new(event, checks, None);
        if let Some(src) = rotate {
            revoke_subject(
                &self.backend,
                self.audit.clone(),
                src,
                src.as_bytes(),
                intent,
                async { Ok(batch) },
            )
            .await?;
        } else {
            self.audit.commit(intent, batch).await?;
        }
        Ok(())
    }
    async fn save(
        &self,
        r: &mut Record,
        checks: Vec<Condition>,
        actor: &str,
        action: &str,
        rotate: bool,
    ) -> Result<()> {
        r.snapshot.revision = r
            .snapshot
            .revision
            .checked_add(1)
            .ok_or_else(|| Error::unavailable("workforce revision exhausted"))?;
        let event = Self::event(&r.enrollment, actor, action)
            .with("revision", r.snapshot.revision.to_string());
        r.release = event.release_ref();
        let src = source(&r.enrollment.scope.cluster, &r.enrollment.connector);
        if rotate {
            r.epoch = r.release.clone();
        }
        let data = encode(r)?;
        // The backend accepts 1 MiB including serialized batch/receipt overhead.
        if data.len() > 160 * 1024 {
            return Err(Error::bad_parameter(
                "workforce authority exceeds enrollment capacity",
            ));
        }
        self.publish(
            event,
            checks,
            vec![Mutation::Put(Item::new(
                scope_key(&r.enrollment.scope)?,
                data,
            ))],
            rotate.then_some(src.as_str()),
        )
        .await
    }
    async fn editing(&self, s: &Scope, expected: u64) -> Result<(Record, Condition)> {
        let (r, c) = self.load(s).await?;
        if r.snapshot.revision != expected {
            return Err(Error::already_exists("workforce revision changed"));
        }
        if !r.snapshot.enabled {
            return Err(Error::access_denied("workforce disconnected"));
        }
        Ok((r, c))
    }
    pub async fn change(
        &self,
        s: &Scope,
        expected: u64,
        change: Change,
        actor: &str,
    ) -> Result<Snapshot> {
        let (mut r, c) = self.editing(s, expected).await?;
        if r.enrollment.mode != Mode::Scim {
            return Err(Error::access_denied("not SCIM authority"));
        }
        let (action, rotate) = match change {
            Change::PutUser(u) => {
                if !valid(&u.id) || !valid(&u.external_id) || !valid(&u.user_name) {
                    return Err(Error::bad_parameter("invalid workforce user"));
                }
                if r.snapshot.users.values().any(|p| {
                    p.id != u.id
                        && (p.external_id == u.external_id
                            || p.user_name.eq_ignore_ascii_case(&u.user_name))
                }) {
                    return Err(Error::already_exists("duplicate workforce user"));
                }
                let old = r.snapshot.users.get(&u.id);
                if old.is_some_and(|p| p.external_id != u.external_id) {
                    return Err(Error::bad_parameter("immutable workforce subject"));
                }
                let rotate = old.is_some_and(|p| p.active && !u.active);
                if !u.active {
                    for g in r.snapshot.groups.values_mut() {
                        g.members.retain(|id| id != &u.id);
                    }
                }
                r.snapshot.users.insert(u.id.clone(), u);
                ("workforce.user.put", rotate)
            }
            Change::DeleteUser(id) => {
                r.snapshot
                    .users
                    .remove(&id)
                    .ok_or_else(|| Error::not_found("workforce user"))?;
                r.adopted.remove(&id);
                for g in r.snapshot.groups.values_mut() {
                    g.members.retain(|m| m != &id);
                }
                ("workforce.user.deleted", true)
            }
            Change::PutGroup(mut g) => {
                if !valid(&g.id)
                    || !valid_title(&g.display_name)
                    || g.external_id.as_ref().is_some_and(|s| !valid(s))
                    || g.members
                        .iter()
                        .any(|id| !r.snapshot.users.get(id).is_some_and(|u| u.active))
                {
                    return Err(Error::bad_parameter(
                        "invalid group or inactive group member",
                    ));
                }
                g.members.sort_unstable();
                g.members.dedup();
                r.snapshot.groups.insert(g.id.clone(), g);
                ("workforce.group.put", true)
            }
            Change::DeleteGroup(id) => {
                r.snapshot
                    .groups
                    .remove(&id)
                    .ok_or_else(|| Error::not_found("workforce group"))?;
                ("workforce.group.deleted", true)
            }
        };
        self.save(&mut r, vec![c], actor, action, rotate).await?;
        Ok(r.snapshot)
    }
    pub async fn publish_graph(
        &self,
        s: &Scope,
        expected: u64,
        users: BTreeMap<String, User>,
        groups: BTreeMap<String, Group>,
        fresh_until: i64,
        actor: &str,
    ) -> Result<Snapshot> {
        self.commit_graph(
            s,
            expected,
            "",
            GraphObservation {
                users,
                groups,
                fresh_until,
                checkpoint: None,
            },
            actor,
        )
        .await
    }
    pub async fn graph_baseline(
        &self,
        s: &Scope,
        reader: &str,
    ) -> Result<(u64, Option<GraphCheckpoint>)> {
        let (r, _) = self.load(s).await?;
        if !r.snapshot.enabled || r.enrollment.mode != Mode::Entra || r.reader != reader {
            return Err(Error::access_denied("reader not enrolled"));
        }
        Ok((r.snapshot.revision, r.checkpoint))
    }
    pub async fn reset_graph(&self, s: &Scope, expected: u64, reader: &str) -> Result<()> {
        let (mut r, c) = self.editing(s, expected).await?;
        if r.reader != reader || r.enrollment.mode != Mode::Entra {
            return Err(Error::access_denied("reader not enrolled"));
        }
        r.checkpoint = None;
        r.snapshot.fresh_until = 0;
        self.save(
            &mut r,
            vec![c],
            "graph-reader",
            "workforce.graph.cursor_lost",
            true,
        )
        .await
    }
    pub async fn commit_graph(
        &self,
        s: &Scope,
        expected: u64,
        reader: &str,
        observation: GraphObservation,
        actor: &str,
    ) -> Result<Snapshot> {
        let GraphObservation {
            users,
            groups,
            fresh_until,
            checkpoint,
        } = observation;
        let (mut r, c) = self.editing(s, expected).await?;
        if r.reader != reader {
            return Err(Error::access_denied("reader binding differs"));
        }
        r.checkpoint = checkpoint;
        if r.enrollment.mode != Mode::Entra || fresh_until <= Timestamp::now().as_second() {
            return Err(Error::access_denied("invalid Graph observation"));
        }
        if users
            .iter()
            .any(|(id, u)| id != &u.id || id != &u.external_id || !valid(id))
            || groups.iter().any(|(id, g)| {
                id != &g.id
                    || !r.enrollment.lists.iter().any(|l| l.id == *id)
                    || g.members.iter().any(|m| !users.contains_key(m))
            })
        {
            return Err(Error::bad_parameter(
                "Graph observation outside enrolled bindings",
            ));
        }
        let rotate = r.snapshot.users != users
            || r.snapshot.groups != groups
            || fresh_until < r.snapshot.fresh_until;
        r.snapshot.users = users;
        r.snapshot.groups = groups;
        r.snapshot.fresh_until = fresh_until;
        self.save(&mut r, vec![c], actor, "workforce.graph.published", rotate)
            .await?;
        Ok(r.snapshot)
    }
    pub async fn disconnect(
        &self,
        s: &Scope,
        expected: u64,
        actor: &str,
        mut checks: Vec<Condition>,
    ) -> Result<DisconnectReceipt> {
        let (mut r, c) = self.editing(s, expected).await?;
        checks.push(c);
        r.snapshot.enabled = false;
        self.save(&mut r, checks, actor, "workforce.disconnected", true)
            .await?;
        Ok(DisconnectReceipt {
            revision: r.snapshot.revision,
            retained_users: r.snapshot.users.len(),
            retained_groups: r.snapshot.groups.len(),
            release: r.release,
        })
    }
    pub async fn admit(
        &self,
        cluster: &str,
        connector: &str,
        issuer: &str,
        method: &str,
        stable_subject: Option<&str>,
        alias: &str,
    ) -> Result<LoginDecision> {
        let src = source(cluster, connector);
        let index = owner_key(&src);
        let marker = subject_key(&src);
        let (owner, owner_check) = match self.accepted(&index, |o: &Owner| &o.release).await {
            Ok(x) => x,
            Err(Error::NotFound(_)) => {
                let checks = vec![
                    Condition::Absent { key: index },
                    Condition::Absent { key: marker },
                ];
                self.backend.watermark(&checks).await?;
                return Ok(LoginDecision {
                    grant: None,
                    checks,
                });
            }
            Err(e) => return Err(e),
        };
        let (r, record_check) = self.load(&owner.scope).await?;
        if r.enrollment.scope.cluster != cluster
            || r.enrollment.connector != connector
            || r.enrollment.issuer != issuer
            || !r.snapshot.enabled
            || r.snapshot.fresh_until <= Timestamp::now().as_second()
            || !matches!(
                (r.enrollment.mode, method),
                (Mode::Scim, "saml") | (Mode::Entra, "oidc") | (Mode::Entra, "saml")
            )
        {
            return Err(Error::access_denied("workforce source unavailable"));
        }
        let subject = stable_subject
            .filter(|s| valid(s))
            .ok_or_else(|| Error::access_denied("immutable workforce subject required"))?;
        let u = r
            .snapshot
            .users
            .values()
            .find(|u| u.external_id == subject && u.active)
            .ok_or_else(|| Error::access_denied("inactive or unassigned workforce subject"))?;
        let roles = roles(&r, u);
        if roles.is_empty() {
            return Err(Error::access_denied(
                "no unambiguous governed list membership",
            ));
        }
        let username = r.adopted.get(&u.id).cloned().unwrap_or_else(|| {
            let key = format!("{src}:{}:{}", u.id.len(), u.id);
            format!(
                "workforce:{}",
                hex::encode(ring::digest::digest(&ring::digest::SHA256, key.as_bytes()))
            )
        });
        let accepted_epoch = self.audit.check_release(&r.epoch).await?;
        let cutoff = pw_locks::revocation::recovery_checks(
            &self.backend,
            &src,
            &r.epoch,
            &accepted_epoch.committed_revision,
        )
        .await?;
        // Local and legacy SCIM account reservations are not transferable by login label.
        pw_webuser::federated_principal(connector, issuer, Some(subject), alias)?;
        let mut checks = vec![
            owner_check,
            pw_locks::unclaimed_alias(alias),
            Condition::Absent {
                key: format!("/web_users/{alias}"),
            },
            Condition::Absent {
                key: pw_locks::revocation::account_key(alias),
            },
        ];
        checks.extend(cutoff);
        checks.extend(r.source_publication);
        let reserved = pw_locks::revocation::federated_alias_key(alias);
        match self.backend.get(&reserved).await {
            Ok(_) if r.adopted.contains_key(&u.id) => {
                let binding =
                    pw_webuser::WebUserStore::new(self.backend.clone(), 4, self.audit.clone())?
                        .federated_alias(alias)
                        .await?;
                if binding.principal != username
                    || binding.connector != connector
                    || binding.issuer != issuer
                {
                    return Err(Error::access_denied("conflicting federated alias"));
                }
                checks.push(Condition::Revision {
                    key: reserved,
                    revision: binding
                        .revision
                        .ok_or_else(|| Error::access_denied("missing alias revision"))?,
                });
            }
            Ok(_) => {
                return Err(Error::access_denied(
                    "existing federated subject requires explicit adoption",
                ))
            }
            Err(Error::NotFound(_)) => checks.push(Condition::Absent { key: reserved }),
            Err(error) => return Err(error),
        }
        checks.extend(pw_scim::unclaimed_alias(alias)?);
        // A completed unchanged Graph poll advances the cursor, not the signing
        // epoch. Verify the read revision, but do not attach it to reusable grants.
        checks.push(record_check);
        self.backend.watermark(&checks).await?;
        checks.pop();
        Ok(LoginDecision {
            grant: Some(LoginGrant {
                username,
                roles,
                fresh_until: r.snapshot.fresh_until,
            }),
            checks,
        })
    }
    /// The operator names the prior accepted principal and alias revision, not merely an email.
    /// The new subject is already provisioned on this source; no caller may replace its externalId.
    pub async fn adopt(
        &self,
        s: &Scope,
        input: &Adoption,
        actor: &str,
        mut checks: Vec<Condition>,
    ) -> Result<u64> {
        let (mut r, c) = self.editing(s, input.expected_revision).await?;
        let u = r
            .snapshot
            .users
            .get(&input.user_id)
            .ok_or_else(|| Error::not_found("workforce user"))?;
        if r.enrollment.mode != Mode::Scim
            || !u.active
            || r.adopted.contains_key(&u.id)
            || r.adopted.values().any(|v| v == &input.prior_principal)
        {
            return Err(Error::access_denied("workforce adoption unavailable"));
        }
        let prior = pw_webuser::WebUserStore::new(self.backend.clone(), 4, self.audit.clone())?
            .federated_alias(&input.alias)
            .await?;
        if prior.principal != input.prior_principal
            || prior.connector != r.enrollment.connector
            || prior.issuer != r.enrollment.issuer
            || prior.revision.as_ref() != Some(&input.alias_revision)
        {
            return Err(Error::access_denied(
                "temporary principal proof does not match",
            ));
        }
        if !prior.alias_only
            && prior.principal
                != pw_webuser::federated_principal(
                    &prior.connector,
                    &prior.issuer,
                    Some(&u.external_id),
                    &prior.alias,
                )?
        {
            return Err(Error::access_denied(
                "different immutable upstream identity",
            ));
        }
        checks.extend([
            c,
            Condition::Revision {
                key: pw_locks::revocation::federated_alias_key(&prior.alias),
                revision: input.alias_revision.clone(),
            },
            Condition::Absent {
                key: format!("/web_users/{}", prior.alias),
            },
            pw_locks::unclaimed_alias(&prior.alias),
        ]);
        checks.extend(pw_scim::unclaimed_alias(&prior.alias)?);
        // A pre-enrollment temporary credential need not carry the workforce
        // ancestor. Cut off its own principal first. A crash here leaves only denial.
        let event = Self::event(&r.enrollment, actor, "workforce.adoption.cutoff");
        self.publish(event, checks.clone(), Vec::new(), Some(&prior.principal))
            .await?;
        r.adopted.insert(u.id.clone(), prior.principal);
        self.save(&mut r, checks, actor, "workforce.subject.adopted", true)
            .await?;
        Ok(r.snapshot.revision)
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Adoption {
    pub expected_revision: u64,
    pub user_id: String,
    pub alias: String,
    pub alias_revision: String,
    pub prior_principal: String,
}
fn roles(r: &Record, u: &User) -> Vec<String> {
    let mut roles = BTreeSet::new();
    for g in r
        .snapshot
        .groups
        .values()
        .filter(|g| g.members.contains(&u.id))
    {
        let name = normalized(&g.display_name);
        let mut lists = r
            .enrollment
            .lists
            .iter()
            .filter(|l| match r.enrollment.mode {
                Mode::Entra => l.id == g.id,
                Mode::Scim => normalized(&l.title) == name,
            });
        if let Some(l) = lists.next() {
            if lists.next().is_none()
                && (r.enrollment.mode == Mode::Entra
                    || r.snapshot
                        .groups
                        .values()
                        .filter(|other| normalized(&other.display_name) == name)
                        .take(2)
                        .count()
                        == 1)
            {
                roles.extend(l.roles.iter().cloned());
            }
        }
    }
    roles.into_iter().collect()
}
