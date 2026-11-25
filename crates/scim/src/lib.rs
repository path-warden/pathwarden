//! SCIM 2.0 user/group models, audited storage, and group-role resolution.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]
pub mod workforce_groups;

use pw_audit::{AuditEvent, AuditIntent, Log, ReleaseRef};
use pw_backend::{Backend, Batch, Condition, Item, Mutation};
use pw_errs::{Error, Result};
use pw_locks::revocation::account_key;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
pub const SCIM_USER_PREFIX: &str = "/scim_users/default/";
pub const USERGROUP_PREFIX: &str = "/usergroups/default/";
pub const GROUP_BINDING_PREFIX: &str = "/group_bindings/";
const TOMBSTONE_PREFIX: &str = "/scim_user_tombstones/default/";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScimUser {
    #[serde(rename = "userName")]
    pub name: String,
    #[serde(default, rename = "displayName")]
    pub display_name: String,
    #[serde(default, rename = "externalId")]
    pub external_id: String,
    #[serde(default = "default_active")]
    pub active: bool,
}
fn default_active() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UserGroup {
    pub name: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub external_id: String,
    #[serde(default)]
    pub members: Vec<String>,
}
impl UserGroup {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            display_name: String::new(),
            external_id: String::new(),
            members: Vec::new(),
        }
    }
    pub fn contains(&self, username: &str) -> bool {
        self.members.iter().any(|m| m == username)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserAuthority {
    pub user: ScimUser,
    pub check: Condition,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupAuthority {
    pub group: UserGroup,
    pub check: Condition,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindingAuthority {
    pub roles: Vec<String>,
    pub check: Condition,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Accepted<T> {
    value: T,
    release: ReleaseRef,
}

pub struct ScimStore {
    backend: Arc<dyn Backend>,
    audit: Arc<dyn Log>,
}

/// A new ordinary SSO principal cannot adopt a provisioned, suspended or deleted legacy user.
pub fn unclaimed_alias(label: &str) -> Result<[Condition; 2]> {
    Ok([
        Condition::Absent { key: ScimStore::key(SCIM_USER_PREFIX, label)? },
        Condition::Absent { key: ScimStore::tombstone(label)? },
    ])
}

impl ScimStore {
    pub fn new(backend: Arc<dyn Backend>, audit: Arc<dyn Log>) -> Result<Self> {
        if !audit.is_bound_to(backend.as_ref()) {
            return Err(Error::bad_parameter(
                "audit log is bound to a different backend",
            ));
        }
        Ok(Self { backend, audit })
    }
    pub fn is_bound_to(&self, backend: &dyn Backend) -> bool {
        std::ptr::addr_eq(Arc::as_ptr(&self.backend), backend as *const dyn Backend)
    }
    fn key(prefix: &str, name: &str) -> Result<String> {
        if name.is_empty() || name == "." || name == ".." || name.contains('/') {
            return Err(Error::bad_parameter("invalid SCIM name"));
        }
        Ok(format!("{prefix}{name}"))
    }
    fn tombstone(name: &str) -> Result<String> {
        Self::key(TOMBSTONE_PREFIX, name)
    }
    fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>> {
        serde_json::to_vec(value).map_err(|e| Error::internal(format!("SCIM encode: {e}")))
    }
    fn decode<T: DeserializeOwned>(item: &Item) -> Result<Accepted<T>> {
        serde_json::from_slice(&item.value).map_err(|_| Error::access_denied("unaccepted SCIM row"))
    }
    async fn accepted<T: DeserializeOwned>(
        &self,
        item: &Item,
        expected_key: &str,
        expected_name: &str,
    ) -> Result<Option<Accepted<T>>> {
        if item.key != expected_key || item.revision.is_empty() {
            return Err(Error::access_denied("unaccepted SCIM row"));
        }
        let row = Self::decode(item)?;
        if row.release.operation_id.is_empty() || row.release.phase != "commit" {
            return Err(Error::access_denied("unaccepted SCIM row"));
        }
        let receipt = self.audit.check_release(&row.release).await?;
        if receipt.operation_id != row.release.operation_id
            || receipt.committed_revision != item.revision
        {
            return Err(Error::access_denied("SCIM receipt mismatch"));
        }
        let _ = expected_name;
        Ok(Some(row))
    }
    async fn get_user_row(&self, name: &str) -> Result<Option<(Item, ScimUser)>> {
        let key = Self::key(SCIM_USER_PREFIX, name)?;
        let item = match self.backend.get(&key).await {
            Ok(i) => i,
            Err(Error::NotFound(_)) => return Ok(None),
            Err(e) => return Err(e),
        };
        match self.accepted::<ScimUser>(&item, &key, name).await? {
            Some(r) if r.value.name == name => Ok(Some((item, r.value))),
            Some(_) => Err(Error::access_denied("SCIM user key mismatch")),
            None => Ok(None),
        }
    }
    async fn get_group_row(&self, name: &str) -> Result<Option<(Item, UserGroup)>> {
        let key = Self::key(USERGROUP_PREFIX, name)?;
        let item = match self.backend.get(&key).await {
            Ok(i) => i,
            Err(Error::NotFound(_)) => return Ok(None),
            Err(e) => return Err(e),
        };
        match self.accepted::<UserGroup>(&item, &key, name).await? {
            Some(r) if r.value.name == name => Ok(Some((item, r.value))),
            Some(_) => Err(Error::access_denied("SCIM group key mismatch")),
            None => Ok(None),
        }
    }
    async fn get_binding_row(&self, name: &str) -> Result<Option<(Item, Vec<String>)>> {
        let key = Self::key(GROUP_BINDING_PREFIX, name)?;
        let item = match self.backend.get(&key).await {
            Ok(i) => i,
            Err(Error::NotFound(_)) => return Ok(None),
            Err(e) => return Err(e),
        };
        Ok(self
            .accepted::<Vec<String>>(&item, &key, name)
            .await?
            .map(|r| (item, r.value)))
    }
    fn event(kind: &str, operation_id: &str, actor: &str, name: &str) -> AuditEvent {
        AuditEvent::new(kind)
            .for_operation(operation_id, "commit")
            .with("actor", actor)
            .with("name", name)
    }
    async fn commit(&self, intent: AuditIntent, batch: Batch) -> Result<()> {
        self.audit.commit(intent, batch).await.map(|_| ())
    }
    async fn rows<T: DeserializeOwned>(
        &self,
        start: &str,
        end: &str,
    ) -> Result<Vec<(Item, Accepted<T>)>> {
        let mut out = Vec::new();
        for item in self.backend.get_range(start, end, 0).await? {
            if let Some(row) = self.accepted::<T>(&item, &item.key, "").await? {
                out.push((item, row));
            }
        }
        Ok(out)
    }

    pub async fn user(&self, name: &str) -> Result<Option<UserAuthority>> {
        Ok(self
            .get_user_row(name)
            .await?
            .map(|(item, user)| UserAuthority {
                user,
                check: Condition::Revision {
                    key: item.key,
                    revision: item.revision,
                },
            }))
    }
    pub async fn users(&self) -> Result<Vec<ScimUser>> {
        Ok(self
            .rows::<ScimUser>(SCIM_USER_PREFIX, "/scim_users/default0")
            .await?
            .into_iter()
            .map(|(_, r)| r.value)
            .collect())
    }
    pub async fn group(&self, name: &str) -> Result<Option<GroupAuthority>> {
        Ok(self
            .get_group_row(name)
            .await?
            .map(|(item, group)| GroupAuthority {
                group,
                check: Condition::Revision {
                    key: item.key,
                    revision: item.revision,
                },
            }))
    }
    pub async fn groups(&self) -> Result<Vec<GroupAuthority>> {
        Ok(self
            .rows::<UserGroup>(USERGROUP_PREFIX, "/usergroups/default0")
            .await?
            .into_iter()
            .map(|(item, r)| GroupAuthority {
                group: r.value,
                check: Condition::Revision {
                    key: item.key,
                    revision: item.revision,
                },
            })
            .collect())
    }
    pub async fn binding(&self, name: &str) -> Result<Option<BindingAuthority>> {
        Ok(self
            .get_binding_row(name)
            .await?
            .map(|(item, roles)| BindingAuthority {
                roles,
                check: Condition::Revision {
                    key: item.key,
                    revision: item.revision,
                },
            }))
    }
    pub async fn bindings(&self) -> Result<BTreeMap<String, Vec<String>>> {
        let mut out = BTreeMap::new();
        for (item, row) in self
            .rows::<Vec<String>>(GROUP_BINDING_PREFIX, "/group_bindings0")
            .await?
        {
            if let Some(name) = item.key.strip_prefix(GROUP_BINDING_PREFIX) {
                out.insert(name.to_string(), row.value);
            }
        }
        Ok(out)
    }
    pub async fn check_active(&self, name: &str) -> Result<Vec<Condition>> {
        let user_key = Self::key(SCIM_USER_PREFIX, name)?;
        let tomb = Self::tombstone(name)?;
        let tomb_exists = match self.backend.get(&tomb).await {
            Ok(_) => true,
            Err(Error::NotFound(_)) => false,
            Err(e) => return Err(e),
        };
        if let Some((item, user)) = self.get_user_row(name).await? {
            if !user.active || tomb_exists {
                return Err(Error::access_denied("SCIM user inactive or deleted"));
            }
            return Ok(vec![
                Condition::Revision {
                    key: item.key,
                    revision: item.revision,
                },
                Condition::Absent { key: tomb },
            ]);
        }
        if tomb_exists {
            return Err(Error::access_denied("SCIM user deleted"));
        }
        Ok(vec![
            Condition::Absent { key: user_key },
            Condition::Absent { key: tomb },
        ])
    }
    pub async fn group_roles(
        &self,
        username: &str,
        static_bindings: &BTreeMap<String, Vec<String>>,
    ) -> Result<(Vec<String>, Vec<Condition>)> {
        let groups = self.groups().await?;
        let mut roles = BTreeSet::new();
        let mut checks = Vec::new();
        for authority in groups {
            checks.push(authority.check);
            if !authority.group.contains(username) {
                continue;
            }
            match self.binding(&authority.group.name).await? {
                Some(binding) => {
                    roles.extend(binding.roles);
                    checks.push(binding.check);
                }
                None => {
                    if let Some(r) = static_bindings.get(&authority.group.name) {
                        roles.extend(r.iter().cloned());
                    }
                    checks.push(Condition::Absent {
                        key: Self::key(GROUP_BINDING_PREFIX, &authority.group.name)?,
                    });
                }
            }
        }
        Ok((roles.into_iter().collect(), checks))
    }
    pub async fn put_user(
        &self,
        user: ScimUser,
        actor: &str,
        operation_id: &str,
        checks: Vec<Condition>,
    ) -> Result<ScimUser> {
        self.write_user(user, actor, operation_id, false, checks)
            .await
    }
    pub async fn create_user(
        &self,
        user: ScimUser,
        actor: &str,
        operation_id: &str,
        checks: Vec<Condition>,
    ) -> Result<ScimUser> {
        self.write_user(user, actor, operation_id, true, checks)
            .await
    }
    async fn write_user(
        &self,
        user: ScimUser,
        actor: &str,
        operation_id: &str,
        create_only: bool,
        caller_checks: Vec<Condition>,
    ) -> Result<ScimUser> {
        if !user.active {
            return Err(Error::access_denied(
                "inactive SCIM users require lifecycle transition",
            ));
        }
        if user.name.starts_with("sso:") {
            return Err(Error::access_denied("ordinary SSO principal namespace is reserved"));
        }
        let key = Self::key(SCIM_USER_PREFIX, &user.name)?;
        let tomb = Self::tombstone(&user.name)?;
        let account = account_key(&user.name);
        let old = match self.backend.get(&key).await {
            Ok(i) => Some(i),
            Err(Error::NotFound(_)) => None,
            Err(e) => return Err(e),
        };
        let old_tomb = match self.backend.get(&tomb).await {
            Ok(i) => Some(i),
            Err(Error::NotFound(_)) => None,
            Err(e) => return Err(e),
        };
        let old_account = match self.backend.get(&account).await {
            Ok(i) => Some(i),
            Err(Error::NotFound(_)) => None,
            Err(e) => return Err(e),
        };
        let mut checks = caller_checks;
        checks.push(Condition::Absent {
            key: pw_locks::revocation::federated_alias_key(&user.name),
        });
        checks.push(if create_only {
            Condition::Absent { key: key.clone() }
        } else {
            match old.as_ref() {
                Some(i) => Condition::Revision {
                    key: key.clone(),
                    revision: i.revision.clone(),
                },
                None => Condition::Absent { key: key.clone() },
            }
        });
        let mut writes = Vec::new();
        if let Some(i) = old_tomb.as_ref() {
            if create_only {
                checks.push(Condition::Absent { key: tomb.clone() });
            } else {
                checks.push(Condition::Revision {
                    key: tomb.clone(),
                    revision: i.revision.clone(),
                });
                writes.push(Mutation::Delete {
                    key: tomb.clone(),
                    expected_revision: Some(i.revision.clone()),
                });
            }
        } else {
            checks.push(Condition::Absent { key: tomb.clone() });
        }
        if let Some(i) = old_account.as_ref() {
            checks.push(Condition::Revision {
                key: account.clone(),
                revision: i.revision.clone(),
            });
            writes.push(Mutation::Delete {
                key: account,
                expected_revision: Some(i.revision.clone()),
            });
        } else {
            checks.push(Condition::Absent { key: account });
        }
        let event = Self::event(
            if create_only {
                "user.created"
            } else {
                "user.updated"
            },
            operation_id,
            actor,
            &user.name,
        );
        let row = Accepted {
            value: user.clone(),
            release: event.release_ref(),
        };
        writes.push(Mutation::Put(Item::new(key, Self::encode(&row)?)));
        let intent = AuditIntent::new(event, checks.clone(), None);
        self.commit(
            intent,
            Batch {
                operation_id: operation_id.to_string(),
                checks,
                writes,
            },
        )
        .await?;
        Ok(user)
    }

    pub async fn prepare_disable_user(
        &self,
        user: ScimUser,
        release: &ReleaseRef,
    ) -> Result<Batch> {
        if release.operation_id.is_empty() || release.phase != "commit" {
            return Err(Error::bad_parameter(
                "SCIM disable requires a commit release",
            ));
        }
        if user.active {
            return Err(Error::bad_parameter(
                "disable transition requires active=false",
            ));
        }
        let key = Self::key(SCIM_USER_PREFIX, &user.name)?;
        let old = match self.backend.get(&key).await {
            Ok(i) => Some(i),
            Err(Error::NotFound(_)) => None,
            Err(e) => return Err(e),
        };
        let mut checks = Vec::new();
        let tomb = Self::tombstone(&user.name)?;
        checks.push(Condition::Absent { key: tomb });
        if let Some(item) = old.as_ref() {
            let row = self
                .accepted::<ScimUser>(item, &key, &user.name)
                .await?
                .ok_or_else(|| Error::access_denied("unaccepted SCIM user"))?;
            if row.value.name != user.name {
                return Err(Error::access_denied("SCIM user key mismatch"));
            }
            checks.push(Condition::Revision {
                key: key.clone(),
                revision: item.revision.clone(),
            });
        } else {
            checks.push(Condition::Absent { key: key.clone() });
        }
        let value = Self::encode(&Accepted {
            value: user,
            release: release.clone(),
        })?;
        Ok(Batch {
            operation_id: release.operation_id.clone(),
            checks,
            writes: vec![Mutation::Put(Item::new(key, value))],
        })
    }
    pub async fn prepare_delete_user(&self, name: &str, release: &ReleaseRef) -> Result<Batch> {
        if release.operation_id.is_empty() || release.phase != "commit" {
            return Err(Error::bad_parameter(
                "SCIM deletion requires a commit release",
            ));
        }
        let key = Self::key(SCIM_USER_PREFIX, name)?;
        let tomb = Self::tombstone(name)?;
        let old = match self.backend.get(&key).await {
            Ok(i) => Some(i),
            Err(Error::NotFound(_)) => None,
            Err(e) => return Err(e),
        };
        if let Some(item) = old.as_ref() {
            let row = self
                .accepted::<ScimUser>(item, &key, name)
                .await?
                .ok_or_else(|| Error::access_denied("unaccepted SCIM user"))?;
            if row.value.name != name {
                return Err(Error::access_denied("SCIM user key mismatch"));
            }
        }
        let old_tomb = match self.backend.get(&tomb).await {
            Ok(i) => Some(i),
            Err(Error::NotFound(_)) => None,
            Err(e) => return Err(e),
        };
        let mut checks = vec![match old.as_ref() {
            Some(i) => Condition::Revision {
                key: key.clone(),
                revision: i.revision.clone(),
            },
            None => Condition::Absent { key: key.clone() },
        }];
        let mut writes = Vec::new();
        if let Some(item) = old {
            writes.push(Mutation::Delete {
                key: key.clone(),
                expected_revision: Some(item.revision),
            });
        }
        if let Some(item) = old_tomb {
            checks.push(Condition::Revision {
                key: tomb.clone(),
                revision: item.revision,
            });
        } else {
            checks.push(Condition::Absent { key: tomb.clone() });
        }
        writes.push(Mutation::Put(Item::new(
            tomb,
            Self::encode(&Accepted {
                value: true,
                release: release.clone(),
            })?,
        )));
        Ok(Batch {
            operation_id: release.operation_id.clone(),
            checks,
            writes,
        })
    }
    pub async fn create_group(
        &self,
        group: UserGroup,
        actor: &str,
        operation_id: &str,
        caller_checks: Vec<Condition>,
    ) -> Result<UserGroup> {
        let key = Self::key(USERGROUP_PREFIX, &group.name)?;
        let event = Self::event("usergroup.created", operation_id, actor, &group.name);
        let row = Accepted {
            value: group.clone(),
            release: event.release_ref(),
        };
        let mut checks = caller_checks;
        checks.push(Condition::Absent { key: key.clone() });
        self.commit(
            AuditIntent::new(event, checks.clone(), None),
            Batch {
                operation_id: operation_id.to_string(),
                checks,
                writes: vec![Mutation::Put(Item::new(key, Self::encode(&row)?))],
            },
        )
        .await?;
        Ok(group)
    }
    pub async fn put_group(
        &self,
        group: UserGroup,
        actor: &str,
        operation_id: &str,
        caller_checks: Vec<Condition>,
    ) -> Result<UserGroup> {
        let key = Self::key(USERGROUP_PREFIX, &group.name)?;
        let check = match self.backend.get(&key).await {
            Ok(i) => Condition::Revision {
                key: key.clone(),
                revision: i.revision,
            },
            Err(Error::NotFound(_)) => Condition::Absent { key: key.clone() },
            Err(e) => return Err(e),
        };
        let event = Self::event("usergroup.updated", operation_id, actor, &group.name);
        let row = Accepted {
            value: group.clone(),
            release: event.release_ref(),
        };
        let mut checks = caller_checks;
        checks.push(check);
        self.commit(
            AuditIntent::new(event, checks.clone(), None),
            Batch {
                operation_id: operation_id.to_string(),
                checks,
                writes: vec![Mutation::Put(Item::new(key, Self::encode(&row)?))],
            },
        )
        .await?;
        Ok(group)
    }
    pub async fn delete_group(
        &self,
        name: &str,
        actor: &str,
        operation_id: &str,
        caller_checks: Vec<Condition>,
    ) -> Result<()> {
        let authority = self
            .group(name)
            .await?
            .ok_or_else(|| Error::not_found("SCIM group not found"))?;
        let key = Self::key(USERGROUP_PREFIX, name)?;
        let event = Self::event("usergroup.deleted", operation_id, actor, name);
        let revision = match &authority.check {
            Condition::Revision { revision, .. } => revision.clone(),
            _ => return Err(Error::access_denied("SCIM group revision missing")),
        };
        let mut checks = caller_checks;
        checks.push(authority.check);
        self.commit(
            AuditIntent::new(event, checks.clone(), None),
            Batch {
                operation_id: operation_id.to_string(),
                checks,
                writes: vec![Mutation::Delete {
                    key,
                    expected_revision: Some(revision),
                }],
            },
        )
        .await
    }
    pub async fn put_binding(
        &self,
        group: &str,
        roles: Vec<String>,
        actor: &str,
        operation_id: &str,
        caller_checks: Vec<Condition>,
    ) -> Result<()> {
        let authority = self
            .group(group)
            .await?
            .ok_or_else(|| Error::not_found("SCIM group not found"))?;
        let key = Self::key(GROUP_BINDING_PREFIX, group)?;
        let check = match self.backend.get(&key).await {
            Ok(i) => Condition::Revision {
                key: key.clone(),
                revision: i.revision,
            },
            Err(Error::NotFound(_)) => Condition::Absent { key: key.clone() },
            Err(e) => return Err(e),
        };
        let event = Self::event("group.binding.updated", operation_id, actor, group);
        let row = Accepted {
            value: roles,
            release: event.release_ref(),
        };
        let mut checks = caller_checks;
        checks.extend([authority.check, check]);
        self.commit(
            AuditIntent::new(event, checks.clone(), None),
            Batch {
                operation_id: operation_id.to_string(),
                checks,
                writes: vec![Mutation::Put(Item::new(key, Self::encode(&row)?))],
            },
        )
        .await
    }
    pub async fn delete_binding(
        &self,
        group: &str,
        actor: &str,
        operation_id: &str,
        caller_checks: Vec<Condition>,
    ) -> Result<()> {
        let key = Self::key(GROUP_BINDING_PREFIX, group)?;
        let old = self.backend.get(&key).await?;
        self.accepted::<Vec<String>>(&old, &key, group)
            .await?
            .ok_or_else(|| Error::access_denied("unaccepted SCIM binding"))?;
        let event = Self::event("group.binding.deleted", operation_id, actor, group);
        let mut checks = caller_checks;
        checks.push(Condition::Revision {
            key: key.clone(),
            revision: old.revision.clone(),
        });
        self.commit(
            AuditIntent::new(event, checks.clone(), None),
            Batch {
                operation_id: operation_id.to_string(),
                checks,
                writes: vec![Mutation::Delete {
                    key,
                    expected_revision: Some(old.revision),
                }],
            },
        )
        .await
    }
}

pub fn resolve_group_roles(
    groups: &[UserGroup],
    username: &str,
    bindings: &BTreeMap<String, Vec<String>>,
) -> Vec<String> {
    let mut roles = BTreeSet::new();
    for group in groups {
        if group.contains(username) {
            if let Some(rs) = bindings.get(&group.name) {
                roles.extend(rs.iter().cloned());
            }
        }
    }
    roles.into_iter().collect()
}
pub fn merge_roles(base: &[String], extra: &[String]) -> Vec<String> {
    let mut set: BTreeSet<String> = base.iter().cloned().collect();
    set.extend(extra.iter().cloned());
    set.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_test_support::TestResult;
    fn group(name: &str, members: &[&str]) -> UserGroup {
        UserGroup {
            name: name.into(),
            display_name: name.into(),
            external_id: String::new(),
            members: members.iter().map(|s| s.to_string()).collect(),
        }
    }
    fn bindings(pairs: &[(&str, &[&str])]) -> BTreeMap<String, Vec<String>> {
        pairs
            .iter()
            .map(|(g, rs)| (g.to_string(), rs.iter().map(|s| s.to_string()).collect()))
            .collect()
    }
    #[tokio::test]
    async fn audited_user_lifecycle_and_guards() -> TestResult {
        use pw_audit::BackendLog;
        use pw_backend::MemoryBackend;
        use std::sync::Arc;
        let backend = MemoryBackend::new();
        let store = ScimStore::new(backend.clone(), Arc::new(BackendLog::new(backend)))?;
        let user = ScimUser {
            name: "alice".into(),
            display_name: "Alice".into(),
            external_id: String::new(),
            active: true,
        };
        store
            .put_user(user.clone(), "test", "scim-test-put", Vec::new())
            .await?;
        assert!(matches!(
            store.check_active("alice").await?.as_slice(),
            [Condition::Revision { .. }, Condition::Absent { .. }]
        ));
        let event = AuditEvent::new("user.deleted")
            .with("actor", "test")
            .with("name", "alice")
            .for_operation("scim-test-delete", "commit");
        let release = event.release_ref();
        let batch = store.prepare_delete_user("alice", &release).await?;
        store
            .audit
            .commit(AuditIntent::new(event, batch.checks.clone(), None), batch)
            .await?;
        assert!(store.check_active("alice").await.is_err());
        store
            .put_user(user, "test", "scim-test-reactivate", Vec::new())
            .await?;
        assert!(store.check_active("alice").await.is_ok());
        Ok(())
    }
    #[tokio::test]
    async fn raw_rows_never_authorize() -> TestResult {
        use pw_audit::BackendLog;
        use pw_backend::{Backend, Item, MemoryBackend};
        use std::sync::Arc;
        let backend = MemoryBackend::new();
        let store = ScimStore::new(backend.clone(), Arc::new(BackendLog::new(backend.clone())))?;
        backend
            .put(Item::new(
                "/scim_users/default/raw",
                serde_json::to_vec(&ScimUser {
                    name: "raw".into(),
                    display_name: String::new(),
                    external_id: String::new(),
                    active: true,
                })?,
            ))
            .await?;
        assert!(store.user("raw").await.is_err());
        backend
            .put(Item::new(
                "/scim_user_tombstones/default/raw",
                b"not-an-accepted-envelope".to_vec(),
            ))
            .await?;
        assert!(store.check_active("raw").await.is_err());
        Ok(())
    }
    #[tokio::test]
    async fn accepted_bindings_cover_the_full_namespace_and_reject_copied_receipts() -> TestResult {
        let backend = pw_backend::MemoryBackend::new();
        let store = ScimStore::new(
            backend.clone(),
            Arc::new(pw_audit::BackendLog::new(backend.clone())),
        )?;
        assert!(store
            .put_binding(
                "missing",
                vec!["admin".into()],
                "test",
                "binding-missing",
                Vec::new()
            )
            .await
            .is_err());
        assert!(matches!(
            backend.get("/group_bindings/missing").await,
            Err(Error::NotFound(_))
        ));
        for name in ["engineering", "zulu"] {
            store
                .create_group(
                    UserGroup::new(name),
                    "test",
                    &format!("group-{name}"),
                    Vec::new(),
                )
                .await?;
        }
        store
            .put_binding(
                "engineering",
                vec!["dev".into()],
                "test",
                "binding-engineering",
                Vec::new(),
            )
            .await?;
        store
            .put_binding(
                "zulu",
                vec!["viewer".into()],
                "test",
                "binding-zulu",
                Vec::new(),
            )
            .await?;
        assert_eq!(
            store.bindings().await?,
            bindings(&[("engineering", &["dev"]), ("zulu", &["viewer"])])
        );
        let accepted = backend.get("/group_bindings/engineering").await?;
        backend
            .put(Item::new("/group_bindings/copied", accepted.value))
            .await?;
        assert!(store.binding("copied").await.is_err());
        assert!(store.bindings().await.is_err());
        Ok(())
    }
    #[test]
    fn member_gains_bound_roles() {
        assert_eq!(
            resolve_group_roles(
                &[group("engineering", &["alice"])],
                "alice",
                &bindings(&[("engineering", &["viewer", "dev"])])
            ),
            vec!["dev", "viewer"]
        );
    }
    #[test]
    fn multiple_group_memberships_union() {
        assert_eq!(
            resolve_group_roles(
                &[
                    group("engineering", &["alice"]),
                    group("oncall", &["alice"])
                ],
                "alice",
                &bindings(&[("engineering", &["dev"]), ("oncall", &["admin", "dev"])])
            ),
            vec!["admin", "dev"]
        );
    }
    #[test]
    fn non_member_gains_nothing() {
        assert!(resolve_group_roles(
            &[group("engineering", &["bob"])],
            "alice",
            &bindings(&[("engineering", &["dev"])])
        )
        .is_empty());
    }
    #[test]
    fn group_without_binding_yields_nothing() {
        assert!(resolve_group_roles(
            &[group("misc", &["alice"])],
            "alice",
            &bindings(&[("engineering", &["dev"])])
        )
        .is_empty());
    }
    #[test]
    fn merge_roles_dedups() {
        assert_eq!(
            merge_roles(
                &["viewer".into(), "dev".into()],
                &["dev".into(), "admin".into()]
            ),
            vec!["admin", "dev", "viewer"]
        );
    }
    #[test]
    fn usergroup_serde_roundtrip() -> TestResult {
        let g = group("engineering", &["alice"]);
        let json = serde_json::to_string(&g)?;
        assert_eq!(g, serde_json::from_str(&json)?);
        Ok(())
    }
}
