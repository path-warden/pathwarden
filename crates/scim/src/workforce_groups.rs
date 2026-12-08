use pw_audit::{AuditEvent, AuditIntent, Log, ReleaseRef};
use pw_backend::{Backend, Batch, Condition, Item, Mutation};
use pw_errs::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, sync::Arc};

const PREFIX: &str = "/scim_workforce_groups/";
const INDEX: &str = "/scim_workforce_group_index/";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkforceGroup {
    pub id: String,
    pub display_name: String,
    #[serde(default)]
    pub external_id: Option<String>,
    #[serde(default)]
    pub members: Vec<String>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupAuthority {
    pub group: WorkforceGroup,
    pub check: Condition,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedGroup<T = WorkforceGroup> {
    group: T,
    release_ref: ReleaseRef,
}

pub struct WorkforceGroupStore {
    backend: Arc<dyn Backend>,
    audit: Arc<dyn Log>,
    cluster: String,
    tenant: String,
    integration: String,
    generation: u64,
}
impl WorkforceGroupStore {
    pub fn new(
        backend: Arc<dyn Backend>,
        audit: Arc<dyn Log>,
        cluster: impl Into<String>,
        tenant: impl Into<String>,
        integration: impl Into<String>,
        generation: u64,
    ) -> Result<Self> {
        if !audit.is_bound_to(backend.as_ref()) {
            return Err(Error::bad_parameter(
                "group audit is bound to another backend",
            ));
        }
        Ok(Self {
            backend,
            audit,
            cluster: cluster.into(),
            tenant: tenant.into(),
            integration: integration.into(),
            generation,
        })
    }
    fn comp(v: &str) -> Result<String> {
        if v.is_empty() {
            return Err(Error::bad_parameter("invalid workforce group component"));
        }
        // Opaque values (including slashes) never become path separators.
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(v.len() * 2);
        for &b in v.as_bytes() {
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 15)]));
        }
        Ok(out)
    }
    fn key(&self, id: &str) -> Result<String> {
        Ok(format!(
            "{PREFIX}{}/{}/{}/{}/{}",
            Self::comp(&self.cluster)?,
            Self::comp(&self.tenant)?,
            Self::comp(&self.integration)?,
            self.generation,
            Self::comp(id)?
        ))
    }
    fn prefix(&self) -> Result<String> {
        Ok(format!(
            "{PREFIX}{}/{}/{}/{}/",
            Self::comp(&self.cluster)?,
            Self::comp(&self.tenant)?,
            Self::comp(&self.integration)?,
            self.generation
        ))
    }
    fn index(&self, field: &str, value: &str) -> Result<String> {
        Ok(format!(
            "{INDEX}{}/{}/{}/{}/{}/{}",
            Self::comp(&self.cluster)?,
            Self::comp(&self.tenant)?,
            Self::comp(&self.integration)?,
            self.generation,
            Self::comp(field)?,
            Self::comp(value)?
        ))
    }
    fn indexes(group: &WorkforceGroup) -> Vec<(String, String)> {
        let mut v = vec![("name".into(), group.display_name.to_lowercase())];
        if let Some(x) = &group.external_id {
            if !x.is_empty() {
                v.push(("externalId".into(), x.clone()));
            }
        }
        v
    }
    async fn accepted(&self, item: Item) -> Result<(WorkforceGroup, Condition)> {
        let persisted: PersistedGroup = serde_json::from_slice(&item.value)
            .map_err(|_| Error::access_denied("invalid workforce group record"))?;
        if self.key(&persisted.group.id)? != item.key {
            return Err(Error::access_denied("workforce group key mismatch"));
        }
        let receipt = self.audit.check_release(&persisted.release_ref).await?;
        if receipt.committed_revision != item.revision {
            return Err(Error::access_denied("workforce group receipt mismatch"));
        }
        Ok((
            persisted.group,
            Condition::Revision {
                key: item.key,
                revision: item.revision,
            },
        ))
    }
    async fn load(&self, id: &str) -> Result<Option<(WorkforceGroup, Condition)>> {
        match self.backend.get(&self.key(id)?).await {
            Ok(item) => Ok(Some(self.accepted(item).await?)),
            Err(Error::NotFound(_)) => Ok(None),
            Err(e) => Err(e),
        }
    }
    pub async fn get(&self, id: &str) -> Result<Option<GroupAuthority>> {
        Ok(self
            .load(id)
            .await?
            .map(|(group, check)| GroupAuthority { group, check }))
    }
    pub async fn list(&self) -> Result<Vec<GroupAuthority>> {
        let p = self.prefix()?;
        let mut out = Vec::new();
        for item in self.backend.get_range(&p, &format!("{p}g"), 0).await? {
            let (group, check) = self.accepted(item).await?;
            out.push(GroupAuthority { group, check });
        }
        Ok(out)
    }
    pub async fn create(
        &self,
        group: WorkforceGroup,
        actor: &str,
        op: &str,
        mut checks: Vec<Condition>,
    ) -> Result<WorkforceGroup> {
        if group.id.is_empty() || group.display_name.trim().is_empty() {
            return Err(Error::bad_parameter(
                "group id and displayName are required",
            ));
        }
        let key = self.key(&group.id)?;
        checks.push(Condition::Absent { key: key.clone() });
        let event = AuditEvent::new("scim.workforce_group.created")
            .for_operation(op, "commit")
            .with("actor", actor)
            .with("cluster", &self.cluster)
            .with("tenant", &self.tenant)
            .with("group_id", &group.id)
            .with("integration", &self.integration);
        let release = event.release_ref();
        let value = serde_json::to_vec(&PersistedGroup {
            group: &group,
            release_ref: release,
        })
        .map_err(|_| Error::internal("group encoding failed"))?;
        let mut writes = vec![Mutation::Put(Item::new(key, value))];
        for (f, v) in Self::indexes(&group) {
            let k = self.index(&f, &v)?;
            checks.push(Condition::Absent { key: k.clone() });
            writes.push(Mutation::Put(Item::new(k, group.id.clone().into_bytes())))
        }
        self.audit
            .commit(
                AuditIntent::new(event, checks.clone(), None),
                Batch {
                    operation_id: op.into(),
                    checks,
                    writes,
                },
            )
            .await?;
        Ok(group)
    }
    pub async fn replace(
        &self,
        group: WorkforceGroup,
        actor: &str,
        op: &str,
        mut checks: Vec<Condition>,
    ) -> Result<WorkforceGroup> {
        let (old, fence) = self
            .load(&group.id)
            .await?
            .ok_or_else(|| Error::not_found("workforce group not found"))?;
        checks.push(fence);
        let key = self.key(&group.id)?;
        let event = AuditEvent::new("scim.workforce_group.replaced")
            .for_operation(op, "commit")
            .with("actor", actor)
            .with("cluster", &self.cluster)
            .with("tenant", &self.tenant)
            .with("group_id", &group.id)
            .with("integration", &self.integration);
        let release = event.release_ref();
        let value = serde_json::to_vec(&PersistedGroup {
            group: &group,
            release_ref: release,
        })
        .map_err(|_| Error::internal("group encoding failed"))?;
        let oldi: BTreeSet<_> = Self::indexes(&old).into_iter().collect();
        let newi: BTreeSet<_> = Self::indexes(&group).into_iter().collect();
        let mut writes = vec![Mutation::Put(Item::new(key, value))];
        for (f, v) in oldi.difference(&newi) {
            let k = self.index(f, v)?;
            let i = self
                .backend
                .get(&k)
                .await
                .map_err(|_| Error::access_denied("group index missing"))?;
            if i.value != group.id.as_bytes() {
                return Err(Error::already_exists("group index ownership conflict"));
            }
            checks.push(Condition::Revision {
                key: k.clone(),
                revision: i.revision,
            });
            writes.push(Mutation::Delete {
                key: k,
                expected_revision: None,
            })
        }
        for (f, v) in newi.difference(&oldi) {
            let k = self.index(f, v)?;
            checks.push(Condition::Absent { key: k.clone() });
            writes.push(Mutation::Put(Item::new(k, group.id.clone().into_bytes())))
        }
        for (f, v) in oldi.intersection(&newi) {
            let k = self.index(f, v)?;
            let i = self
                .backend
                .get(&k)
                .await
                .map_err(|_| Error::access_denied("group index missing"))?;
            if i.value != group.id.as_bytes() {
                return Err(Error::already_exists("group index ownership conflict"));
            }
            checks.push(Condition::Revision {
                key: k,
                revision: i.revision,
            })
        }
        self.audit
            .commit(
                AuditIntent::new(event, checks.clone(), None),
                Batch {
                    operation_id: op.into(),
                    checks,
                    writes,
                },
            )
            .await?;
        Ok(group)
    }
    pub async fn delete(
        &self,
        id: &str,
        actor: &str,
        op: &str,
        mut checks: Vec<Condition>,
    ) -> Result<()> {
        let (group, fence) = self
            .load(id)
            .await?
            .ok_or_else(|| Error::not_found("workforce group not found"))?;
        checks.push(fence);
        let key = self.key(id)?;
        let mut writes = vec![Mutation::Delete {
            key,
            expected_revision: None,
        }];
        for (f, v) in Self::indexes(&group) {
            let k = self.index(&f, &v)?;
            let i = self
                .backend
                .get(&k)
                .await
                .map_err(|_| Error::access_denied("group index missing"))?;
            if i.value != id.as_bytes() {
                return Err(Error::access_denied("group index ownership mismatch"));
            }
            checks.push(Condition::Revision {
                key: k.clone(),
                revision: i.revision,
            });
            writes.push(Mutation::Delete {
                key: k,
                expected_revision: None,
            })
        }
        let event = AuditEvent::new("scim.workforce_group.deleted")
            .for_operation(op, "commit")
            .with("actor", actor)
            .with("cluster", &self.cluster)
            .with("tenant", &self.tenant)
            .with("group_id", id)
            .with("integration", &self.integration);
        self.audit
            .commit(
                AuditIntent::new(event, checks.clone(), None),
                Batch {
                    operation_id: op.into(),
                    checks,
                    writes,
                },
            )
            .await
            .map(|_| ())
    }
}
