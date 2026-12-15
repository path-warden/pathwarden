//! Durable ownership facts shared by definition administration and credential release.
use super::{validate_name, WorkloadIdentityDefinition};
use pw_backend::{Backend, Condition, Item};
use pw_errs::{Error, Result};
use sha2::{Digest, Sha256};

pub const PREFIX: &str = "/workload/identities/";
pub const END: &str = "/workload/identities0";
/// Every mutation advances this row in the same transaction, including deletes and relabels.
pub const CATALOG: &str = "/workload/identity-catalog";

pub fn key(name: &str) -> String {
    format!("{PREFIX}{name}")
}
pub fn index(spiffe_id: &str) -> String {
    format!(
        "/workload/identity-index/{:x}",
        Sha256::digest(spiffe_id.as_bytes())
    )
}

pub struct VersionedDefinition {
    pub definition: WorkloadIdentityDefinition,
    pub revision: String,
    /// The authorized row and its unique ownership index must still be current at release.
    pub checks: Vec<Condition>,
}

async fn owned(backend: &dyn Backend, item: Item, domain: &str) -> Result<VersionedDefinition> {
    let definition: WorkloadIdentityDefinition = serde_json::from_slice(&item.value)
        .map_err(|_| Error::unavailable("invalid workload definition"))?;
    definition.validate(domain)?;
    if item.key.strip_prefix(PREFIX) != Some(definition.metadata.name.as_str()) {
        return Err(Error::unavailable("workload definition ownership mismatch"));
    }
    let owner = backend.get(&index(&definition.spec.spiffe_id)).await?;
    if owner.value != definition.metadata.name.as_bytes() {
        return Err(Error::unavailable("workload SPIFFE ID ownership mismatch"));
    }
    Ok(VersionedDefinition {
        definition,
        revision: item.revision.clone(),
        checks: vec![
            Condition::Revision {
                key: item.key,
                revision: item.revision,
            },
            Condition::Revision {
                key: owner.key,
                revision: owner.revision,
            },
        ],
    })
}

pub async fn load(backend: &dyn Backend, name: &str, domain: &str) -> Result<VersionedDefinition> {
    validate_name(name)?;
    owned(backend, backend.get(&key(name)).await?, domain).await
}

/// Read the catalog predicate *before* enumerating. A row added or newly eligible after
/// selection must invalidate even an otherwise unchanged selected set (including its cap).
pub async fn list(
    backend: &dyn Backend,
    domain: &str,
) -> Result<(Vec<VersionedDefinition>, Condition)> {
    let catalog = match backend.get(CATALOG).await {
        Ok(item) => Condition::Revision {
            key: item.key,
            revision: item.revision,
        },
        Err(Error::NotFound(_)) => Condition::Absent {
            key: CATALOG.into(),
        },
        Err(err) => return Err(err),
    };
    let rows = backend.get_range(PREFIX, END, 0).await?;
    let mut out = Vec::with_capacity(rows.len());
    for item in rows {
        out.push(owned(backend, item, domain).await?);
    }
    Ok((out, catalog))
}
