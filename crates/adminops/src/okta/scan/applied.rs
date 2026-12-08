use super::*;
use crate::okta::identity::{Observation, SubjectDisposition, SubjectStore, SubjectTarget};
use pw_audit::ReleaseRef;

fn applied_key(scope: &ScanScope) -> String {
    format!("{}/applied", base(scope))
}
fn release(op: String) -> ReleaseRef {
    ReleaseRef {
        operation_id: op,
        phase: "commit".into(),
    }
}

pub(super) async fn last_success(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    scope: &ScanScope,
) -> Result<Option<ScanRecord>> {
    super::super::bound(backend, audit)?;
    let Some(item) = scheduled::optional(backend, applied_key(scope)).await?.0 else {
        return Ok(None);
    };
    let record: ScanRecord = decode(&item)?;
    let proof = release(format!("{}:applied:{}", base(scope), record.run_id));
    if record.state != ScanState::Completed
        || audit.check_release(&proof).await?.committed_revision != item.revision
    {
        return Err(Error::access_denied("unaccepted workforce freshness"));
    }
    let old = &record.scope;
    if old.integration_generation != scope.integration_generation {
        return Ok(None);
    }
    if old.cluster != scope.cluster
        || old.tenant != scope.tenant
        || old.integration_id != scope.integration_id
        || old.org_id != scope.org_id
        || old.org_origin != scope.org_origin
        || old.workforce_app_id != scope.workforce_app_id
    {
        return Err(Error::access_denied("workforce freshness scope mismatch"));
    }
    Ok(Some(record))
}

pub(super) async fn apply_inventory(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    admission: Admission,
    scope: &ScanScope,
    run_id: &str,
) -> Result<()> {
    let (integration, enrollment) = super::super::accepted_snapshot(
        backend,
        audit,
        &scope.cluster,
        &scope.tenant,
        &scope.integration_id,
    )
    .await?
    .ok_or_else(|| Error::access_denied("missing workforce enrollment"))?;
    // A policy edit fences the running operation, but may not discard previously
    // published denials. Re-admit the same immutable enrollment and generation.
    let mut current = scope.clone();
    current.integration_revision = integration.revision;
    current.validate(&integration)?;
    let item = backend.get(&active_key(scope)).await?;
    let mut record: ScanRecord = decode(&item)?;
    if record.run_id != run_id || &record.scope != scope {
        return Err(Error::access_denied("scan changed before application"));
    }
    let op = format!("{}:applied:{run_id}", base(scope));
    if record.state == ScanState::Completed
        && audit
            .check_release(&release(op.clone()))
            .await?
            .committed_revision
            == item.revision
    {
        return Ok(());
    }
    let (selected, pointer) = publication(backend, audit, scope).await?;
    let Some(Publication::Manifest(manifest)) = selected else {
        return Err(Error::not_found("published scan"));
    };
    if record.state != ScanState::Published
        || manifest.scope != *scope
        || manifest.run_id != run_id
        || !matches!(&pointer,Condition::Revision {revision,..} if revision == &item.revision)
    {
        return Err(Error::access_denied("workforce publication fence changed"));
    }
    let marker = Condition::Revision {
        key: item.key,
        revision: item.revision,
    };
    let subjects = SubjectStore::new(backend.clone(), audit.clone())?;
    let actor = match &admission {
        Admission::Operator(_) => &scope.worker_id,
        Admission::Scheduled(_) => "service:okta-workforce-sync",
    };
    for (index, revision) in manifest.chunk_revisions.iter().enumerate() {
        let item = backend.get(&chunk_key(scope, run_id, index)).await?;
        if &item.revision != revision {
            return Err(Error::access_denied("published chunk changed"));
        }
        let chunk: StoredChunk = decode(&item)?;
        if chunk.scope != *scope || chunk.version != manifest.version {
            return Err(Error::access_denied("unexpected publication scope"));
        }
        for row in chunk.entries {
            if row.status == InventoryStatus::Active
                && subjects
                    .get(
                        &scope.cluster,
                        &scope.tenant,
                        &scope.integration_id,
                        &row.id,
                    )
                    .await?
                    .is_some_and(|s| {
                        s.disposition == SubjectDisposition::Denied
                            || s.integration_generation == scope.integration_generation
                    })
            {
                // Scans never reactivate. Unchanged active subjects need no new
                // account revision; the manifest already records the observation.
                continue;
            }
            let subject_op = format!("{}:subject:{run_id}:{}", base(scope), row.id);
            // Replay after a crash cannot undo a later verified recovery or SCIM denial.
            match audit.check_release(&release(subject_op.clone())).await {
                Ok(_) => continue,
                Err(Error::NotFound(_)) => {}
                Err(e) => return Err(e),
            }
            admission
                .clone()
                .commit(|mut checks| async {
                    checks.extend([enrollment.clone(), pointer.clone(), marker.clone()]);
                    subjects
                        .observe_fenced(Observation {
                            target: SubjectTarget {
                                cluster: &scope.cluster, tenant: &scope.tenant,
                                integration: &scope.integration_id, upstream_id: &row.id,
                            },
                            login_alias: None, active: row.status == InventoryStatus::Active,
                            requester_eligible: None, actor, operation_id: &subject_op,
                            caller_checks: checks,
                        })
                        .await
                        .map(|_| ())
                })
                .await?;
        }
    }
    record.state = ScanState::Completed;
    record.applied_at = Some(unix_now());
    let event = AuditEvent::new("okta.scan.applied")
        .with("actor", actor)
        .for_operation(&op, "commit");
    let bytes = encode(&record)?;
    admission
        .commit(|mut checks| async move {
            checks.extend([enrollment, pointer, marker]);
            audit
                .commit(
                    AuditIntent::new(event, checks.clone(), None),
                    Batch {
                        operation_id: format!("{op}:state"),
                        checks,
                        writes: vec![
                            Mutation::Put(Item::new(active_key(scope), bytes.clone())),
                            Mutation::Put(Item::new(applied_key(scope), bytes)),
                        ],
                    },
                )
                .await
                .map(|_| ())
        })
        .await
}
