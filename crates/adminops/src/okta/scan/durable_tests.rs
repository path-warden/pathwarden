use super::*;
use crate::okta::{
    identity::{SubjectDisposition, SubjectStore},
    tests::integration,
    Stored,
};
use pw_audit::BackendLog;
use pw_backend_sqlite::SqliteBackend;

async fn open(path: &str) -> Result<(Arc<dyn Backend>, Arc<dyn Log>)> {
    let backend: Arc<dyn Backend> = SqliteBackend::open(path).await?;
    let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
    Ok((backend, audit))
}

// Crash after publishing a restrictive observation but before touching the
// issuer's subject. A policy edit on another replica must not lose that work.
#[tokio::test]
async fn okta08_reopens_published_denials_before_advancing_freshness() -> pw_test_support::TestResult
{
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("workforce.sqlite");
    let path = path.to_str().ok_or("fixture path")?;
    let mut e = integration();
    e.mode = IntegrationMode::ReadOnly;
    e.enabled = true;
    e.revision = 2;
    e.active_revision = Some(1);
    e.prerequisites.reader = true;
    e.prerequisites.worker = true;
    e.reader_credential_ref = Some("server:scoped-reader".into());
    let scope = ScanScope::enrolled(&e, "service:okta-workforce-sync");
    let run = "durable-reopen";
    for revision in [2, 3] {
        let (b, a) = open(path).await?;
        e.revision = revision;
        let op = format!("fixture-enroll-{revision}");
        let event = AuditEvent::new("okta.integration.changed").for_operation(&op, "commit");
        let bytes = encode(&Stored {
            integration: e.clone(),
            release: event.release_ref(),
        })?;
        a.commit(
            AuditIntent::new(event, vec![], None),
            Batch {
                operation_id: format!("{op}:state"),
                checks: vec![],
                writes: vec![Mutation::Put(Item::new(
                    key(&e.cluster, &e.tenant, &e.integration_id),
                    bytes,
                ))],
            },
        )
        .await?;
        if revision == 2 {
            let pending = start_bound(
                &b,
                &a,
                Admission::Scheduled(vec![]),
                scope.clone(),
                run,
                None,
            )
            .await?;
            finish_published(
                &a,
                pending,
                vec![AssignedAppUser {
                    id: "00u-restricted".into(),
                    scope: "USER".into(),
                    status: UserStatus::Closed,
                }],
            )
            .await?;
        } else {
            let status = schedule_status(&b, &a, &e).await?;
            assert!(status.pending);
            assert_eq!(status.last_success_at, None);
            apply_inventory(&b, &a, Admission::Scheduled(vec![]), &scope, run).await?;
        }
    }
    let (b, a) = open(path).await?;
    let status = schedule_status(&b, &a, &e).await?;
    assert!(status.last_success_at.is_some() && !status.pending);
    let subjects = SubjectStore::new(b.clone(), a.clone())?;
    let denied = subjects
        .get(&e.cluster, &e.tenant, &e.integration_id, "00u-restricted")
        .await?
        .ok_or("missing denial")?;
    assert_eq!(denied.disposition, SubjectDisposition::Denied);
    apply_inventory(&b, &a, Admission::Scheduled(vec![]), &scope, run).await?;
    assert_eq!(
        subjects
            .get(&e.cluster, &e.tenant, &e.integration_id, "00u-restricted")
            .await?,
        Some(denied)
    );
    Ok(())
}
