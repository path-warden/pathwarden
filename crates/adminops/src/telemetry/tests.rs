use super::*;
use pw_audit::BackendLog;
use pw_backend::{Backend, Condition};
use pw_backend_sqlite::SqliteBackend;
use pw_okta_client::telemetry::{Event, Fact, LogPage};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tempfile::tempdir;

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
fn policy() -> Policy {
    Policy {
        fingerprint: "fixture-policy".into(),
        retention_secs: 86_400,
        stale_secs: 60,
    }
}
fn event(id: &str, published: u64) -> Event {
    Event {
        uuid: id.into(),
        published,
        event_type: "user.lifecycle.create".into(),
        actor: Some("user:actor".into()),
        targets: vec!["user:target".into()],
    }
}
async fn open_store(path: &str) -> Result<(Store, Arc<SqliteBackend>)> {
    let backend = SqliteBackend::open(path).await?;
    let audit = Arc::new(BackendLog::new(backend.clone()));
    Ok((Store::new(backend.clone(), audit), backend))
}

#[tokio::test]
async fn sqlite_reopen_preserves_cursor_and_deduplicates_out_of_order_replay() -> Result<()> {
    let dir = tempdir().map_err(|e| Error::internal(e.to_string()))?;
    let path = dir.path().join("telemetry.sqlite");
    let path = path.to_str().ok_or_else(|| Error::internal("path"))?;
    let scope = Scope::new("cluster", "tenant", "okta")?;
    let (store, backend) = open_store(path).await?;
    store.enroll(&scope, &policy()).await?;
    let work = store
        .work(&scope, &policy())
        .await?
        .ok_or_else(|| Error::internal("work"))?;
    store
        .commit_log(
            &scope,
            work,
            LogPage {
                events: vec![
                    event("new", unix_now()),
                    event("old", unix_now().saturating_sub(2)),
                ],
                next: "cursor-one".into(),
            },
            unix_now(),
        )
        .await?;
    backend.close().await?;
    let (store, backend) = open_store(path).await?;
    let work = store
        .work(&scope, &policy())
        .await?
        .ok_or_else(|| Error::internal("work"))?;
    assert_eq!(work.cursor.as_deref(), Some("cursor-one"));
    store
        .commit_log(
            &scope,
            work,
            LogPage {
                events: vec![
                    event("old", unix_now().saturating_sub(2)),
                    event("new", unix_now()),
                ],
                next: "cursor-two".into(),
            },
            unix_now(),
        )
        .await?;
    assert_eq!(store.view(&scope, unix_now()).await?.events.len(), 2);
    backend.close().await
}

#[tokio::test]
async fn independent_streams_publish_and_sticky_failure_survives_success() -> Result<()> {
    let dir = tempdir().map_err(|e| Error::internal(e.to_string()))?;
    let path = dir.path().join("telemetry.sqlite");
    let path = path.to_str().ok_or_else(|| Error::internal("path"))?;
    let scope = Scope::new("cluster", "tenant", "okta")?;
    let (store, backend) = open_store(path).await?;
    store.enroll(&scope, &policy()).await?;
    let log_work = store
        .work(&scope, &policy())
        .await?
        .ok_or_else(|| Error::internal("work"))?;
    let inv_work = store
        .work(&scope, &policy())
        .await?
        .ok_or_else(|| Error::internal("work"))?;
    let now = unix_now();
    store
        .failure(&scope, log_work, Stream::Log, true, now)
        .await?;
    store
        .commit_inventory(
            &scope,
            inv_work,
            vec![Fact {
                kind: "token_owner".into(),
                from: "token:t".into(),
                to: "user:u".into(),
            }],
            now,
        )
        .await?;
    let recovered = store
        .work(&scope, &policy())
        .await?
        .ok_or_else(|| Error::internal("work"))?;
    store
        .commit_log(
            &scope,
            recovered,
            LogPage {
                events: vec![],
                next: "next".into(),
            },
            now,
        )
        .await?;
    let view = store.view(&scope, now).await?;
    assert!(view.log.gap);
    assert!(!view.log.stale);
    assert_eq!(view.log.last_success, Some(now));
    assert_eq!(view.facts.len(), 1);
    backend.close().await
}

#[tokio::test]
async fn expired_event_and_purge_are_scoped() -> Result<()> {
    let dir = tempdir().map_err(|e| Error::internal(e.to_string()))?;
    let path = dir.path().join("telemetry.sqlite");
    let path = path.to_str().ok_or_else(|| Error::internal("path"))?;
    let a = Scope::new("cluster", "tenant", "a")?;
    let b = Scope::new("cluster", "tenant", "b")?;
    let (store, backend) = open_store(path).await?;
    store.enroll(&a, &policy()).await?;
    store.enroll(&b, &policy()).await?;
    let now = unix_now();
    let wa = store
        .work(&a, &policy())
        .await?
        .ok_or_else(|| Error::internal("work"))?;
    store
        .commit_log(
            &a,
            wa,
            LogPage {
                events: vec![event("expired", now.saturating_sub(86_401))],
                next: "cursor".into(),
            },
            now,
        )
        .await?;
    let wb = store
        .work(&b, &policy())
        .await?
        .ok_or_else(|| Error::internal("work"))?;
    store
        .commit_log(
            &b,
            wb,
            LogPage {
                events: vec![event("live", now)],
                next: "cursor".into(),
            },
            now,
        )
        .await?;
    assert!(store.view(&a, now).await?.events.is_empty());
    let pending = store
        .work(&a, &policy())
        .await?
        .ok_or_else(|| Error::internal("work"))?;
    store
        .commit_inventory(
            &a,
            pending.clone(),
            vec![Fact {
                kind: "app_direct".into(),
                from: "user:u".into(),
                to: "app:a".into(),
            }],
            now,
        )
        .await?;
    let pending = store
        .work(&a, &policy())
        .await?
        .ok_or_else(|| Error::internal("work"))?;
    let va = store.view(&a, now).await?;
    store
        .change(&a, va.revision, Command::Disable, "operator", vec![])
        .await?;
    let va = store.view(&a, now).await?;
    store
        .change(&a, va.revision, Command::Purge, "operator", vec![])
        .await?;
    assert!(store
        .commit_inventory(&a, pending, vec![], now)
        .await
        .is_err());
    store.enroll(&a, &policy()).await?;
    assert!(store.work(&a, &policy()).await?.is_none());
    let tombstone = store.view(&a, now).await?;
    assert!(tombstone.purged && tombstone.facts.is_empty());
    assert_eq!(store.view(&b, now).await?.events.len(), 1);
    backend.close().await
}

#[tokio::test]
async fn denied_lifecycle_predicate_preserves_state() -> Result<()> {
    let dir = tempdir().map_err(|e| Error::internal(e.to_string()))?;
    let path = dir.path().join("telemetry.sqlite");
    let path = path.to_str().ok_or_else(|| Error::internal("path"))?;
    let scope = Scope::new("cluster", "tenant", "okta")?;
    let (store, backend) = open_store(path).await?;
    store.enroll(&scope, &policy()).await?;
    let before = store.view(&scope, unix_now()).await?;
    assert!(store
        .change(
            &scope,
            before.revision,
            Command::Disable,
            "operator",
            vec![Condition::Present {
                key: "/missing".into()
            }]
        )
        .await
        .is_err());
    assert!(store.view(&scope, unix_now()).await?.enabled);
    backend.close().await
}
