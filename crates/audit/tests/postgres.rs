use pw_audit::{AuditEvent, AuditIntent, AuditReceipt, BackendLog, Log};
use pw_backend::{Backend, Batch, Condition, Item, Mutation};
use pw_backend_pg::PgBackend;
use pw_test_support::TestResult;
use std::{
    process::Stdio,
    time::{Duration, UNIX_EPOCH},
};
use tokio::process::{Child, Command};

fn test_data(operation: &str, payload: &str) -> (AuditIntent, Batch) {
    let event = AuditEvent {
        time: UNIX_EPOCH + Duration::from_secs(1_234),
        ..AuditEvent::new(format!("audit.pg.{}", operation))
            .for_operation(operation, "commit")
            .with("scope_hash", format!("scope-{operation}"))
    };
    let key = format!("/audit-pg-state/{operation}");
    let batch = Batch {
        operation_id: format!("state-{operation}"),
        checks: vec![Condition::Absent { key: key.clone() }],
        writes: vec![Mutation::Put(Item::new(key, payload.as_bytes().to_vec()))],
    };
    (AuditIntent::new(event, vec![], None), batch)
}

fn child(base_url: &str, operation: &str, mode: &str, payload: &str) -> std::io::Result<Child> {
    Command::new(std::env::current_exe()?)
        .args(["--exact", "pg_audit_worker", "--ignored", "--nocapture"])
        .env("PATHWARD_TEST_PG_URL", base_url)
        .env("PW_AUDIT_OPERATION", operation)
        .env("PW_AUDIT_MODE", mode)
        .env("PW_AUDIT_PAYLOAD", payload)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
}

async fn receipt(child: Child) -> TestResult<AuditReceipt> {
    let output = tokio::time::timeout(Duration::from_secs(15), child.wait_with_output()).await??;
    assert!(
        output.status.success(),
        "audit worker failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let line = stdout
        .lines()
        .find(|line| line.starts_with('{'))
        .ok_or("worker did not return a receipt")?;
    Ok(serde_json::from_str(line)?)
}

#[tokio::test]
#[ignore = "requires PATHWARD_TEST_PG_URL; launches independent PostgreSQL audit writers"]
async fn postgres_audit_replay_restart_and_concurrency() -> TestResult {
    let base = std::env::var("PATHWARD_TEST_PG_URL")?;
    let operation = format!("pg-audit-{}", uuid::Uuid::new_v4().simple());

    // Two OS processes commit the same immutable operation concurrently, with exactly the
    // same event timestamp. The backend's durable operation receipt must elect one outcome.
    let first = child(&base, &operation, "normal", "durable")?;
    let second = child(&base, &operation, "normal", "durable")?;
    let (a, b) = tokio::join!(receipt(first), receipt(second));
    let first = a?;
    let second = b?;
    let expected_scope = format!("scope-{operation}");
    assert_eq!(first.scope_hash.as_deref(), Some(expected_scope.as_str()));
    assert_eq!(
        first, second,
        "concurrent retries must return one exact receipt"
    );

    let backend = PgBackend::connect(&base).await?;
    let log = BackendLog::new(backend.clone());
    let (intent, batch) = test_data(&operation, "durable");
    let state = backend.get(&format!("/audit-pg-state/{operation}")).await?;
    assert_eq!(
        state.revision, first.committed_revision,
        "receipt must bind the exact state revision"
    );
    assert_eq!(log.commit(intent.clone(), batch.clone()).await?, first);
    assert_eq!(
        log.search(Some(intent.event.kind.clone()), 0).await?.len(),
        1,
        "concurrency must not duplicate the event"
    );

    // A worker exits immediately after commit, before its caller can receive a receipt. A
    // reopened independent connection recovers that exact durable receipt.
    let crash_operation = format!("{operation}-crash");
    let crashed = child(&base, &crash_operation, "crash", "crash-durable")?;
    let crashed_output =
        tokio::time::timeout(Duration::from_secs(15), crashed.wait_with_output()).await??;
    assert!(
        crashed_output.status.success(),
        "crash worker did not terminate cleanly"
    );
    assert!(String::from_utf8_lossy(&crashed_output.stdout)
        .lines()
        .all(|line| !line.starts_with('{')));

    let reopened = PgBackend::connect(&base).await?;
    let reopened_log = BackendLog::new(reopened.clone());
    let (crash_intent, crash_batch) = test_data(&crash_operation, "crash-durable");
    let recovered = reopened_log
        .commit(crash_intent.clone(), crash_batch.clone())
        .await?;
    let crash_scope = format!("scope-{crash_operation}");
    assert_eq!(recovered.scope_hash.as_deref(), Some(crash_scope.as_str()));
    let reopened_again = BackendLog::new(PgBackend::connect(&base).await?);
    assert_eq!(
        reopened_again
            .check_release(&crash_intent.release_ref())
            .await?,
        recovered
    );
    let crash_state = reopened
        .get(&format!("/audit-pg-state/{crash_operation}"))
        .await?;
    assert_eq!(crash_state.revision, recovered.committed_revision);
    assert_eq!(
        reopened_again
            .search(Some(crash_intent.event.kind.clone()), 0)
            .await?
            .len(),
        1
    );

    // A changed payload under the same operation identity conflicts, while the original receipt
    // and its one durable event remain intact.
    let (_, changed_batch) = test_data(&crash_operation, "changed-payload");
    assert!(matches!(
        reopened_log
            .commit(crash_intent.clone(), changed_batch)
            .await,
        Err(pw_errs::Error::AlreadyExists(_))
    ));
    assert_eq!(
        reopened_log
            .commit(crash_intent.clone(), crash_batch)
            .await?,
        recovered
    );
    Ok(())
}

#[tokio::test]
#[ignore = "internal worker for postgres_audit_replay_restart_and_concurrency"]
async fn pg_audit_worker() -> TestResult {
    let operation = std::env::var("PW_AUDIT_OPERATION")?;
    let mode = std::env::var("PW_AUDIT_MODE")?;
    let payload = std::env::var("PW_AUDIT_PAYLOAD")?;
    let backend = PgBackend::connect(&std::env::var("PATHWARD_TEST_PG_URL")?).await?;
    let log = BackendLog::new(backend);
    let (intent, batch) = test_data(&operation, &payload);
    let receipt = log.commit(intent, batch).await?;
    if mode == "crash" {
        std::process::exit(0);
    }
    // Delimit our record even when libtest leaves its progress prefix on the current line.
    println!("\n{}", serde_json::to_string(&receipt)?);
    Ok(())
}
