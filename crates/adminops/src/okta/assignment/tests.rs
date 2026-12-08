use super::*;
use crate::okta::{self, Prerequisites};
use crate::okta::{OktaAuthority, RevisionTarget};
use pw_audit::BackendLog;
use pw_audit::{AuditEvent, AuditIntent, Log};
use pw_backend::{Backend, Batch, Item, Mutation};
use pw_backend_sqlite::SqliteBackend;
use pw_okta_client::{ClientConfig, Credential};
use pw_rbac::Action;
use pw_test_support::TestResult;
use serde_json::{json, Value};
use std::{
    path::Path,
    time::{Duration, Instant},
};
use std::{
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::{SystemTime, UNIX_EPOCH},
};
#[path = "../../../../../test/okta/rust_fixture.rs"]
mod fixture;

const USER: &str = "00u-carol";
fn target() -> RevisionTarget<'static> {
    RevisionTarget {
        cluster: "cluster-a",
        tenant: "tenant-a",
        integration_id: "int-1",
        expected_revision: 1,
    }
}
fn writer(m: &Value) -> TestResult<AppAssignmentWriter> {
    let text = |key: &str| m[key].as_str().ok_or("missing fixture metadata");
    let credential = |client: &str, key: &str, jwk: &str| -> TestResult<Credential> {
        Ok(Credential {
            client_id: client.into(),
            private_key_pem: text(key)?.as_bytes().to_vec(),
            public_jwk: serde_json::from_value(m[jwk].clone())?,
        })
    };
    Ok(AppAssignmentWriter::from_config(ClientConfig {
        origin: text("origin")?.parse()?,
        workforce_app_id: text("app")?.into(),
        token_path: "/oauth2/v1/token".into(),
        reader: credential("reader", "key", "jwk")?,
        writer: Some(credential("writer", "writer_key", "writer_jwk")?),
        ca_cert_pem: Some(text("ca")?.as_bytes().to_vec()),
        max_retries: 0,
        request_timeout: Duration::from_secs(10),
    })?)
}
async fn open(path: &str) -> TestResult<(Arc<dyn Backend>, Arc<dyn Log>, OktaAuthority)> {
    let b: Arc<dyn Backend> = SqliteBackend::open(path).await?;
    let a: Arc<dyn Log> = Arc::new(BackendLog::new(b.clone()));
    let op = okta::tests::operator(
        b.clone(),
        a.clone(),
        vec![Action::OktaEnableWrites, Action::OktaCleanup],
        vec!["okta-operator".into()],
    )
    .await?;
    Ok((b, a, op))
}
async fn seed(
    backend: &Arc<dyn Backend>,
    a: &Arc<dyn Log>,
    op: &OktaAuthority,
    m: &Value,
    owned: bool,
    expiry: SystemTime,
) -> TestResult {
    let mut i = okta::tests::integration();
    i.org_origin = m["origin"].as_str().ok_or("missing origin")?.into();
    i.workforce_app_id = m["app"].as_str().ok_or("missing app")?.into();
    i.mode = IntegrationMode::Managed;
    i.active_revision = Some(1);
    i.revision = 1;
    i.prerequisites = Prerequisites {
        reader: true,
        writer: true,
        worker: true,
        ..Default::default()
    };
    i.reader_credential_ref = Some("fixture-reader".into());
    i.writer_credential_ref = Some("fixture-writer".into());
    let event = AuditEvent::new("test.policy.accepted").for_operation("seed-decision", "commit");
    let ctx = Governance::new(backend, a, op, target());
    let k = okta::key(&i.cluster, &i.tenant, &i.integration_id);
    let writes = vec![Mutation::Put(Item::new(
        k,
        serde_json::to_vec(&okta::Stored {
            integration: i.clone(),
            release: event.release_ref(),
        })?,
    ))];
    a.commit(
        AuditIntent::new(event, vec![], None),
        Batch {
            operation_id: "seed-decision:state".into(),
            checks: vec![],
            writes,
        },
    )
    .await?;
    for (user, end) in [(USER, expiry), ("00u-bob", expiry - Duration::from_secs(2))] {
        let edge = Edge {
            kind: Kind::App,
            id: i.workforce_app_id.clone(),
            user: user.into(),
            approval: Approval {
                version: 1,
                denial_generation: 0,
                scope_version: 1,
                expires_at: end.duration_since(UNIX_EPOCH)?.as_secs(),
            },
            enrollment_revision: 1,
            consented_at: None,
            revoke_started_at: None,
            org: i.org_id.clone(),
            origin: i.org_origin.clone(),
            workforce_app: i.workforce_app_id.clone(),
            preview_id: "test-decision".into(),
            owns_direct_edge: owned,
            phase: Phase::Ready,
        };
        let key = key(&ctx, &edge.kind, &edge.id, user);
        let (_, checks) = ctx.admit(Privilege::EnableWrites).await?;
        ctx.save(
            key.clone(),
            &edge,
            checks,
            vec![Condition::Absent { key }],
            "test.consent",
        )
        .await?;
    }
    Ok(())
}
// A04 starts with an audited synthetic decision so the injected clock and replica
// restart isolate the delivery race. A06 supplies real authorization decisions.
async fn reconcile_with_clock(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    authority: &OktaAuthority,
    writer: &AppAssignmentWriter,
    target: RevisionTarget<'_>,
    user: &str,
    clock: impl Fn() -> SystemTime,
) -> Result<Delivery> {
    let ctx = Governance::new(backend, audit, authority, target);
    let (enrollment, checks) = ctx.admit(Privilege::EnableWrites).await?;
    let (edge, fence) = ctx
        .load::<Edge>(&key(&ctx, &Kind::App, &enrollment.workforce_app_id, user))
        .await?;
    let edge = edge.ok_or_else(|| Error::not_found("test obligation"))?;
    Run {
        writer,
        enrollment: &enrollment,
        edge,
        fence,
        checks,
        desired: Desired {
            same_decision: true,
            retain_nested: false,
            fresh_until: u64::MAX,
        },
    }
    .deliver(&ctx, || {
        clock()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .map_err(|_| Error::internal("test clock"))
    })
    .await
}
fn state(dir: &Path) -> TestResult<Value> {
    fixture::control(dir, "GET", "/state", &Value::Null)
}
fn assert_no_writes(dir: &Path) -> TestResult {
    let journal = fixture::control(dir, "GET", "/journal", &Value::Null)?;
    assert!(journal.as_array().ok_or("invalid journal")?.iter().all(|entry| entry["operation"] != "write"));
    Ok(())
}

async fn late_grant(owned: bool) -> TestResult {
    let dir = tempfile::tempdir()?;
    let dir = dir.path();
    let (_provider, m) = fixture::directory(dir)?;
    let before = state(dir)?;
    let db = dir.join("authority.sqlite");
    let db = db.to_str().ok_or("non-UTF8 database path")?;
    let expiry = SystemTime::now() + Duration::from_secs(60);
    let valid = || expiry - Duration::from_secs(1);
    let expired = || expiry;
    let (backend, audit, op) = open(db).await?;
    let w = writer(&m)?;
    seed(&backend, &audit, &op, &m, owned, expiry).await?;
    assert_eq!(
        reconcile_with_clock(&backend, &audit, &op, &w, target(), "00u-bob", valid).await?,
        Delivery::Expired
    );
    assert_eq!(
        state(dir)?["management_requests"],
        before["management_requests"]
    );
    if !owned {
        // An absent readback does not authorize adopting an unowned edge.
        assert_eq!(
            reconcile_with_clock(&backend, &audit, &op, &w, target(), USER, valid).await?,
            Delivery::NeedsOwnershipReview
        );
        let after = state(dir)?;
        assert_no_writes(dir)?;
        assert_eq!(after["app_direct"], before["app_direct"]);
        // Resume an older uncertain intent with no ownership proof. Even if a
        // direct assignment later appears, expiry must not delete it.
        let ctx = Governance::new(&backend, &audit, &op, target());
        let (_, checks) = ctx.admit(Privilege::EnableWrites).await?;
        let app = m["app"].as_str().ok_or("missing app")?;
        let key = key(&ctx, &Kind::App, app, USER);
        let (edge, fence) = ctx.load::<Edge>(&key).await?;
        let mut edge = edge.ok_or("missing uncertain edge")?;
        edge.phase = Phase::GrantDispatched;
        ctx.save(key, &edge, checks, vec![fence], "test.legacy_intent").await?;
        fixture::control(dir, "POST", "/drift", &json!({"kind":"app","op":"add","id":app,"user":USER}))?;
        drop((op, audit, backend));
        let (backend, audit, op) = open(db).await?;
        assert_eq!(reconcile_with_clock(&backend, &audit, &op, &w, target(), USER, expired).await?, Delivery::NeedsOwnershipReview);
        assert!(state(dir)?["app_direct"].as_array().ok_or("direct assignments")?.contains(&json!([app, USER])));
        assert_no_writes(dir)?;
        return Ok(());
    }
    fixture::control(
        dir,
        "POST",
        "/faults",
        &json!({"lose_next_write_response":true,"hold_next_grant":true}),
    )?;
    // Cancel the worker while the provider owns the POST and has not yet applied it.
    {
        let call = reconcile_with_clock(&backend, &audit, &op, &w, target(), USER, valid);
        tokio::pin!(call);
        let wait = async {
            let until = Instant::now() + Duration::from_secs(8);
            while state(dir)?["grant_arrived"] != true {
                if Instant::now() > until {
                    return Err("POST did not reach provider".into());
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            TestResult::Ok(())
        };
        tokio::select! {r=&mut call=>panic!("worker returned before dispatch gate: {r:?}"), r=wait=>r?};
    }
    drop((op, audit, backend, w));
    let (backend, audit, op) = open(db).await?;
    let w = writer(&m)?;
    let run = || reconcile_with_clock(&backend, &audit, &op, &w, target(), USER, expired);
    assert_eq!(
        run().await?,
        Delivery::PendingReadback,
        "absence cannot settle a late grant"
    );
    fixture::control(dir, "POST", "/release-grant", &json!({}))?;
    let until = Instant::now() + Duration::from_secs(3);
    while state(dir)?["app_direct"] == before["app_direct"] {
        assert!(Instant::now() < until, "provider did not commit late grant");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(run().await?, Delivery::PendingReadback);
    assert_eq!(run().await?, Delivery::Drained);
    let after = state(dir)?;
    assert_eq!(after["group_members"], before["group_members"]);
    assert_eq!(after["app_groups"], before["app_groups"]);
    assert_eq!(after["app_direct"], before["app_direct"]);
    let journal = fixture::control(dir, "GET", "/journal", &Value::Null)?;
    let mut methods = Vec::new();
    for e in journal
        .as_array()
        .ok_or("invalid journal")?
        .iter()
        .filter(|e| e["operation"] == "write")
    {
        assert_eq!(e["detail"]["user_id"], USER);
        methods.push(e["method"].as_str().ok_or("missing write method")?);
    }
    assert_eq!(methods, ["POST", "DELETE"]);
    Ok(())
}
#[tokio::test]
async fn a04_expired_owned_late_grant_is_drained_after_worker_restart() -> TestResult {
    late_grant(true).await
}
#[tokio::test]
async fn a04_unknown_ownership_rejects_absent_readback_without_write() -> TestResult {
    late_grant(false).await
}

#[tokio::test]
async fn a04_expiry_after_intent_before_send_retires_without_write() -> TestResult {
    let dir = tempfile::tempdir()?;
    let dir = dir.path();
    let (_provider, m) = fixture::directory(dir)?;
    let before = state(dir)?;
    let db = dir.join("authority.sqlite");
    let db = db.to_str().ok_or("non-UTF8 database path")?;
    let expiry = SystemTime::now() + Duration::from_secs(60);
    let (backend, audit, op) = open(db).await?;
    let w = writer(&m)?;
    seed(&backend, &audit, &op, &m, true, expiry).await?;
    let calls = AtomicUsize::new(0);
    let result = reconcile_with_clock(&backend, &audit, &op, &w, target(), USER, || {
        if calls.fetch_add(1, Ordering::SeqCst) < 4 {
            expiry - Duration::from_secs(1)
        } else {
            expiry
        }
    })
    .await?;
    assert_eq!(result, Delivery::Expired);
    let after = state(dir)?;
    assert_no_writes(dir)?;
    assert_eq!(
        reconcile_with_clock(&backend, &audit, &op, &w, target(), USER, || expiry).await?,
        Delivery::Drained
    );
    assert_eq!(after["app_direct"], before["app_direct"]);
    Ok(())
}
