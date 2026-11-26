use super::*;
use pw_adminops::telemetry::{Policy, Scope, Store, Stream};
use pw_okta_client::telemetry::{Event, Fact, LogPage};

async fn seeded() -> TestResult<Arc<AdminState>> {
    let (st, _) = state_with_pathways().await?;
    let store = Store::new(st.backend.clone(), st.audit.clone());
    let scope = Scope::new(&st.cluster, "north", "secops")?;
    let policy = Policy {
        fingerprint: "console-fixture".into(),
        retention_secs: 86_400,
        stale_secs: 60,
    };
    store.enroll(&scope, &policy).await?;
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)?
        .as_secs();
    let work = store
        .work(&scope, &policy)
        .await?
        .ok_or("missing enrollment")?;
    store
        .commit_log(
            &scope,
            work.clone(),
            LogPage {
                events: vec![Event {
                    uuid: "seeded-event".into(),
                    published: now,
                    event_type: "user.session.start".into(),
                    actor: Some("User:alice".into()),
                    targets: vec![],
                }],
                next: "private-cursor".into(),
            },
            now,
        )
        .await?;
    store
        .commit_inventory(
            &scope,
            work,
            vec![
                Fact {
                    kind: "app_direct".into(),
                    from: "user:alice".into(),
                    to: "app:portal".into(),
                },
                Fact {
                    kind: "token_owner".into(),
                    from: "token:fixture".into(),
                    to: "user:alice".into(),
                },
            ],
            now,
        )
        .await?;
    let work = store
        .work(&scope, &policy)
        .await?
        .ok_or("missing enrollment")?;
    store.failure(&scope, work, Stream::Log, true, now).await?;
    Ok(st)
}
#[tokio::test]
async fn telemetry_routes_require_scoped_read_csrf_and_separate_lifecycle_authority() -> TestResult
{
    let st = seeded().await?;
    let url = "/admin/v1/identity-security/north/secops";
    for (target, caller, status) in [
        (url, None, StatusCode::UNAUTHORIZED),
        (url, Some("user-tok"), StatusCode::FORBIDDEN),
        (
            "/admin/v1/identity-security/south/secops",
            Some("admin-tok"),
            StatusCode::FORBIDDEN,
        ),
    ] {
        assert_eq!(
            call(st.clone(), "GET", target, caller, false, None)
                .await?
                .0,
            status
        );
    }
    let (status, v) = call(st.clone(), "GET", url, Some("admin-tok"), false, None).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["paths"][0]["via"], "user:alice");
    assert_eq!(v["log"]["gap"], true);
    assert_eq!(v["log"]["stale"], true);
    assert!(!v.to_string().contains("private-cursor"));
    let disable = serde_json::json!({"action":"disable","expected_revision":v["revision"]});
    assert_eq!(
        call(
            st.clone(),
            "POST",
            url,
            Some("admin-tok"),
            false,
            Some(disable.clone())
        )
        .await?
        .0,
        StatusCode::FORBIDDEN
    );
    let (status, v) = call(
        st.clone(),
        "POST",
        url,
        Some("admin-tok"),
        true,
        Some(disable),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["enabled"], false);
    assert_eq!(
        call(
            st,
            "POST",
            url,
            Some("admin-tok"),
            true,
            Some(serde_json::json!({"action":"purge","expected_revision":v["revision"]}))
        )
        .await?
        .0,
        StatusCode::FORBIDDEN
    );
    Ok(())
}
