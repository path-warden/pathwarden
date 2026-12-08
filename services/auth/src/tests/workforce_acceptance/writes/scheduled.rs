use super::*;
use tokio_util::sync::CancellationToken;

async fn wait_assignment(dir: &std::path::Path, app: &str, present: bool) -> TestResult {
    tokio::time::timeout(std::time::Duration::from_secs(40), async {
        loop {
            let remote = control(dir, "GET", "/state", &Value::Null)?;
            if remote["app_direct"]
                .as_array()
                .ok_or("app assignments")?
                .contains(&json!([app, "00u-carol"]))
                == present
            {
                return Ok(());
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    })
    .await?
}

#[tokio::test]
async fn a06_scheduled_worker_resumes_consented_edge_without_operator_session() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (_provider, meta) = directory(dir.path())?;
    control(dir.path(), "POST", "/governance-seed", &json!({}))?;
    let ApprovedFixture {
        state,
        admin,
        reviewer,
        approval_version,
        ..
    } = approved_fixture(&meta, None).await?;
    let app = meta["app"].as_str().ok_or("missing app")?;
    let before = control(dir.path(), "GET", "/state", &Value::Null)?;
    let preview = write_call(
        &state,
        &admin,
        3,
        json!({"op":"preview","kind":"app","id":app,"upstream_id":"00u-carol"}),
        StatusCode::OK,
    )
    .await?;
    let accepted = write_call(&state, &admin, 3, json!({"op":"confirm","kind":"app","id":app,"upstream_id":"00u-carol","preview_id":preview["preview_id"]}), StatusCode::OK).await?;
    let revision = accepted["revision"].as_u64().ok_or("managed revision")?;
    let role = serde_json::from_value(
        json!({"name":"okta-assignment-reconciler","allow":[{"resources":["okta_integration"],"actions":["okta_enable_writes","okta_cleanup"],"labels":{"cluster":state.cluster,"tenant":"offline","integration":"workforce"}}]}),
    )?;
    pw_adminops::roles::put(
        &state.roles,
        &state.audit,
        "fixture",
        role,
        "a06-worker-role",
        vec![],
    )
    .await?;
    control(dir.path(), "POST", "/unknown-outcome", &json!({}))?;
    let stop = CancellationToken::new();
    let running = tokio::spawn(crate::assignment_worker::run(state.clone(), stop.clone()));
    wait_assignment(dir.path(), app, true).await?;
    stop.cancel();
    running.await??;
    let (status, _) = operator_call(&state, &reviewer, "POST", "/governance/review", json!({"expected_revision":revision,"command":{"op":"remove","kind":"app","id":app,"upstream_id":"00u-carol","expected_version":approval_version,"reason":"withdraw while worker offline"}})).await?;
    assert_eq!(status, StatusCode::OK);
    let stop = CancellationToken::new();
    let restarted = tokio::spawn(crate::assignment_worker::run(state, stop.clone()));
    wait_assignment(dir.path(), app, false).await?;
    stop.cancel();
    restarted.await??;
    let after = control(dir.path(), "GET", "/state", &Value::Null)?;
    for key in ["app_direct", "group_members", "app_groups"] {
        assert_eq!(after[key], before[key]);
    }
    let journal = control(dir.path(), "GET", "/journal", &Value::Null)?;
    let writes: Vec<_> = journal
        .as_array()
        .ok_or("missing journal")?
        .iter()
        .filter(|e| e["operation"] == "write")
        .map(|e| e["method"].as_str())
        .collect();
    assert_eq!(writes, [Some("POST"), Some("DELETE")]);
    Ok(())
}
