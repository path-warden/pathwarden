use super::*;

/// A preview is bound to the approval observed when it was made; withdrawing
/// that approval must make both the original confirmation and replay fail.
#[tokio::test]
async fn a06_consent_preview_replay_cannot_outlive_observation() -> TestResult {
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
    let user = "00u-carol";
    let preview = write_call(
        &state,
        &admin,
        3,
        json!({"op":"preview","kind":"app","id":app,"upstream_id":user}),
        StatusCode::OK,
    )
    .await?;
    let preview_id = preview["preview_id"].as_str().ok_or("missing preview id")?;

    let (status, _) = operator_call(
        &state,
        &reviewer,
        "POST",
        "/governance/review",
        json!({"expected_revision":3,"command":{"op":"remove","kind":"app","id":app,"upstream_id":user,"expected_version":approval_version,"reason":"consent withdrawn"}}),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);

    let command =
        json!({"op":"confirm","kind":"app","id":app,"upstream_id":user,"preview_id":preview_id});
    write_call(&state, &admin, 3, command.clone(), StatusCode::CONFLICT).await?;
    write_call(&state, &admin, 3, command, StatusCode::CONFLICT).await?;
    let journal = control(dir.path(), "GET", "/journal", &Value::Null)?;
    assert!(journal
        .as_array()
        .ok_or("journal")?
        .iter()
        .all(|entry| entry["operation"] != "write"));
    Ok(())
}
