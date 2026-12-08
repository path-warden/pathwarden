use super::*;

#[tokio::test]
async fn a07_teardown_requires_reference_resolution_and_retains_lists() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (_provider, meta) = directory(dir.path())?;
    control(dir.path(), "POST", "/governance-seed", &json!({}))?;
    let ApprovedFixture {
        state,
        admin,
        reviewer,
        ..
    } = approved_fixture(&meta, None).await?;

    let (http, body) = operator_call(
        &state, &admin, "POST", "/default", json!({"expected_revision":3,"clear":false}),
    ).await?;
    assert_eq!(http, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    lifecycle_call(&state, &admin, 3, json!({"op":"pause"}), StatusCode::CONFLICT).await?;
    let (http, body) = operator_call(&state, &admin, "GET", "", Value::Null).await?;
    assert_eq!(http, StatusCode::OK);
    let selected: Value = serde_json::from_slice(&body)?;
    assert_eq!(selected["default"], true);
    assert_eq!(selected["enabled"], true);
    assert_eq!(selected["revision"], 3);
    let (http, body) = operator_call(
        &state, &admin, "POST", "/default",
        json!({"expected_revision":3,"clear":true,"expected_pointer_revision":selected["pointer_revision"]}),
    ).await?;
    assert_eq!(http, StatusCode::OK, "{}", String::from_utf8_lossy(&body));

    let (http, body) = operator_call(
        &state,
        &admin,
        "POST",
        "/governance/policy",
        json!({"expected_revision":3,"command":{"op":"read"}}),
    )
    .await?;
    assert_eq!(http, StatusCode::OK);
    let policy: Value = serde_json::from_slice(&body)?;
    let lists = policy["lists"].as_array().ok_or("policy lists")?;
    if lists.len() < 2 {
        return Err("fixture must contain two policy lists".into());
    }
    let parent = &lists[0];
    let child = &lists[1];
    let parent_kind = parent["kind"].as_str().ok_or("parent kind")?;
    let parent_id = parent["id"].as_str().ok_or("parent id")?;
    let child_kind = child["kind"].as_str().ok_or("child kind")?;
    let child_id = child["id"].as_str().ok_or("child id")?;
    let version = policy["version"].as_u64().ok_or("policy version")?;
    let (http, body) = operator_call(
        &state,
        &admin,
        "POST",
        "/governance/policy",
        json!({"expected_revision":3,"command":{"op":"set_children","kind":parent_kind,"id":parent_id,"children":[{"kind":child_kind,"id":child_id}],"expected_version":version}}),
    ).await?;
    assert_eq!(http, StatusCode::OK, "{}", String::from_utf8_lossy(&body));

    let prior = state
        .backend
        .get_range("/okta/governance/", "/okta/governance0", 0)
        .await?
        .into_iter()
        .find(|item| item.key.contains("/policy/"))
        .ok_or("prior policy")?;
    let before: Value = serde_json::from_slice(&prior.value)?;
    let paused = lifecycle_call(&state, &admin, 3, json!({"op":"pause"}), StatusCode::OK).await?;
    let revision = paused["revision"].as_u64().ok_or("paused revision")?;
    let status = lifecycle_call(
        &state,
        &admin,
        revision,
        json!({"op":"status"}),
        StatusCode::OK,
    )
    .await?;
    assert_eq!(status["references"], 2);
    assert_eq!(status["nested_references"], 1);
    lifecycle_call(
        &state,
        &admin,
        revision,
        json!({"op":"disable"}),
        StatusCode::CONFLICT,
    )
    .await?;
    lifecycle_call(
        &state,
        &reviewer,
        revision,
        json!({"op":"resolve_references","expected_policy_version":version + 1}),
        StatusCode::FORBIDDEN,
    )
    .await?;
    lifecycle_call(
        &state,
        &admin,
        revision,
        json!({"op":"resolve_references","expected_policy_version":version}),
        StatusCode::CONFLICT,
    )
    .await?;
    let resolved = lifecycle_call(
        &state,
        &admin,
        revision,
        json!({"op":"resolve_references","expected_policy_version":version + 1}),
        StatusCode::OK,
    )
    .await?;
    assert_eq!(resolved["references"], 0);
    // Ordinary policy APIs are correctly fenced once paused. Inspect the
    // retained policy in storage after disable, independently of status.
    let disabled = lifecycle_call(
        &state,
        &admin,
        revision,
        json!({"op":"disable"}),
        StatusCode::OK,
    )
    .await?;
    assert_eq!(disabled["state"], "disabled");
    let retained = state.backend.get(&prior.key).await?;
    let stored: Value = serde_json::from_slice(&retained.value)?;
    assert_eq!(stored["data"]["lists"], before["data"]["lists"]);
    assert_eq!(stored["data"]["rules"], before["data"]["rules"]);
    Ok(())
}
