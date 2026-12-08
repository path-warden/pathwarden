use super::*;
use pw_identity::TransportContext;

mod consent_preview;
mod nested_teardown;
mod scheduled;
async fn write_call(
    state: &Arc<AuthState>,
    actor: &TransportContext,
    revision: u64,
    command: Value,
    status: StatusCode,
) -> TestResult<Value> {
    let (actual, body) = operator_call(
        state,
        actor,
        "POST",
        "/governance/writes",
        json!({"expected_revision": revision, "command": command}),
    )
    .await?;
    assert_eq!(actual, status, "{}", String::from_utf8_lossy(&body));
    if actual.is_success() {
        Ok(serde_json::from_slice(&body)?)
    } else {
        Ok(Value::Null)
    }
}

async fn lifecycle_call(
    state: &Arc<AuthState>,
    actor: &TransportContext,
    revision: u64,
    command: Value,
    status: StatusCode,
) -> TestResult<Value> {
    let (actual, body) = operator_call(
        state,
        actor,
        "POST",
        "/lifecycle",
        json!({"expected_revision": revision, "command": command}),
    )
    .await?;
    assert_eq!(actual, status, "{}", String::from_utf8_lossy(&body));
    if actual.is_success() {
        Ok(serde_json::from_slice(&body)?)
    } else {
        Ok(Value::Null)
    }
}

struct ApprovedFixture {
    state: Arc<AuthState>,
    ca: Arc<CertAuthority>,
    admin: TransportContext,
    reviewer: TransportContext,
    carol: TransportContext,
    principal: String,
    expiry: u64,
    prior_subjects: Vec<String>,
    approval_version: u64,
}

async fn approved_fixture(meta: &Value, policy: Option<(u64, u64)>) -> TestResult<ApprovedFixture> {
    let (mut state, ca) = build().await?;
    let cluster = state.cluster.clone();
    let s = Arc::get_mut(&mut state).ok_or("shared state")?;
    let registration = json!([{
        "cluster": cluster,
        "tenant": "offline",
        "integration": "workforce",
        "org_id": "org",
        "org_origin": meta["origin"],
        "workforce_app_id": meta["app"],
        "client_id": "reader",
        "private_key_pem": meta["key"],
        "public_jwk": meta["jwk"],
        "ca_cert_pem": meta["ca"],
        "writer": {
            "client_id": "writer",
            "private_key_pem": meta["writer_key"],
            "public_jwk": meta["writer_jwk"]
        },
        "allowed_apps": [meta["app"]],
        "allowed_groups": ["00g-engineering"]
    }]);
    let mut reader_config = json!([{
        "cluster": cluster, "tenant": "offline", "integration": "workforce", "org_id": "org",
        "org_origin": meta["origin"], "workforce_app_id": meta["app"], "client_id": "reader",
        "private_key_pem": meta["key"], "public_jwk": meta["jwk"], "ca_cert_pem": meta["ca"]
    }]);
    if let Some((interval_secs, stale_after_secs)) = policy {
        reader_config[0]["interval_secs"] = json!(interval_secs);
        reader_config[0]["stale_after_secs"] = json!(stale_after_secs);
    }
    s.workforce_readers = crate::workforce::Readers::from_json(&serde_json::to_vec(&reader_config)?)?;
    s.assignment_writers = Arc::new(pw_adminops::okta::assignment::Writers::from_json(
        &serde_json::to_vec(&registration)?,
    )?);
    for (name, actions) in [
        (
            "curator",
            json!([
                "okta_publish",
                "okta_scan",
                "okta_manage_rules",
                "okta_enable_writes",
                "okta_test",
                "okta_view_personal_data",
                "okta_cleanup"
            ]),
        ),
        ("reviewer", json!(["okta_review"])),
    ] {
        let role = serde_json::from_value(
            json!({"name":name,"allow":[{"resources":["okta_integration"],"actions":actions,"labels":{"tenant":"offline","integration":"workforce"}}]}),
        )?;
        pw_adminops::roles::put(
            &state.roles,
            &state.audit,
            "fixture",
            role,
            &format!("a06-role-{name}"),
            vec![],
        )
        .await?;
    }
    let admin = verified_cert(&ca, "a06-admin", vec!["curator".into()], false, None).await?;
    let reviewer = verified_cert(&ca, "reviewer", vec!["reviewer".into()], false, None).await?;
    assert_eq!(
        operator_call(
            &state,
            &admin,
            "POST",
            "",
            json!({"org_id":"org","org_origin":meta["origin"],"workforce_app_id":meta["app"]})
        )
        .await?
        .0,
        StatusCode::OK
    );
    assert_eq!(
        operator_call(
            &state,
            &admin,
            "PUT",
            "/workforce",
            json!({"expected_revision":1,"pull":true})
        )
        .await?
        .0,
        StatusCode::OK
    );
    publish_for_fixture(&state).await?;
    let (status, body) = operator_call(
        &state,
        &admin,
        "POST",
        "/scan",
        json!({"expected_revision":3}),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));

    let app = meta["app"].as_str().ok_or("missing app")?;
    let group = "00g-engineering";
    let user = "00u-carol";
    let rules = json!([
        {"priority":1,"matcher":{"id":{"value":app}},"label":"app","owners":["reviewer"],"requesters":["reviewer"]},
        {"priority":2,"matcher":{"id":{"value":group}},"label":"group","owners":["reviewer"],"requesters":["reviewer"]}
    ]);
    let (status, body) = operator_call(
        &state,
        &admin,
        "POST",
        "/governance/refresh",
        json!({"expected_revision":3}),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let catalog = serde_json::from_slice::<Value>(&body)?["catalog_version"].clone();
    let (status, body) = operator_call(&state, &admin, "POST", "/governance/policy", json!({"expected_revision":3,"command":{"op":"apply","expected_version":0,"catalog_version":catalog,"rules":rules}})).await?;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let store = SubjectStore::new(state.backend.clone(), state.audit.clone())?;
    let principal = store
        .observe(pw_adminops::okta::identity::Observation {
            target: pw_adminops::okta::identity::SubjectTarget {
                cluster: &cluster, tenant: "offline", integration: "workforce", upstream_id: user,
            },
            login_alias: None, active: true, requester_eligible: Some(false),
            actor: "fixture", operation_id: "a06-carol", caller_checks: Vec::new(),
        })
        .await?.subject;
    let prior_subjects = store
        .list(&cluster, "offline", "workforce")
        .await?
        .into_iter()
        .map(|subject| subject.subject)
        .collect();
    let carol = verified_cert(&ca, &principal, vec!["reviewer".into()], false, None).await?;
    let expiry = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs()
        + 3600;
    let request_body = operator_call(&state, &carol, "POST", "/governance/portal", json!({"expected_revision":3,"command":{"op":"request","kind":"app","id":app,"upstream_id":user,"reason":"a06","expires_at":expiry}})).await?;
    assert_eq!(request_body.0, StatusCode::OK);
    let req: Value = serde_json::from_slice(&request_body.1)?;
    let version = req["version"].as_u64().ok_or("missing request version")?;
    let decision = json!({"expected_revision":3,"command":{"op":"decide","kind":"app","id":app,"approve":true,"reason":"a06","expected_version":version,"upstream_id":user}});
    let approval = operator_call(&state, &reviewer, "POST", "/governance/review", decision).await?;
    assert_eq!(approval.0, StatusCode::OK);
    let approval_version = serde_json::from_slice::<Value>(&approval.1)?["version"]
        .as_u64()
        .ok_or("missing approval version")?;
    Ok(ApprovedFixture { state, ca, admin, reviewer, carol, principal, prior_subjects, expiry, approval_version })
}

#[tokio::test]
async fn a06_writes_observe_consent_readback_and_scoped_cleanup() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (_provider, meta) = directory(dir.path())?;
    control(dir.path(), "POST", "/governance-seed", &json!({}))?;
    let ApprovedFixture { state, admin, reviewer, carol, expiry, approval_version, .. } = approved_fixture(&meta, None).await?;
    let app = meta["app"].as_str().ok_or("missing app")?;
    let group = "00g-engineering";
    let user = "00u-carol";

    let before = control(dir.path(), "GET", "/state", &Value::Null)?;
    let app_edge = |op: &str| json!({"op":op,"kind":"app","id":app,"upstream_id":user});
    write_call(
        &state,
        &admin,
        3,
        app_edge("reconcile"),
        StatusCode::FORBIDDEN,
    )
    .await?;
    write_call(
        &state,
        &reviewer,
        3,
        app_edge("preview"),
        StatusCode::FORBIDDEN,
    )
    .await?;
    let preview = write_call(
        &state,
        &admin,
        3,
        json!({"op":"preview","kind":"app","id":app,"upstream_id":user}),
        StatusCode::OK,
    )
    .await?;
    assert_eq!(preview["kind"], "app");
    assert_eq!(preview["id"], app);
    assert_eq!(preview["upstream_id"], user);
    assert_eq!(preview["change"], "grant_direct");
    let after_preview = control(dir.path(), "GET", "/state", &Value::Null)?;
    assert_eq!(before["app_direct"], json!([[app, "00u-bob"]]));
    assert_eq!(
        before["group_members"],
        json!([["00g-engineering", "00u-alice"]])
    );
    assert_eq!(after_preview["app_direct"], before["app_direct"]);
    assert_eq!(after_preview["group_members"], before["group_members"]);

    let preview_id = preview["preview_id"].as_str().ok_or("missing preview id")?;
    // Someone else assigned this user after preview. Never adopt their grant.
    control(
        dir.path(),
        "POST",
        "/drift",
        &json!({"kind":"app","op":"add","id":app,"user":user}),
    )?;
    write_call(
        &state,
        &admin,
        3,
        json!({"op":"confirm","kind":"app","id":app,"upstream_id":user,"preview_id":preview_id}),
        StatusCode::CONFLICT,
    )
    .await?;
    control(
        dir.path(),
        "POST",
        "/drift",
        &json!({"kind":"app","op":"remove","id":app,"user":user}),
    )?;
    write_call(
        &state,
        &admin,
        3,
        json!({"op":"confirm","kind":"app","id":app,"upstream_id":user,"preview_id":preview_id}),
        StatusCode::CONFLICT,
    )
    .await?;
    let current_plan = write_call(&state, &admin, 3, app_edge("preview"), StatusCode::OK).await?;
    let preview_id = current_plan["preview_id"]
        .as_str()
        .ok_or("missing replacement preview")?;
    write_call(
        &state,
        &admin,
        3,
        json!({"op":"confirm","kind":"app","id":app,"upstream_id":user,"preview_id":preview_id}),
        StatusCode::OK,
    )
    .await?;
    assert_eq!(
        control(dir.path(), "GET", "/state", &Value::Null)?["app_direct"],
        json!([[app, "00u-bob"]])
    );
    assert!(control(dir.path(), "GET", "/journal", &Value::Null)?
        .as_array()
        .ok_or("journal")?
        .iter()
        .all(|e| e["operation"] != "write"));
    control(dir.path(), "POST", "/unknown-outcome", &json!({}))?;
    let first = write_call(
        &state,
        &admin,
        4,
        json!({"op":"reconcile","kind":"app","id":app,"upstream_id":user}),
        StatusCode::OK,
    )
    .await?;
    assert_eq!(first["status"], "pending_readback");
    let second = write_call(
        &state,
        &admin,
        4,
        json!({"op":"reconcile","kind":"app","id":app,"upstream_id":user}),
        StatusCode::OK,
    )
    .await?;
    assert_eq!(second["status"], "confirmed");
    control(
        dir.path(),
        "POST",
        "/drift",
        &json!({"kind":"app","op":"remove","id":app,"user":user}),
    )?;
    let drifted = write_call(
        &state,
        &admin,
        4,
        json!({"op":"reconcile","kind":"app","id":app,"upstream_id":user}),
        StatusCode::OK,
    )
    .await?;
    assert_eq!(drifted["status"], "pending_readback");
    let repaired = write_call(
        &state,
        &admin,
        4,
        json!({"op":"reconcile","kind":"app","id":app,"upstream_id":user}),
        StatusCode::OK,
    )
    .await?;
    assert_eq!(repaired["status"], "confirmed");
    let group_request = operator_call(&state, &carol, "POST", "/governance/portal", json!({"expected_revision":4,"command":{"op":"request","kind":"group","id":group,"upstream_id":user,"reason":"a06-group","expires_at":expiry}})).await?;
    assert_eq!(group_request.0, StatusCode::OK);
    let group_version = serde_json::from_slice::<Value>(&group_request.1)?["version"]
        .as_u64()
        .ok_or("missing group request version")?;
    let group_approval = operator_call(&state, &reviewer, "POST", "/governance/review", json!({"expected_revision":4,"command":{"op":"decide","kind":"group","id":group,"approve":true,"reason":"a06-group","expected_version":group_version,"upstream_id":user}})).await?;
    assert_eq!(group_approval.0, StatusCode::OK);
    let group_approval_version = serde_json::from_slice::<Value>(&group_approval.1)?["version"]
        .as_u64()
        .ok_or("missing group approval version")?;
    let group_preview = write_call(
        &state,
        &admin,
        4,
        json!({"op":"preview","kind":"group","id":group,"upstream_id":user}),
        StatusCode::OK,
    )
    .await?;
    let group_preview_id = group_preview["preview_id"]
        .as_str()
        .ok_or("missing group preview id")?
        .to_string();
    assert_eq!(group_preview["change"], "grant_direct");
    write_call(&state, &admin, 4, json!({"op":"confirm","kind":"group","id":group,"upstream_id":user,"preview_id":group_preview_id}), StatusCode::OK).await?;
    let group_pending = write_call(
        &state,
        &admin,
        4,
        json!({"op":"reconcile","kind":"group","id":group,"upstream_id":user}),
        StatusCode::OK,
    )
    .await?;
    assert_eq!(group_pending["status"], "pending_readback");
    assert_eq!(
        write_call(
            &state,
            &admin,
            4,
            json!({"op":"reconcile","kind":"group","id":group,"upstream_id":user}),
            StatusCode::OK
        )
        .await?["status"],
        "confirmed"
    );
    let cross = write_call(&state, &admin, 4, json!({"op":"confirm","kind":"group","id":group,"upstream_id":user,"preview_id":preview_id}), StatusCode::CONFLICT).await;
    assert!(cross?.is_null());
    write_call(
        &state,
        &admin,
        4,
        json!({"op":"preview","kind":"app","id":"0oa-other","upstream_id":user}),
        StatusCode::FORBIDDEN,
    )
    .await?;
    let journal = control(dir.path(), "GET", "/journal", &Value::Null)?;
    assert_eq!(
        journal
            .as_array()
            .ok_or("journal")?
            .iter()
            .filter(|e| e["operation"] == "write")
            .count(),
        3
    );
    // Both direct decisions have been delivered. Link the group as a second
    // local basis for the app before withdrawing the direct approval.
    let edit_children=|version:u64,children:Value|json!({"expected_revision":4,"command":{"op":"set_children","kind":"app","id":app,"expected_version":version,"children":children}});
    let read=operator_call(&state,&admin,"POST","/governance/policy",json!({"expected_revision":4,"command":{"op":"hierarchy"}})).await?;
    assert_eq!(read.0,StatusCode::OK);
    let version=serde_json::from_slice::<Value>(&read.1)?["version"].as_u64().ok_or("missing graph revision")?;
    let linked=operator_call(&state,&admin,"POST","/governance/policy",edit_children(version,json!([{"kind":"group","id":group}]))).await?;
    assert_eq!(linked.0,StatusCode::OK);
    let linked_version=serde_json::from_slice::<Value>(&linked.1)?["version"].as_u64().ok_or("missing linked revision")?;
    let (status, _) = operator_call(&state, &reviewer, "POST", "/governance/review", json!({"expected_revision":4,"command":{"op":"remove","kind":"app","id":app,"upstream_id":user,"expected_version":approval_version,"reason":"a06-expired"}})).await?;
    assert_eq!(status, StatusCode::OK);
    let retained=write_call(&state,&admin,4,app_edge("reconcile"),StatusCode::OK).await?;
    assert_eq!(retained["status"],"needs_ownership_review");
    assert!(control(dir.path(),"GET","/state",&Value::Null)?["app_direct"].as_array().is_some_and(|a|a.contains(&json!([app,user]))));
    let unlinked=operator_call(&state,&admin,"POST","/governance/policy",edit_children(linked_version,json!([]))).await?;
    assert_eq!(unlinked.0,StatusCode::OK);
    let drained = write_call(
        &state,
        &admin,
        4,
        json!({"op":"reconcile","kind":"app","id":app,"upstream_id":user}),
        StatusCode::OK,
    )
    .await?;
    assert_eq!(drained["status"], "pending_readback");
    assert_eq!(
        write_call(&state, &admin, 4, app_edge("reconcile"), StatusCode::OK).await?["status"],
        "drained"
    );
    let final_state = control(dir.path(), "GET", "/state", &Value::Null)?;
    assert_eq!(final_state["app_direct"], json!([[app, "00u-bob"]]));
    assert_eq!(
        final_state["group_members"],
        json!([["00g-engineering", "00u-alice"], ["00g-engineering", user]])
    );
    assert_eq!(final_state["app_groups"], before["app_groups"]);
    assert!(final_state["app_groups"]
        .as_array()
        .ok_or("app groups")?
        .contains(&json!([app, group])));
    // Remove the second basis separately. Draining the already closed app obligation
    // must not issue a second DELETE or recreate the grant.
    let remove=operator_call(&state,&reviewer,"POST","/governance/review",json!({"expected_revision":4,"command":{"op":"remove","kind":"group","id":group,"upstream_id":user,"expected_version":group_approval_version,"reason":"access no longer needed"}})).await?;
    assert_eq!(remove.0, StatusCode::OK);
    let group_edge = json!({"op":"reconcile","kind":"group","id":group,"upstream_id":user});
    assert_eq!(
        write_call(&state, &admin, 4, group_edge.clone(), StatusCode::OK).await?["status"],
        "pending_readback"
    );
    assert_eq!(
        write_call(&state, &admin, 4, group_edge, StatusCode::OK).await?["status"],
        "drained"
    );
    assert_eq!(
        write_call(&state, &admin, 4, app_edge("reconcile"), StatusCode::OK).await?["status"],
        "drained"
    );
    let clean = control(dir.path(), "GET", "/state", &Value::Null)?;
    for key in ["app_direct", "group_members", "app_groups"] {
        assert_eq!(clean[key], before[key], "{key}");
    }
    let journal = control(dir.path(), "GET", "/journal", &Value::Null)?;
    let writes: Vec<_> = journal
        .as_array()
        .ok_or("journal")?
        .iter()
        .filter(|e| e["operation"] == "write")
        .map(|e| (&e["method"], &e["path"], &e["detail"]["user_id"]))
        .collect();
    let app_path = format!("/apps/{app}/users");
    let group_path = format!("/groups/{group}/users/{user}");
    let revoke_path = format!("{app_path}/{user}");
    let expected = [
        ("POST", &app_path),
        ("POST", &app_path),
        ("PUT", &group_path),
        ("DELETE", &revoke_path),
        ("DELETE", &group_path),
    ];
    assert_eq!(writes.len(), expected.len());
    for ((method, path, who), (verb, route)) in writes.into_iter().zip(expected) {
        assert_eq!(method, verb);
        assert_eq!(path, route.as_str());
        assert_eq!(who, user);
    }

    let stale = write_call(
        &state,
        &admin,
        3,
        json!({"op":"confirm","kind":"app","id":app,"upstream_id":user,"preview_id":preview_id}),
        StatusCode::CONFLICT,
    )
    .await;
    assert!(stale?.is_null());
    let events = state.audit.search(Some("okta.assignment.consented".into()), 10).await?;
    assert_eq!(events.len(), 2, "app and group consent receipts");
    for event in events {
        assert!(event.committed_revision.is_some());
        let receipt = evidence_ref(&event);
        println!("OKTA-EVIDENCE case=A06 consent_ref={receipt} app_decision_version={approval_version} group_decision_version={group_approval_version} journal_writes={} final_sets=baseline", expected.len());
    }
    Ok(())
}

// Incident evidence identifies a synthetic audit receipt without exporting
// its operation key, caller, subject, token or payload.
fn evidence_ref(event: &AuditEvent) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(&Sha256::digest(event.event_id.as_bytes())[..8])
}

#[tokio::test]
async fn a07_lifecycle_drains_exact_edge_under_inflight_revoke() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (_provider, meta) = directory(dir.path())?;
    control(dir.path(), "POST", "/governance-seed", &json!({}))?;
    let ApprovedFixture { mut state, ca, admin, reviewer, carol: candidate, principal, prior_subjects, approval_version, .. } = approved_fixture(&meta, None).await?;
    let revision = 3;
    let app = meta["app"].as_str().ok_or("missing app")?.to_owned();
    let owned = "00u-carol";
    let before = control(dir.path(), "GET", "/state", &Value::Null)?;
    let connector_key = format!("{}workforce", pw_sso::registry::SSO_CONNECTOR_PREFIX);
    let independent_key = format!("{}independent", pw_sso::registry::SSO_CONNECTOR_PREFIX);
    let event = AuditEvent::new("sso.connector.created").for_operation("independent-connector", "commit");
    let mut independent: Value = serde_json::from_slice(&state.backend.get(&connector_key).await?.value)?;
    independent["resource"]["name"] = json!("independent");
    independent["managed_owner"] = Value::Null;
    independent["release_ref"] = serde_json::to_value(event.release_ref())?;
    let checks = vec![Condition::Absent { key: independent_key.clone() }];
    state.audit.commit(AuditIntent::new(event, checks.clone(), None), Batch {
        operation_id: "independent-connector:state".into(), checks,
        writes: vec![Mutation::Put(Item::new(&independent_key, serde_json::to_vec(&independent)?))],
    }).await?;
    let retained_connector = state.backend.get(&independent_key).await?;
    let retained_policy = state.backend.get_range("/okta/governance/", "/okta/governance0", 0).await?
        .into_iter().find(|item| item.key.contains("/policy/")).ok_or("missing list policy")?;
    // Prove the old credential works before installing the pause cutoff.
    assert_eq!(issue(&state, &candidate).await?, StatusCode::OK);
    let plan = write_call(&state, &admin, revision,
        json!({"op":"preview","kind":"app","id":app,"upstream_id":owned}), StatusCode::OK).await?;
    let preview_id = plan["preview_id"].as_str().ok_or("preview id")?.to_string();
    let consent = write_call(&state, &admin, revision, json!({"op":"confirm","kind":"app","id":app,
        "upstream_id":owned,"preview_id":preview_id}), StatusCode::OK).await?;
    let revision = consent["revision"].as_u64().ok_or("managed revision")?;
    assert_eq!(write_call(&state, &admin, revision,
        json!({"op":"reconcile","kind":"app","id":app,"upstream_id":owned}), StatusCode::OK).await?["status"], "pending_readback");
    assert_eq!(write_call(&state, &admin, revision,
        json!({"op":"reconcile","kind":"app","id":app,"upstream_id":owned}), StatusCode::OK).await?["status"], "confirmed");
    let (removed, _) = operator_call(&state, &reviewer, "POST", "/governance/review",
        json!({"expected_revision":revision,"command":{"op":"remove","kind":"app","id":app,
        "upstream_id":owned,"expected_version":approval_version,"reason":"a07-withdraw"}})).await?;
    assert_eq!(removed, StatusCode::OK);

    control(dir.path(), "POST", "/faults", &json!({"hold_next_revoke":true}))?;
    let reconcile_state = state.clone();
    let reconcile_admin = admin.clone();
    let reconcile_app = app.clone();
    let reconcile = tokio::spawn(async move {
        write_call(&reconcile_state, &reconcile_admin, revision,
            json!({"op":"reconcile","kind":"app","id":reconcile_app,"upstream_id":owned}),
            StatusCode::OK).await
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        if control(dir.path(), "GET", "/state", &Value::Null)?["revoke_arrived"] == true { break; }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(control(dir.path(), "GET", "/state", &Value::Null)?["revoke_arrived"], true);
    let paused = lifecycle_call(&state, &admin, revision, json!({"op":"pause"}), StatusCode::OK).await?;
    assert_eq!(paused["state"], "paused");
    assert_eq!(paused["pending"], 1);
    assert_eq!(paused["unresolved_revokes"], 1);
    assert!(paused["oldest_unresolved_revoke_since"].is_u64());
    assert_eq!(paused["workforce_sync"]["stale"], false);
    assert!(paused["catalog_observed_at"].is_u64());
    assert!(!paused.to_string().contains(owned));
    assert_eq!(issue(&state, &candidate).await?, StatusCode::FORBIDDEN);
    let status = lifecycle_call(&state, &admin, revision + 1, json!({"op":"status","details":true}), StatusCode::OK).await?;
    assert_eq!(status["obligations"], json!([{"kind":"app","id":app,"upstream_id":owned,"phase":"revoke_dispatched"}]));
    write_call(&state, &admin, revision + 1, json!({"op":"preview","kind":"app","id":app,"upstream_id":owned}), StatusCode::FORBIDDEN).await?;
    let denied = operator_call(&state, &admin, "PUT", "/workforce", json!({
        "expected_revision":revision + 1, "pull":true
    })).await?;
    assert_eq!(denied.0, StatusCode::FORBIDDEN);
    lifecycle_call(&state, &admin, revision + 1, json!({"op":"disable"}), StatusCode::CONFLICT).await?;
    assert!(control(dir.path(), "GET", "/state", &Value::Null)?["app_direct"].as_array().ok_or("direct edges")?.contains(&json!([app,owned])));
    control(dir.path(), "POST", "/release-revoke", &json!({}))?;
    let pending = reconcile.await??;
    assert_eq!(pending["status"], "pending_readback");
    // This replica no longer has the deployment secret. A provider-side removal
    // alone is not a receipt, and an operator cannot erase the obligation.
    let writers = std::mem::take(&mut Arc::get_mut(&mut state).ok_or("shared fixture state")?.assignment_writers);
    let no_key = lifecycle_call(&state, &admin, revision + 1, json!({"op":"status"}), StatusCode::OK).await?;
    assert_eq!(no_key["writer_registered"], false);
    assert_eq!(no_key["failed_assignments"], 1);
    assert_eq!(no_key["last_error"], "writer_not_registered");
    lifecycle_call(&state, &admin, revision + 1, json!({"op":"drain","kind":"app","id":app,"upstream_id":owned}), StatusCode::FORBIDDEN).await?;
    lifecycle_call(&state, &admin, revision + 1, json!({"op":"disable"}), StatusCode::CONFLICT).await?;
    Arc::get_mut(&mut state).ok_or("shared fixture state")?.assignment_writers = writers;
    control(dir.path(), "POST", "/faults", &json!({"deny_reader":true}))?;
    lifecycle_call(&state, &admin, revision + 1,
        json!({"op":"drain","kind":"app","id":app,"upstream_id":owned}), StatusCode::SERVICE_UNAVAILABLE).await?;
    let outage = lifecycle_call(&state, &admin, revision + 1, json!({"op":"status"}), StatusCode::OK).await?;
    assert_eq!(outage["last_error"], "readback_unavailable");
    assert_eq!(outage["failed_assignments"], 1);
    assert_eq!(outage["oldest_unresolved_revoke_since"], paused["oldest_unresolved_revoke_since"]);
    assert!(!outage.to_string().contains(owned));
    lifecycle_call(&state, &admin, revision + 1, json!({"op":"disable"}), StatusCode::CONFLICT).await?;
    control(dir.path(), "POST", "/faults", &json!({}))?;
    let drained = lifecycle_call(&state, &admin, revision + 1,
        json!({"op":"drain","kind":"app","id":app,"upstream_id":owned}), StatusCode::OK).await?;
    assert_eq!(drained["delivery"], "drained");
    assert_eq!(drained["pending"], 0);
    assert_eq!(drained["failed_assignments"], 0);
    assert_eq!(drained["unresolved_revokes"], 0);
    assert!(drained["last_error"].is_null());
    let after = control(dir.path(), "GET", "/state", &Value::Null)?;
    for key in ["app_direct","group_members","app_groups"] { assert_eq!(after[key], before[key], "{key}"); }
    let disabled = lifecycle_call(&state, &admin, revision + 1,
        json!({"op":"disable"}), StatusCode::OK).await?;
    assert_eq!(disabled["state"], "disabled");
    assert!(matches!(state.backend.get(&connector_key).await, Err(pw_errs::Error::NotFound(_))));
    let disabled_revision = disabled["revision"].as_u64().ok_or("disabled revision")?;
    assert_eq!(issue(&state, &candidate).await?, StatusCode::FORBIDDEN);
    assert!(disabled_revision > revision + 1);
    lifecycle_call(&state, &admin, disabled_revision, json!({"op":"reenroll","org_id":"different-org",
        "org_origin":meta["origin"],"workforce_app_id":app}), StatusCode::FORBIDDEN).await?;
    let reenrolled = lifecycle_call(&state, &admin, disabled_revision, json!({
        "op":"reenroll","org_id":"org","org_origin":meta["origin"],"workforce_app_id":app
    }), StatusCode::OK).await?;
    assert_eq!(reenrolled["state"], "enrolled");
    assert_eq!(reenrolled["pending"], 0);
    assert!(reenrolled.get("credential").is_none());
    assert!(reenrolled.get("claims").is_none());
    let reenroll_revision = reenrolled["revision"].as_u64().ok_or("reenroll revision")?;
    // Arm the same immutable workforce identity and publish a new synthetic
    // binding, then inspect actual governance state instead of trusting a reset flag.
    let (armed, _) = operator_call(&state, &admin, "PUT", "/workforce",
        json!({"expected_revision":reenroll_revision,"pull":true})).await?;
    assert_eq!(armed, StatusCode::OK);
    publish_for_fixture(&state).await?;
    let active_revision = reenroll_revision + 2;
    write_call(&state, &admin, active_revision, json!({"op":"reconcile","kind":"app","id":app,"upstream_id":owned}), StatusCode::FORBIDDEN).await?;
    let stored = SubjectStore::new(state.backend.clone(), state.audit.clone())?.list(&state.cluster,"offline","workforce").await?;
    let mut observed: Vec<_> = stored.iter().map(|subject| subject.subject.clone()).collect();
    observed.sort();
    let mut expected = prior_subjects.clone();
    expected.sort();
    assert_eq!(observed, expected);
    let carol_subject = stored
        .iter()
        .find(|subject| subject.subject == principal)
        .ok_or("Carol subject missing after re-enrollment")?;
    assert_eq!(carol_subject.disposition, okta::identity::SubjectDisposition::Denied);
    let issuance = verified_cert(&ca, &principal, vec!["viewer".into()], false, None).await;
    let err = issuance.err().ok_or("fresh certificate issued for denied subject")?;
    assert!(matches!(err.downcast_ref::<pw_errs::Error>(), Some(pw_errs::Error::AccessDenied(_))));
    assert_eq!(state.backend.get(&independent_key).await?.revision, retained_connector.revision);
    assert_eq!(state.backend.get(&retained_policy.key).await?.revision, retained_policy.revision);
    let journal = control(dir.path(), "GET", "/journal", &Value::Null)?;
    let changes: Vec<_> = journal.as_array().ok_or("provider journal")?.iter()
        .filter(|entry| entry["operation"] == "write").collect();
    assert_eq!(changes.len(), 2);
    assert_eq!(changes[0]["method"], "POST");
    assert_eq!(changes[1]["method"], "DELETE");
    assert!(changes.iter().all(|entry| entry["detail"]["user_id"] == owned));
    for kind in ["okta.lifecycle.paused", "okta.assignment.readback_unavailable", "okta.assignment.drained",
        "okta.lifecycle.disabled", "okta.lifecycle.reenrolled"] {
        let events = state.audit.search(Some(kind.into()), 10).await?;
        assert_eq!(events.len(), 1, "{kind}");
        assert!(events[0].committed_revision.is_some());
        assert_eq!(events[0].fields["actor"], "a06-admin");
        assert_eq!(events[0].fields["integration"], "workforce");
        let evidence = serde_json::to_string(&events)?;
        assert!(!evidence.contains("PRIVATE KEY") && !evidence.contains("client_secret"));
        assert!(!evidence.contains(owned));
        if kind == "okta.assignment.drained" {
            let receipt = evidence_ref(&events[0]);
            println!("OKTA-EVIDENCE case=A07 drain_ref={receipt} disabled_revision={disabled_revision} journal_writes={} final_sets=baseline issuer=denied", changes.len());
        }
    }
    lifecycle_call(&state, &admin, reenroll_revision - 1, json!({"op":"pause"}), StatusCode::CONFLICT).await?;
    lifecycle_call(&state, &admin, reenroll_revision + 99, json!({"op":"pause"}), StatusCode::CONFLICT).await?;
    Ok(())
}

#[tokio::test]
async fn a07_disable_waits_for_serving_owner_after_interrupted_pause() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (_provider, meta) = directory(dir.path())?;
    control(dir.path(), "POST", "/governance-seed", &json!({}))?;
    let ApprovedFixture { state, admin, principal, .. } = approved_fixture(&meta, None).await?;
    let guard = pw_locks::revocation::enroll_guard(&state.backend, &principal, vec![]).await?;
    lifecycle_call(&state, &admin, 3, json!({"op":"pause"}), StatusCode::SERVICE_UNAVAILABLE).await?;
    lifecycle_call(&state, &admin, 4, json!({"op":"disable"}), StatusCode::SERVICE_UNAVAILABLE).await?;
    guard.acknowledge_stopped(&state.backend).await?;
    let disabled = lifecycle_call(&state, &admin, 4, json!({"op":"disable"}), StatusCode::OK).await?;
    assert_eq!(disabled["state"], "disabled");
    Ok(())
}

#[tokio::test]
async fn okta08_stale_workforce_grant_gate_preserves_removals() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (_provider, meta) = directory(dir.path())?;
    control(dir.path(), "POST", "/governance-seed", &json!({}))?;
    let ApprovedFixture { state, admin, reviewer, carol, expiry, approval_version, .. } =
        approved_fixture(&meta, Some((1, 5))).await?;
    let app = meta["app"].as_str().ok_or("missing app")?;
    let user = "00u-carol";
    let preview = write_call(&state, &admin, 3,
        json!({"op":"preview","kind":"app","id":app,"upstream_id":user}), StatusCode::OK).await?;
    assert_eq!(preview["change"], "grant_direct");
    let preview_id = preview["preview_id"].as_str().ok_or("preview id")?;
    write_call(&state, &admin, 3, json!({
        "op":"confirm","kind":"app","id":app,"upstream_id":user,"preview_id":preview_id
    }), StatusCode::OK).await?;
    let command = || json!({"op":"reconcile","kind":"app","id":app,"upstream_id":user});
    assert_eq!(write_call(&state,&admin,4,command(),StatusCode::OK).await?["status"],"pending_readback");
    assert_eq!(write_call(&state,&admin,4,command(),StatusCode::OK).await?["status"],"confirmed");
    control(dir.path(), "POST", "/drift", &json!({"kind":"app","op":"remove","id":app,"user":user}))?;
    let group = "00g-engineering";
    let (status, request) = operator_call(&state,&carol,"POST","/governance/portal",json!({"expected_revision":4,"command":{"op":"request","kind":"group","id":group,"upstream_id":user,"reason":"offline test","expires_at":expiry}})).await?;
    assert_eq!(status,StatusCode::OK);
    let version = serde_json::from_slice::<Value>(&request)?["version"].as_u64().ok_or("request version")?;
    let (status, _) = operator_call(&state,&reviewer,"POST","/governance/review",json!({"expected_revision":4,"command":{"op":"decide","kind":"group","id":group,"upstream_id":user,"approve":true,"reason":"offline test","expected_version":version}})).await?;
    assert_eq!(status,StatusCode::OK);
    let group_preview = || json!({"op":"preview","kind":"group","id":group,"upstream_id":user});
    let plan = write_call(&state,&admin,4,group_preview(),StatusCode::OK).await?;
    tokio::time::sleep(Duration::from_secs(6)).await;
    let (status, body) = operator_call(&state, &admin, "GET", "", Value::Null).await?;
    assert_eq!(status, StatusCode::OK);
    let status_body: Value = serde_json::from_slice(&body)?;
    assert_eq!(status_body["workforce_sync"]["stale"], true);
    write_call(&state,&admin,4,json!({"op":"confirm","kind":"group","id":group,"upstream_id":user,"preview_id":plan["preview_id"]}),StatusCode::CONFLICT).await?;
    write_call(&state,&admin,4,group_preview(),StatusCode::CONFLICT).await?;
    write_call(&state, &admin, 4,
        json!({"op":"reconcile","kind":"app","id":app,"upstream_id":user}), StatusCode::FORBIDDEN).await?;
    let before = control(dir.path(), "GET", "/journal", &Value::Null)?;
    let writes_before = before.as_array().ok_or("provider journal")?.iter()
        .filter(|entry| entry["operation"] == "write").count();
    assert_eq!(writes_before, 1, "stale repair performed a provider write");
    control(dir.path(), "POST", "/drift", &json!({"kind":"app","op":"add","id":app,"user":user}))?;
    let removed = operator_call(&state, &reviewer, "POST", "/governance/review", json!({
        "expected_revision":4,
        "command":{"op":"remove","kind":"app","id":app,"upstream_id":user,
                   "expected_version":approval_version,"reason":"stale workforce"}
    })).await?;
    assert_eq!(removed.0, StatusCode::OK);
    let first = write_call(&state, &admin, 4,
        json!({"op":"reconcile","kind":"app","id":app,"upstream_id":user}), StatusCode::OK).await?;
    assert_eq!(first["status"], "pending_readback");
    let drained = write_call(&state, &admin, 4,
        json!({"op":"reconcile","kind":"app","id":app,"upstream_id":user}), StatusCode::OK).await?;
    assert_eq!(drained["status"], "drained");
    let journal = control(dir.path(), "GET", "/journal", &Value::Null)?;
    assert!(journal.as_array().ok_or("provider journal")?.iter()
        .any(|entry| entry["operation"] == "write" && entry["method"] == "DELETE"));
    Ok(())
}
