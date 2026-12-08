use super::*;
use jiff::{tz::TimeZone, ToSpan, Timestamp};
use pw_identity::TransportContext;
mod decisions;

async fn command(
    state: &Arc<AuthState>,
    actor: &TransportContext,
    action: &str,
    cmd: Value,
    status: StatusCode,
) -> TestResult<Value> {
    let body = if action == "refresh" {
        json!({"expected_revision":3})
    } else {
        json!({"expected_revision":3,"command":cmd})
    };
    let (actual, body) =
        operator_call(state, actor, "POST", &format!("/governance/{action}"), body).await?;
    assert_eq!(
        actual,
        status,
        "{action}: {}",
        String::from_utf8_lossy(&body)
    );
    if actual.is_success() {
        Ok(serde_json::from_slice(&body)?)
    } else {
        assert!(
            !String::from_utf8_lossy(&body).contains("https://"),
            "denial disclosed a link"
        );
        Ok(Value::Null)
    }
}
fn list<'a>(v: &'a Value, kind: &str, id: &str) -> TestResult<&'a Value> {
    v["lists"]
        .as_array()
        .and_then(|rows| rows.iter().find(|r| r["kind"] == kind && r["id"] == id))
        .ok_or_else(|| format!("missing {kind}/{id}: {v}").into())
}
#[tokio::test]
async fn a05_governance_portal_and_ownership() -> TestResult {
    governance_acceptance(false).await
}

#[tokio::test]
async fn a05_governed_reviews_and_distinct_paths() -> TestResult {
    governance_acceptance(true).await
}

async fn governance_acceptance(decisions: bool) -> TestResult {
    let dir = tempfile::tempdir()?;
    let (_provider, meta) = directory(dir.path())?;
    control(dir.path(), "POST", "/governance-seed", &json!({}))?;
    let before = control(dir.path(), "GET", "/state", &Value::Null)?;
    let (mut state, ca) = build().await?;
    let cluster = state.cluster.clone();
    Arc::get_mut(&mut state)
        .ok_or("shared state")?
        .workforce_readers = crate::workforce::Readers::from_json(&serde_json::to_vec(&json!([{
        "cluster":cluster,"tenant":"offline","integration":"workforce","org_id":"org","org_origin":meta["origin"],"workforce_app_id":meta["app"],"client_id":"reader","private_key_pem":meta["key"],"public_jwk":meta["jwk"],"ca_cert_pem":meta["ca"]
    }]))?)?;
    for (name, actions) in [
        (
            "curator",
            json!(["okta_publish", "okta_scan", "okta_manage_rules"]),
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
            &format!("a05-role-{name}"),
            vec![],
        )
        .await?;
    }
    let admin = verified_cert(&ca, "operator", vec!["curator".into()], false, None).await?;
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
    let app = meta["app"].as_str().ok_or("no app")?;
    const ALICE: &str = "00u-alice";
    const CAROL: &str = "00u-carol";
    const GROUP: &str = "00g-engineering";
    let store = SubjectStore::new(state.backend.clone(), state.audit.clone())?;
    // Install accepted upstream identities independently of this catalog. A03 covers ingestion.
    let mut principals = Vec::new();
    for upstream in [ALICE, BOB, CAROL] {
        principals.push(
            store
                .observe(pw_adminops::okta::identity::Observation {
                    target: pw_adminops::okta::identity::SubjectTarget {
                        cluster: &cluster, tenant: "offline", integration: "workforce", upstream_id: upstream,
                    },
                    login_alias: None, active: true, requester_eligible: Some(false),
                    actor: "fixture", operation_id: &format!("a05-{upstream}"), caller_checks: Vec::new(),
                })
                .await?
                .subject,
        );
    }
    let alice = verified_cert(&ca, &principals[0], vec!["viewer".into()], false, None).await?;
    let bob = verified_cert(&ca, &principals[1], vec!["viewer".into()], false, None).await?;
    let carol = verified_cert(&ca, &principals[2], vec!["reviewer".into()], false, None).await?;
    let reviewer = verified_cert(&ca, "owner", vec!["reviewer".into()], false, None).await?;
    let other = verified_cert(&ca, "other-owner", vec!["reviewer".into()], false, None).await?;
    if decisions {
        let actors = decisions::Actors {admin:&admin, owner:&reviewer, other:&other, carol:&carol, bob:&bob};
        return decisions::exercise(&state, dir.path(), app, actors).await;
    }
    let ok = StatusCode::OK;
    let no = StatusCode::FORBIDDEN;
    let refresh = command(&state, &admin, "refresh", Value::Null, ok).await?;
    let catalog = &refresh["catalog_version"];
    let ownerless = command(&state, &admin, "policy", json!({"op":"preview","catalog_version":catalog,"rules":[{"priority":1,"matcher":"all","label":"unowned"}]}), ok).await?;
    assert_eq!(ownerless["lists"], json!([]));
    let one = json!({"priority":7,"kind":"app","matcher":{"name":{"value":"Engineering"}},"label":"pilot","owners":["owner"],"requesters":[]});
    let edit = |op: &str, version: u64, dry_run: bool| {
        json!({
            "op":op,"rule":one,"expected_version":version,"catalog_version":catalog,"dry_run":dry_run
        })
    };
    let draft = command(&state, &admin, "policy", edit("create_rule", 0, true), ok).await?;
    assert_eq!(draft["rules"], json!([one]));
    assert_eq!(draft["version"], 0);
    let rules = json!([{"priority":1,"matcher":"all","label":"company","owners":["other-owner"],"requesters":[]},{"priority":2,"matcher":{"id":{"value":app}},"label":"workforce","owners":["initial-owner"],"requesters":["reviewer"]}]);
    let preview = command(
        &state,
        &admin,
        "policy",
        json!({"op":"preview","rules":rules,"catalog_version":catalog}),
        ok,
    )
    .await?;
    let a = list(&preview, "app", app)?;
    assert!(a["direct_count"].as_u64().is_some_and(|n| n > 0));
    assert!(a["inherited_count"].as_u64().is_some_and(|n| n > 0));
    assert_eq!(a["label"], "workforce");
    assert!(list(&preview, "group", GROUP)?.get("members").is_none());
    assert!(!preview["lists"]
        .as_array()
        .ok_or("no preview lists")?
        .iter()
        .any(|r| r["id"] == "0oa-other" || r["id"] == "00g-contractors"));
    let initial = command(&state, &admin, "policy", json!({"op":"read"}), ok).await?;
    assert_eq!(initial["version"], 0);
    let apply = |catalog: &Value, version: u64, rules: &Value| json!({"op":"apply","expected_version":version,"catalog_version":catalog,"rules":rules});
    let six_months_from_now = || {
        Timestamp::now()
            .to_zoned(TimeZone::UTC)
            .checked_add(6.months())
            .map(|date| date.timestamp().as_second())
            .map_err(|_| "deadline")
    };
    let earliest_due = six_months_from_now()?;
    command(&state, &admin, "policy", apply(catalog, 0, &rules), ok).await?;
    let owners = json!(["owner", principals[2]]);
    let owned=command(&state,&admin,"policy",json!({"op":"owners","kind":"app","id":app,"owners":owners,"requesters":["reviewer"],"expected_version":1}),ok).await?;
    let due = list(&owned, "app", app)?["review_due"].clone();
    let grant = &list(&owned, "app", app)?["member_grant"];
    assert!(grant
        .as_str()
        .is_some_and(|s| s.starts_with("okta-member:")));
    assert!(
        (earliest_due..=six_months_from_now()?).contains(&due.as_i64().ok_or("review deadline")?)
    );
    control(
        dir.path(),
        "POST",
        "/faults",
        &json!({"single_row_pages":true,"partial_page":1}),
    )?;
    command(
        &state,
        &admin,
        "refresh",
        Value::Null,
        StatusCode::FORBIDDEN,
    )
    .await?;
    let preserved = command(&state, &admin, "policy", json!({"op":"read"}), ok).await?;
    assert_eq!(preserved["observed_catalog_version"], *catalog);
    control(
        dir.path(),
        "POST",
        "/faults",
        &json!({"single_row_pages":true}),
    )?;
    control(
        dir.path(),
        "POST",
        "/rename-target",
        &json!({"kind":"app","id":app,"name":"Engineering"}),
    )?;
    let fresh = command(&state, &admin, "refresh", Value::Null, ok).await?;
    command(
        &state,
        &admin,
        "policy",
        apply(catalog, 2, &rules),
        StatusCode::CONFLICT,
    )
    .await?;
    let catalog = &fresh["catalog_version"];
    let current = command(&state, &admin, "policy", json!({"op":"read"}), ok).await?;
    let a = list(&current, "app", app)?;
    assert_eq!(a["name"], "Engineering");
    assert_eq!(a["review_due"], due);
    assert_eq!(a["owners"], owners);
    assert_eq!(&a["member_grant"], grant);
    assert_eq!(
        list(&current, "group", GROUP)?["owners"],
        json!(["other-owner"])
    );
    let launch = |user: &str| json!({"op":"launch","upstream_id":user,"kind":"app","id":app});
    for (actor, user) in [(&alice, ALICE), (&bob, BOB)] {
        let inv = command(
            &state,
            actor,
            "portal",
            json!({"op":"discover","upstream_id":user}),
            ok,
        )
        .await?;
        let target = inv["apps"]
            .as_array()
            .and_then(|rows| rows.iter().find(|r| r["id"] == app))
            .ok_or("missing app")?;
        if before["app_direct"]
            .as_array()
            .ok_or("no direct edges")?
            .iter()
            .any(|pair| pair[0] == app && pair[1] == user)
        {
            assert_eq!(target["assignment_basis"], "direct");
            assert_eq!(&target["member_grant"], grant);
        } else {
            assert_eq!(target["assignment_basis"], "inherited");
            assert!(target["member_grant"].is_null());
        }
        let link = command(&state, actor, "portal", launch(user), ok).await?;
        assert!(link["url"].as_str().is_some_and(
            |u| u.starts_with(&format!("{}/", meta["origin"].as_str().unwrap_or_default()))
        ));
    }
    command(&state, &carol, "portal", launch(ALICE), no).await?;
    command(&state, &carol, "portal", launch(CAROL), no).await?;
    let inventory = command(
        &state,
        &carol,
        "portal",
        json!({"op":"discover","upstream_id":CAROL}),
        ok,
    )
    .await?;
    let visible = inventory["apps"].as_array().ok_or("missing apps")?;
    assert!(visible
        .iter()
        .any(|r| r["id"] == app && r["requestable"] == true && r["confirmed"] == false));
    assert!(!visible.iter().any(|r| r["id"] == GROUP));
    let expiry = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs()
        + 3600;
    let req=command(&state,&carol,"portal",json!({"op":"request","kind":"app","id":app,"upstream_id":CAROL,"reason":"incident rotation","expires_at":expiry}),ok).await?;
    let queue = json!({"op":"pending","kind":"app","id":app});
    command(&state, &other, "review", queue.clone(), no).await?;
    let pending = command(&state, &reviewer, "review", queue, ok).await?;
    assert_eq!(pending["requests"][0]["upstream_id"], CAROL);
    let decide = json!({"op":"decide","kind":"app","id":app,"approve":true,"reason":"on call","expected_version":req["version"],"upstream_id":CAROL});
    command(&state, &carol, "review", decide.clone(), no).await?;
    command(&state, &other, "review", decide.clone(), no).await?;
    assert_eq!(
        command(&state, &reviewer, "review", decide.clone(), ok).await?["status"],
        "approved"
    );
    command(&state, &reviewer, "review", decide, StatusCode::CONFLICT).await?;
    command(&state, &carol, "portal", launch(CAROL), no).await?;
    let authority = command(&state,&carol,"portal",json!({"op":"discover","upstream_id":CAROL}),ok).await?;
    let approved = authority["apps"].as_array().and_then(|rows| rows.iter().find(|row|row["id"]==app)).ok_or("missing approved target")?;
    assert_eq!(approved["local_entitled"], true, "approval must establish a bounded local entitlement");
    assert_eq!(approved["provider_confirmed"], false, "no assignment was delivered");
    assert_eq!(approved["launchable"], false);
    let narrow = json!([{"priority":1,"matcher":{"id":{"value":GROUP}},"label":"group","owners":["other-owner"],"requesters":[]}]);
    let preview = command(
        &state,
        &admin,
        "policy",
        json!({"op":"preview","rules":narrow,"catalog_version":catalog}),
        ok,
    )
    .await?;
    assert_eq!(list(&preview, "app", app)?["active"], false);
    let impact = preview["impacts"]
        .as_array()
        .and_then(|rows| rows.iter().find(|r| r["id"] == app))
        .ok_or("missing scope impact")?;
    assert_eq!(impact["disposition"], "retired");
    assert_eq!(impact["approved_requests"], 1);
    assert!(impact["direct_assignments"].as_u64().is_some_and(|n| n > 0));
    assert!(impact["inherited_assignments"]
        .as_u64()
        .is_some_and(|n| n > 0));
    assert!(!impact.to_string().contains(CAROL));
    command(&state, &bob, "portal", launch(BOB), ok).await?;
    command(&state, &admin, "policy", apply(catalog, 3, &narrow), ok).await?;
    command(&state, &bob, "portal", launch(BOB), no).await?;
    // A single-rule edit must not erase its siblings. A dry-run, conflicting
    // priority or stale delete must not change the saved projection.
    let create =
        json!({"op":"create_rule","expected_version":4,"catalog_version":catalog,"rule":one});
    command(&state, &admin, "policy", create.clone(), ok).await?;
    let mut collision = create.clone();
    collision["expected_version"] = 5.into();
    command(&state, &admin, "policy", collision, StatusCode::CONFLICT).await?;
    let mut changed = one.clone();
    changed["priority"] = 8.into();
    changed["label"] = "changed".into();
    let update = json!({"op":"update_rule","priority":7,"rule":changed,"expected_version":5,"catalog_version":catalog});
    let updated = command(&state, &admin, "policy", update, ok).await?;
    assert_eq!(updated["rules"], json!([narrow[0], changed]));
    let delete =
        json!({"op":"delete_rule","priority":8,"expected_version":6,"catalog_version":catalog});
    let mut dry = delete.clone();
    dry["dry_run"] = true.into();
    command(&state, &admin, "policy", dry.clone(), ok).await?;
    dry["expected_version"] = 5.into();
    command(&state, &admin, "policy", dry, StatusCode::CONFLICT).await?;
    command(&state, &carol, "policy", delete.clone(), no).await?;
    let deleted = command(&state, &admin, "policy", delete, ok).await?;
    assert_eq!(deleted["rules"], narrow);
    let group_members = before["group_members"]
        .as_array()
        .ok_or("missing fixture groups")?;
    for pair in group_members.iter().filter(|p| p[0] == GROUP) {
        control(
            dir.path(),
            "POST",
            "/drift",
            &json!({"kind":"group","id":GROUP,"user":pair[1],"op":"remove"}),
        )?;
    }
    command(&state, &admin, "refresh", Value::Null, ok).await?;
    let retired = command(&state, &admin, "policy", json!({"op":"read"}), ok).await?;
    let empty = list(&retired, "group", GROUP)?;
    assert_eq!(empty["retired_reason"], "no direct members");
    assert_eq!(empty["member_count"], 0);
    assert_eq!(empty["active"], false);
    assert_eq!(
        empty["member_grant"],
        list(&deleted, "group", GROUP)?["member_grant"]
    );
    for pair in group_members.iter().filter(|p| p[0] == GROUP) {
        control(
            dir.path(),
            "POST",
            "/drift",
            &json!({"kind":"group","id":GROUP,"user":pair[1],"op":"add"}),
        )?;
    }
    let after = control(dir.path(), "GET", "/state", &Value::Null)?;
    for edges in ["app_direct", "app_groups", "group_members"] {
        assert_eq!(after[edges], before[edges], "changed {edges}");
    }
    let journal = control(dir.path(), "GET", "/journal", &Value::Null)?;
    let entries = journal.as_array().ok_or("missing provider journal")?;
    assert!(entries
        .iter()
        .any(|row| row["operation"] == "read" && row["method"] == "GET"));
    assert!(
        entries.iter().all(|row| row["operation"] != "write"),
        "observe-only governance recorded a provider write"
    );
    Ok(())
}
