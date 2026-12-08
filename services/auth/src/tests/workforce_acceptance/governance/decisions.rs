use super::*;

pub(super) struct Actors<'a> {
    pub admin: &'a TransportContext,
    pub owner: &'a TransportContext,
    pub other: &'a TransportContext,
    pub carol: &'a TransportContext,
    pub bob: &'a TransportContext,
}
const CAROL: &str = "00u-carol";
const LEFT: &str = "00g-engineering";
const RIGHT: &str = "00g-contractors";
fn target(kind: &str, id: &str) -> Value {
    json!({"kind":kind,"id":id})
}
fn app_row<'a>(inventory: &'a Value, id: &str) -> TestResult<&'a Value> {
    inventory["apps"]
        .as_array()
        .and_then(|rows| rows.iter().find(|r| r["id"] == id))
        .ok_or_else(|| format!("target {id} absent from {inventory}").into())
}
fn now() -> TestResult<u64> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs())
}

pub(super) async fn exercise(
    state: &Arc<AuthState>,
    dir: &Path,
    app: &str,
    a: Actors<'_>,
) -> TestResult {
    let ok = StatusCode::OK;
    let denied = StatusCode::FORBIDDEN;
    let drift = |kind: &str, id: &str, user: &str, op: &str| {
        control(
            dir,
            "POST",
            "/drift",
            &json!({"kind":kind,"id":id,"user":user,"op":op}),
        )
    };
    drift("group", RIGHT, CAROL, "add")?;
    let scan = command(state, a.admin, "refresh", Value::Null, ok).await?;
    command(state,a.admin,"policy",json!({"op":"apply","catalog_version":scan["catalog_version"],"expected_version":0,"rules":[{"priority":1,"matcher":"all","label":"pilot","owners":["owner"],"requesters":["reviewer"]}]}),ok).await?;
    let discover = json!({"op":"discover","upstream_id":CAROL});
    let launch = json!({"op":"launch","kind":"app","id":app,"upstream_id":CAROL});
    let request = |expiry| json!({"op":"request","kind":"group","id":LEFT,"upstream_id":CAROL,"reason":"scheduled shift","expires_at":expiry});
    let decide = |v: &Value| json!({"op":"decide","kind":"group","id":LEFT,"upstream_id":CAROL,"approve":true,"expected_version":v,"reason":"rotation approved"});
    let req = command(state, a.carol, "portal", request(now()? + 3600), ok).await?;
    let rev = command(state, a.owner, "review", decide(&req["version"]), ok).await?;
    let children = |kind: &str, id: &str, refs: Vec<Value>, v: &Value| json!({"op":"set_children","kind":kind,"id":id,"children":refs,"expected_version":v});
    let graph = json!({"op":"hierarchy"});
    let read = command(state, a.admin, "policy", graph.clone(), ok).await?;
    let link = children(
        "app",
        app,
        vec![target("group", LEFT), target("group", RIGHT)],
        &read["version"],
    );
    command(state, a.other, "policy", link.clone(), denied).await?;
    command(state, a.admin, "policy", link.clone(), ok).await?;
    command(state, a.admin, "policy", link, StatusCode::CONFLICT).await?;
    let read = command(state, a.admin, "policy", graph.clone(), ok).await?;
    let cycle = children("group", LEFT, vec![target("app", app)], &read["version"]);
    command(state, a.admin, "policy", cycle, StatusCode::BAD_REQUEST).await?;
    let inv = command(state, a.carol, "portal", discover.clone(), ok).await?;
    let row = app_row(&inv, app)?;
    assert_eq!(
        row["basis_count"], 2,
        "one approved group membership plus one external group membership"
    );
    assert_eq!(row["local_entitled"], true);
    assert_eq!(row["provider_confirmed"], false);
    command(state, a.carol, "portal", launch.clone(), denied).await?;
    let roster = command(
        state,
        a.owner,
        "review",
        json!({"op":"members","kind":"app","id":app}),
        ok,
    )
    .await?;
    let nested = roster["members"]
        .as_array()
        .and_then(|rows| rows.iter().find(|r| r["upstream_id"] == CAROL))
        .ok_or("nested-only member missing")?;
    assert_eq!(nested["basis_count"], 2);
    assert_eq!(nested["provider_confirmed"], false);
    command(state,a.owner,"review",json!({"op":"remove","kind":"app","id":app,"upstream_id":CAROL,"reason":"cannot edit child via parent","expected_version":0}),denied).await?;
    // An upstream mirror appearing while the paths exist must not create a third independent root.
    drift("app", app, CAROL, "add")?;
    command(state, a.admin, "refresh", Value::Null, ok).await?;
    command(state, a.carol, "portal", launch.clone(), ok).await?;
    let read = command(state, a.admin, "policy", graph.clone(), ok).await?;
    command(
        state,
        a.admin,
        "policy",
        children("app", app, vec![target("group", LEFT)], &read["version"]),
        ok,
    )
    .await?;
    let inv = command(state, a.carol, "portal", discover.clone(), ok).await?;
    assert_eq!(app_row(&inv, app)?["basis_count"], 1);
    command(state, a.carol, "portal", launch.clone(), ok).await?;
    let withdraw = json!({"op":"withdraw","kind":"group","id":LEFT,"upstream_id":CAROL,"expected_version":rev["version"],"reason":"shift ended"});
    command(state, a.bob, "portal", withdraw.clone(), denied).await?;
    command(state, a.carol, "portal", withdraw, ok).await?;
    let inv = command(state, a.carol, "portal", discover.clone(), ok).await?;
    assert_eq!(app_row(&inv, app)?["provider_confirmed"], true);
    assert_eq!(app_row(&inv, app)?["local_entitled"], false);
    command(state, a.carol, "portal", launch.clone(), denied).await?;
    let expiry = now()? + 4;
    let req = command(state, a.carol, "portal", request(expiry), ok).await?;
    command(state, a.owner, "review", decide(&req["version"]), ok).await?;
    let certify = |version: &Value| json!({"op":"certify","kind":"group","id":LEFT,"upstream_id":CAROL,"reason":"review shift membership","expected_version":version});
    let certification = command(state, a.owner, "review", certify(&json!(0)), ok).await?;
    assert!(certification["certified_until"]
        .as_u64()
        .is_some_and(|t| t > expiry));
    command(state, a.carol, "portal", launch.clone(), ok).await?;
    tokio::time::sleep_until(
        tokio::time::Instant::now()
            + std::time::SystemTime::UNIX_EPOCH
                .checked_add(std::time::Duration::from_secs(expiry))
                .ok_or("deadline overflow")?
                .duration_since(std::time::SystemTime::now())
                .unwrap_or_default(),
    )
    .await;
    command(state, a.carol, "portal", launch, denied).await?;
    command(
        state,
        a.owner,
        "review",
        certify(&certification["version"]),
        StatusCode::CONFLICT,
    )
    .await?;
    let members = json!({"op":"members","kind":"app","id":app});
    command(state, a.other, "review", members.clone(), denied).await?;
    let roster = command(state, a.owner, "review", members, ok).await?;
    let bob = roster["members"]
        .as_array()
        .and_then(|rows| rows.iter().find(|r| r["upstream_id"] == BOB))
        .ok_or("missing imported member")?;
    let action = |op: &str, v: &Value| json!({"op":op,"kind":"app","id":app,"upstream_id":BOB,"reason":"quarterly review","expected_version":v});
    let receipt = command(
        state,
        a.owner,
        "review",
        action("certify", &bob["version"]),
        ok,
    )
    .await?;
    command(
        state,
        a.owner,
        "review",
        action("remove", &bob["version"]),
        StatusCode::CONFLICT,
    )
    .await?;
    command(
        state,
        a.owner,
        "review",
        action("remove", &receipt["version"]),
        ok,
    )
    .await?;
    command(
        state,
        a.bob,
        "portal",
        json!({"op":"launch","upstream_id":BOB,"kind":"app","id":app}),
        denied,
    )
    .await?;
    let after = control(dir, "GET", "/state", &Value::Null)?;
    for id in [BOB, CAROL] {
        assert!(after["app_direct"]
            .as_array()
            .is_some_and(|rows| rows.iter().any(|r| r[0] == app && r[1] == id)));
    }
    let journal = control(dir, "GET", "/journal", &Value::Null)?;
    assert!(journal
        .as_array()
        .ok_or("missing provider journal")?
        .iter()
        .all(|r| r["operation"] != "write"));
    Ok(())
}
