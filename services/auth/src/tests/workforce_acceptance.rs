//! Offline workforce acceptance against the SCIM service, HTTPS reader and certificate issuer.
#[path = "../../../../test/okta/rust_fixture.rs"]
mod fixture;
mod governance;
pub(super) mod sdk;
mod scim_profile;
mod transport;
mod writes;
use super::*;
use fixture::{control, directory};
use pw_adminops::okta::{self, identity::SubjectStore};
use pw_audit::{AuditEvent, AuditIntent};
use pw_backend::{Batch, Condition, Item, Mutation};
use serde_json::{json, Value};
use std::path::Path;

const USERS: &str = "/scim/v2/okta/offline/workforce/Users";
const OP: &str = "/auth/v1/okta/offline/workforce";
const BOB: &str = "00u-bob";
const TOKEN: &str = "a03-synthetic-scim-credential";

fn provider_status(dir: &Path, status: &str) -> TestResult {
    control(dir, "POST", "/user", &json!({"id":BOB,"status":status}))?;
    Ok(())
}

async fn wait_provider_gate(dir: &Path) -> TestResult {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        if control(dir, "GET", "/state", &Value::Null)?["status_captured"] == true {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    Err("provider never captured the active status".into())
}

async fn operator_call(
    state: &Arc<AuthState>,
    actor: &pw_identity::TransportContext,
    method: &str,
    suffix: &str,
    body: Value,
) -> TestResult<(StatusCode, Vec<u8>)> {
    send(
        state,
        request()?
            .method(method)
            .uri(format!("{OP}{suffix}"))
            .extension(actor.clone())
            .header("content-type", "application/json")
            .header("idempotency-key", pw_adminops::random_token()?)
            .body(axum::body::Body::from(serde_json::to_vec(&body)?))?,
    )
    .await
}

async fn issue(
    state: &Arc<AuthState>,
    transport: &pw_identity::TransportContext,
) -> TestResult<StatusCode> {
    let mut request = post("/auth/v1/issue/tls", json!({"ttl_secs":300}))?;
    request.extensions_mut().insert(transport.clone());
    Ok(send(state, request).await?.0)
}

#[tokio::test]
async fn workforce_missed_push_reconciles_at_certificate_issuer() -> TestResult {
    workforce_missed_push_reconciles_at_certificate_issuer_impl(false).await
}

#[tokio::test]
async fn a04_scan_faults_and_restart() -> TestResult {
    workforce_missed_push_reconciles_at_certificate_issuer_impl(true).await
}

async fn workforce_missed_push_reconciles_at_certificate_issuer_impl(a04: bool) -> TestResult {
    let dir = tempfile::tempdir()?;
    let (_directory, meta) = directory(dir.path())?;
    let (mut state, ca) = build().await?;
    let cluster = state.cluster.clone();
    let s = Arc::get_mut(&mut state).ok_or("fixture unexpectedly shared")?;
    s.scim_credentials = crate::ScimCredentials::from_json(&json!({"offline/workforce":{
        "token":TOKEN,"cluster":cluster,"org_id":"org","org_origin":meta["origin"],"workforce_app_id":meta["app"],"immutable_id_attribute":"externalId"
    }}).to_string())?;
    s.workforce_readers = crate::workforce::Readers::from_json(&serde_json::to_vec(&json!([{
        "cluster":cluster,"tenant":"offline","integration":"workforce","org_id":"org","org_origin":meta["origin"],"workforce_app_id":meta["app"],
        "client_id":"reader","private_key_pem":meta["key"],"public_jwk":meta["jwk"],"ca_cert_pem":meta["ca"]
    }]))?)?;
    let role = serde_json::from_value(
        json!({"name":"workforce-admin","allow":[{"resources":["okta_integration"],
        "actions":["okta_publish","okta_scan","okta_reactivate"],"labels":{"tenant":"offline","integration":"workforce"}}]}),
    )?;
    pw_adminops::roles::put(
        &state.roles,
        &state.audit,
        "fixture",
        role,
        "workforce-role",
        vec![],
    )
    .await?;
    let operator =
        verified_cert(&ca, "operator", vec!["workforce-admin".into()], false, None).await?;
    let (status, _) = operator_call(
        &state,
        &operator,
        "POST",
        "",
        json!({"org_id":"org","org_origin":meta["origin"],"workforce_app_id":meta["app"]}),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = operator_call(
        &state,
        &operator,
        "PUT",
        "/workforce",
        json!({"expected_revision":1,"pull":false}),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);

    publish_for_fixture(&state).await?;

    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let base = format!("http://{}{USERS}", listener.local_addr()?);
    let app = workforce_scim_router(state.clone());
    let server = tokio::spawn(async move { axum::serve(listener, app).await });
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()?;
    let bob = json!({"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"externalId":BOB,"userName":"bob@example.test","active":true});
    assert_eq!(
        client
            .get(&base)
            .bearer_auth(SCIM_TEST_TOKEN)
            .send()
            .await?
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let create = client
        .post(&base)
        .bearer_auth(TOKEN)
        .json(&bob)
        .send()
        .await?;
    assert_eq!(create.status(), StatusCode::CREATED);
    let created = create.json::<Value>().await?;
    let id = created["id"].as_str().ok_or("no SCIM id")?;
    assert_ne!(id, BOB);
    let repeated = client
        .post(&base)
        .bearer_auth(TOKEN)
        .json(&bob)
        .send()
        .await?
        .status();
    assert_eq!(repeated, StatusCode::CONFLICT);
    let store = SubjectStore::new(state.backend.clone(), state.audit.clone())?;
    let principal = store
        .get(&cluster, "offline", "workforce", BOB)
        .await?
        .ok_or("missing provisioned subject")?
        .subject;
    let old = verified_cert(&ca, &principal, vec!["viewer".into()], false, None).await?;
    let mut renamed = bob.clone();
    renamed["userName"] = json!("renamed@example.test");
    let result = client
        .put(format!("{base}/{id}"))
        .bearer_auth(TOKEN)
        .json(&renamed)
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    assert_eq!(result["id"], id);
    let list = client
        .get(&base)
        .bearer_auth(TOKEN)
        .query(&[("filter", "userName eq \"renamed@example.test\"")])
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    assert_eq!(list["totalResults"], 1);
    assert_eq!(list["Resources"][0]["id"], id);
    assert_eq!(issue(&state, &old).await?, StatusCode::OK);
    let inactive = json!({"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
        "Operations":[{"op":"replace","path":"active","value":false}]});
    for _ in 0..2 {
        let push = client
            .patch(format!("{base}/{id}"))
            .bearer_auth(TOKEN)
            .json(&inactive)
            .send()
            .await?;
        assert_eq!(push.status(), StatusCode::OK, "{}", push.text().await?);
        assert_eq!(issue(&state, &old).await?, StatusCode::FORBIDDEN);
    }
    let (status, body) = operator_call(
        &state,
        &operator,
        "POST",
        "/reactivate",
        json!({
            "expected_revision":3,"upstream_id":BOB,"denial_generation":1
        }),
    )
    .await?;
    assert_eq!(
        status,
        StatusCode::NO_CONTENT,
        "{}",
        String::from_utf8_lossy(&body)
    );
    assert_eq!(issue(&state, &old).await?, StatusCode::FORBIDDEN);
    let old = verified_cert(&ca, &principal, vec!["viewer".into()], false, None).await?;

    let (status, body) = operator_call(
        &state,
        &operator,
        "PUT",
        "/workforce",
        json!({"expected_revision":3,"pull":true}),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let rev = serde_json::from_slice::<okta::Projection>(&body)?.revision;
    let scan = json!({"expected_revision":rev});
    // Alice is assigned via a group. Drop her create delivery entirely.
    let alice = || {
        client
            .get(&base)
            .bearer_auth(TOKEN)
            .query(&[("filter", "externalId eq \"00u-alice\"")])
            .send()
    };
    assert_eq!(
        alice().await?.error_for_status()?.json::<Value>().await?["totalResults"],
        0
    );
    if a04 {
        let pull = || operator_call(&state, &operator, "POST", "/scan", scan.clone());
        let version = |(code, body): (StatusCode, Vec<u8>)| -> TestResult<u64> {
            assert_eq!(code, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
            Ok(serde_json::from_slice::<Value>(&body)?["inventory_version"]
                .as_u64()
                .ok_or("missing version")?)
        };
        assert_eq!(version(pull().await?)?, 1);
        provider_status(dir.path(), "SUSPENDED")?;
        control(
            dir.path(),
            "POST",
            "/faults",
            &json!({"single_row_pages":true,"partial_page":1}),
        )?;
        assert_eq!(pull().await?.0, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(issue(&state, &old).await?, StatusCode::OK);
        let snapshot = || control(dir.path(), "GET", "/state", &Value::Null);
        let partial = snapshot()?;
        let ns = |value: &Value| value.as_u64().ok_or("missing fixture clock sample");
        assert!(ns(&partial["read_ns"][BOB])? < ns(&partial["changed_ns"][BOB])?);
        let journal = control(dir.path(), "GET", "/journal", &Value::Null)?;
        assert!(journal
            .as_array()
            .ok_or("invalid journal")?
            .windows(2)
            .any(|pages| pages[0]["detail"]["count"] == 1
                && pages[0]["detail"]["after"] == 0
                && pages[1]["status"] == 503));
        control(
            dir.path(),
            "POST",
            "/faults",
            &json!({"single_row_pages":true}),
        )?;
        assert_eq!(
            version(pull().await?)?,
            2,
            "failed final page must not publish a version"
        );
        assert_eq!(issue(&state, &old).await?, StatusCode::FORBIDDEN);
        let times = snapshot()?;
        let change = ns(&times["changed_ns"][BOB])?;
        let read = ns(&times["read_ns"][BOB])?;
        let denial = ns(&times["clock_ns"])?;
        eprintln!("A04 upstream_change_to_status_read_us={} status_read_to_observed_issuer_denial_upper_bound_us={}",(read-change)/1000,(denial-read)/1000);

        provider_status(dir.path(), "ACTIVE")?;
        assert_eq!(
            operator_call(
                &state,
                &operator,
                "POST",
                "/reactivate",
                json!({"expected_revision":rev,"upstream_id":BOB,"denial_generation":2})
            )
            .await?
            .0,
            StatusCode::NO_CONTENT
        );
        let fresh = verified_cert(&ca, &principal, vec!["viewer".into()], false, None).await?;
        assert_eq!(issue(&state, &fresh).await?, StatusCode::OK);
        let arm = || control(dir.path(), "POST", "/hold-status", &json!({"id":BOB}));
        let release = || control(dir.path(), "POST", "/hold-status", &json!({}));
        arm()?;
        let push = async {
            wait_provider_gate(dir.path()).await?;
            let response = client
                .patch(format!("{base}/{id}"))
                .bearer_auth(TOKEN)
                .json(&inactive)
                .send()
                .await?;
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(issue(&state, &fresh).await?, StatusCode::FORBIDDEN);
            release()?;
            TestResult::Ok(())
        };
        let (stale, pushed) = tokio::join!(pull(), push);
        pushed?;
        assert_eq!(version(stale?)?, 3);
        assert_eq!(
            issue(&state, &fresh).await?,
            StatusCode::FORBIDDEN,
            "older active pull reopened a restrictive push"
        );
        arm()?;
        let successor = async {
            wait_provider_gate(dir.path()).await?;
            assert_eq!(version(pull().await?)?, 4);
            release()?;
            TestResult::Ok(())
        };
        let (stale, newer) = tokio::join!(pull(), successor);
        newer?;
        assert!(!stale?.0.is_success(), "superseded scan reported success");
        assert_eq!(version(pull().await?)?, 5);
        assert_eq!(issue(&state, &fresh).await?, StatusCode::FORBIDDEN);
        server.abort();
        return Ok(());
    }
    provider_status(dir.path(), "SUSPENDED")?; // Deliberately no SCIM call.
    assert_eq!(issue(&state, &old).await?, StatusCode::OK);
    let (status, body) = operator_call(&state, &operator, "POST", "/scan", scan.clone()).await?;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?["inventory_version"],
        1
    );
    let recovered = alice().await?.error_for_status()?.json::<Value>().await?;
    assert_eq!(recovered["Resources"][0]["externalId"], "00u-alice");
    assert_eq!(recovered["Resources"][0]["active"], true);
    assert_eq!(issue(&state, &old).await?, StatusCode::FORBIDDEN);
    let denied = client
        .get(format!("{base}/{id}"))
        .bearer_auth(TOKEN)
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    assert_eq!(denied["active"], false);
    assert_eq!(denied["userName"], "renamed@example.test");
    let recovery = json!({"expected_revision":rev,"upstream_id":BOB,"denial_generation":2});
    assert_eq!(
        operator_call(&state, &operator, "POST", "/reactivate", recovery.clone())
            .await?
            .0,
        StatusCode::FORBIDDEN
    );
    provider_status(dir.path(), "ACTIVE")?;
    assert_eq!(
        operator_call(&state, &operator, "POST", "/scan", scan)
            .await?
            .0,
        StatusCode::OK
    );
    assert_eq!(issue(&state, &old).await?, StatusCode::FORBIDDEN);
    let (status, body) = operator_call(&state, &operator, "POST", "/reactivate", recovery).await?;
    assert_eq!(
        status,
        StatusCode::NO_CONTENT,
        "{}",
        String::from_utf8_lossy(&body)
    );
    assert_eq!(issue(&state, &old).await?, StatusCode::FORBIDDEN);
    let fresh = verified_cert(&ca, &principal, vec!["viewer".into()], false, None).await?;
    assert_eq!(issue(&state, &fresh).await?, StatusCode::OK);
    sdk::check(addr, TOKEN).await?;
    server.abort();
    Ok(())
}

#[tokio::test]
async fn okta08_scheduled_scan_interrupts_and_resumes_without_replay() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (_provider, meta) = directory(dir.path())?;
    let (mut state, ca) = build().await?;
    let cluster = state.cluster.clone();
    let s = Arc::get_mut(&mut state).ok_or("fixture unexpectedly shared")?;
    s.scim_credentials = crate::ScimCredentials::from_json(&json!({"offline/workforce":{
        "token":TOKEN,"cluster":cluster,"org_id":"org","org_origin":meta["origin"],
        "workforce_app_id":meta["app"],"immutable_id_attribute":"externalId"
    }}).to_string())?;
    s.workforce_readers = crate::workforce::Readers::from_json(&serde_json::to_vec(&json!([{
        "cluster":cluster,"tenant":"offline","integration":"workforce","org_id":"org",
        "org_origin":meta["origin"],"workforce_app_id":meta["app"],"client_id":"reader",
        "private_key_pem":meta["key"],"public_jwk":meta["jwk"],"ca_cert_pem":meta["ca"],
        "interval_secs":1,"stale_after_secs":900
    }]))?)?;
    let role = serde_json::from_value(json!({"name":"workforce-admin","allow":[{"resources":["okta_integration"],
        "actions":["okta_publish","okta_scan","okta_reactivate"],"labels":{"tenant":"offline","integration":"workforce"}}]}))?;
    pw_adminops::roles::put(&state.roles, &state.audit, "fixture", role, "okta08-role", vec![]).await?;
    let operator = verified_cert(&ca, "okta08-operator", vec!["workforce-admin".into()], false, None).await?;
    assert_eq!(operator_call(&state, &operator, "POST", "", json!({
        "org_id":"org","org_origin":meta["origin"],"workforce_app_id":meta["app"]
    })).await?.0, StatusCode::OK);
    assert_eq!(operator_call(&state, &operator, "PUT", "/workforce",
        json!({"expected_revision":1,"pull":true})).await?.0, StatusCode::OK);
    publish_for_fixture(&state).await?;
    let (integration, _) = okta::accepted_snapshot(
        &state.backend, &state.audit, &cluster, "offline", "workforce"
    ).await?.ok_or("published integration missing")?;
    let status = || async {
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(
            okta::scan::schedule_status(&state.backend, &state.audit, &integration).await?
        )
    };
    let shutdown = tokio_util::sync::CancellationToken::new();
    let worker = tokio::spawn(crate::workforce::run_scheduled(state.clone(), shutdown.clone()));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while status().await?.last_success_at.is_none() {
        if tokio::time::Instant::now() >= deadline { return Err("initial scheduled scan did not complete".into()); }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let subjects = SubjectStore::new(state.backend.clone(), state.audit.clone())?;
    let bob = subjects.get(&cluster, "offline", "workforce", BOB).await?.ok_or("Bob missing")?.subject;
    let old = verified_cert(&ca, &bob, vec!["viewer".into()], false, None).await?;
    assert_eq!(issue(&state, &old).await?, StatusCode::OK);
    provider_status(dir.path(), "SUSPENDED")?;
    control(dir.path(), "POST", "/faults", &json!({"single_row_pages":true,"partial_page":1}))?;
    let journal_before = control(dir.path(), "GET", "/journal", &Value::Null)?;
    let before_len = journal_before.as_array().ok_or("provider journal")?.len();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let current = status().await?;
        let journal = control(dir.path(), "GET", "/journal", &Value::Null)?;
        let failed_page = journal.as_array().is_some_and(|entries| entries.iter().any(|entry| entry["status"] == 503));
        if current.pending && current.pages_staged == 1 && current.failed_attempts > 0 && failed_page { break; }
        if tokio::time::Instant::now() >= deadline { return Err("scheduled interruption was not staged".into()); }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(issue(&state, &old).await?, StatusCode::OK, "partial scan published");
    shutdown.cancel();
    worker.await??;
    let interrupted = control(dir.path(), "GET", "/journal", &Value::Null)?;
    let interrupted_len = interrupted.as_array().ok_or("provider journal")?.len();
    let mut failures = status().await?.failed_attempts;
    let last_good = status().await?.last_success_at;
    control(dir.path(), "POST", "/faults", &json!({"single_row_pages":true,"rate_limit_reads":20}))?;
    let resumed = tokio_util::sync::CancellationToken::new();
    let restarted = tokio::spawn(crate::workforce::run_scheduled(state.clone(), resumed.clone()));
    let replica = tokio::spawn(crate::workforce::run_scheduled(state.clone(), resumed.clone()));
    for fault in [json!({"single_row_pages":true,"deny_users":true}), json!({"single_row_pages":true})] {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        loop {
            let s = status().await?;
            if s.failed_attempts > failures {
                assert_eq!(s.last_success_at,last_good);
                assert_eq!(s.pages_staged,1);
                assert!(s.retry_not_before.is_some());
                assert_eq!(issue(&state, &old).await?,StatusCode::OK);
                failures = s.failed_attempts;
                break;
            }
            if tokio::time::Instant::now() >= deadline { return Err("provider fault lost its durable retry".into()); }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        control(dir.path(),"POST","/faults",&fault)?;
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while status().await?.pending {
        if tokio::time::Instant::now() >= deadline { return Err("resumed scan did not complete".into()); }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(control(dir.path(), "GET", "/journal", &Value::Null)?
        .as_array().ok_or("provider journal")?
        .iter().all(|entry| entry["operation"] != "write"),
        "scheduled reader performed a provider write");
    assert_eq!(issue(&state, &old).await?, StatusCode::FORBIDDEN);
    let journal = control(dir.path(), "GET", "/journal", &Value::Null)?;
    let entries = journal.as_array().ok_or("provider journal")?;
    assert!(entries[before_len..interrupted_len].iter().any(|entry| entry["status"] == 503));
    assert!(entries[interrupted_len..].iter().any(|entry| entry["status"] == 429));
    assert!(!entries[interrupted_len..].iter().any(|entry| entry["status"] == 200 && entry["detail"]["after"] == 0),
        "resumed scan replayed page one");
    resumed.cancel();
    restarted.await??;
    replica.await??;
    Ok(())
}

// Governance and workforce acceptance both start after the A01 connector cutover.
async fn publish_for_fixture(state: &AuthState) -> TestResult {
    let (mut enrollment, check) = okta::accepted_snapshot(
        &state.backend,
        &state.audit,
        &state.cluster,
        "offline",
        "workforce",
    )
    .await?
    .ok_or("armed enrollment missing")?;
    let Condition::Revision { ref key, .. } = check else {
        return Err("missing enrollment revision".into());
    };
    enrollment.enabled = true;
    enrollment.revision += 1;
    enrollment.active_revision = Some(enrollment.revision);
    let operation = format!("fixture-published-{}", enrollment.revision);
    let event =
        AuditEvent::new("okta.integration.published").for_operation(&operation, "commit");
    let stored = json!({"integration":enrollment,"release":event.release_ref()});
    let connector_key = format!("{}workforce", pw_sso::registry::SSO_CONNECTOR_PREFIX);
    let connector = json!({"resource":{"schema_version":1,"name":"workforce","revision":enrollment.revision,
        "kind":"oidc","issuer":enrollment.org_origin,"client_id":"fixture","client_secret":"env:FIXTURE",
        "redirect_uri":"https://console.example.test/callback",
        "mappings":[{"claim":"groups","value":"fixture-viewers","roles":["viewer"]}]},
        "managed_owner":key,"release_ref":event.release_ref()});
    let writes = vec![Mutation::Put(Item::new(key, serde_json::to_vec(&stored)?)),
        Mutation::Put(Item::new(&connector_key, serde_json::to_vec(&connector)?))];
    let checks = vec![check, Condition::Absent { key: connector_key }];
    state
        .audit
        .commit(
            AuditIntent::new(event, checks.clone(), None),
            Batch {
                operation_id: format!("{operation}:state"),
                writes,
                checks,
            },
        )
        .await?;
    Ok(())
}
