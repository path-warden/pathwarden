use super::*;
use std::sync::Arc;

const PUSH_TOKEN: &str = "okta09-current-token";
const PREVIOUS_TOKEN: &str = "okta09-previous-token";
const PUSH_USER: &str = "00u-okta09";

async fn push_only_fixture() -> TestResult<(
    Arc<AuthState>,
    Arc<CertAuthority>,
    std::net::SocketAddr,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<std::io::Result<()>>,
)> {
    // No reader, provider process, or external network is needed for inbound provisioning.
    let origin = "https://offline.example.test";
    let (mut state, ca) = build().await?;
    let cluster = state.cluster.clone();
    let s = Arc::get_mut(&mut state).ok_or("shared state")?;
    s.scim_credentials = crate::ScimCredentials::from_json(
        &serde_json::json!({
            "offline/workforce": {
                "token": PUSH_TOKEN,
                "previous_token": PREVIOUS_TOKEN,
                "cluster": cluster,
                "org_id": "org",
                "org_origin": origin,
                "workforce_app_id": "app-a",
                "immutable_id_attribute": "externalId"
            }
        })
        .to_string(),
    )?;
    let role = serde_json::from_value(json!({
        "name":"curator",
        "allow":[{"resources":["okta_integration"],"actions":["okta_publish","okta_reactivate"],"labels":{"tenant":"offline","integration":"workforce"}}]
    }))?;
    pw_adminops::roles::put(
        &state.roles,
        &state.audit,
        "fixture",
        role,
        "okta09-role",
        vec![],
    )
    .await?;
    let admin = verified_cert(&ca, "okta09-admin", vec!["curator".into()], false, None).await?;
    let registration = json!({
        "org_id":"org", "org_origin":origin, "workforce_app_id":"app-a"
    });
    let (status, body) = operator_call(&state, &admin, "POST", "", registration).await?;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let (status, body) = operator_call(
        &state,
        &admin,
        "PUT",
        "/workforce",
        json!({"expected_revision":1,"pull":false}),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    publish_for_fixture(&state).await?;
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let app = workforce_scim_router(state.clone());
    let (tx, rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = rx.await;
            })
            .await
    });
    Ok((state, ca, addr, tx, server))
}

#[tokio::test]
async fn okta09_scim_profile_push_only_rotation_and_errors() -> TestResult {
    let (state, ca, addr, shutdown, server) = push_only_fixture().await?;
    sdk::check(addr, PUSH_TOKEN).await?;
    let client = reqwest::Client::builder().no_proxy().build()?;
    let base = format!("http://{addr}/scim/v2/okta/offline/workforce");
    let user = json!({"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"externalId":PUSH_USER,"userName":"okta09@example.test","active":true});
    assert_eq!(
        client
            .post(format!("{base}/Users"))
            .bearer_auth(PREVIOUS_TOKEN)
            .json(&user)
            .send()
            .await?
            .status(),
        StatusCode::CREATED
    );
    // Authorization must run before JSON extraction, even on a malformed write.
    let rejected = client
        .post(format!("{base}/Users"))
        .bearer_auth("wrong-tenant-token")
        .header("content-type", "application/scim+json")
        .body("{")
        .send()
        .await?;
    assert_eq!(rejected.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(rejected.headers()["www-authenticate"], "Bearer");
    assert_eq!(rejected.json::<Value>().await?["status"], "401");
    assert_eq!(
        client
            .post(format!("http://{addr}/scim/v2/okta/other/workforce/Users"))
            .bearer_auth(PUSH_TOKEN)
            .json(&user)
            .send()
            .await?
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let created = client
        .post(format!("{base}/Users"))
        .bearer_auth(PUSH_TOKEN)
        .json(&json!({"externalId":"00u-malformed","userName":"bad","active":true}))
        .send()
        .await?;
    assert_eq!(created.status(), StatusCode::CREATED);
    let id = created.json::<Value>().await?["id"]
        .as_str()
        .ok_or("missing id")?
        .to_owned();
    let malformed = client
        .patch(format!("{base}/Users/{id}"))
        .bearer_auth(PUSH_TOKEN)
        .json(&json!({"Operations":[]}))
        .send()
        .await?;
    assert_eq!(malformed.status(), StatusCode::BAD_REQUEST);
    assert_eq!(malformed.headers()["content-type"], "application/scim+json");
    assert_eq!(malformed.json::<Value>().await?["status"], "400");
    let invalid = client
        .patch(format!("{base}/Users/{id}"))
        .bearer_auth(PUSH_TOKEN)
        .json(
            &json!({"Operations":[{"op":"replace","value":{"active":false,"externalId":"other"}}]}),
        )
        .send()
        .await?;
    assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
    let unchanged = client
        .get(format!("{base}/Users/{id}"))
        .bearer_auth(PUSH_TOKEN)
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    assert_eq!(unchanged["active"], true);
    assert_eq!(unchanged["externalId"], "00u-malformed");
    let paged = client
        .get(format!("{base}/Users"))
        .bearer_auth(PUSH_TOKEN)
        .query(&[("startIndex", "0"), ("count", "1")])
        .send()
        .await?;
    assert_eq!(paged.status(), StatusCode::OK);
    let page = paged.json::<Value>().await?;
    assert_eq!(page["startIndex"], 1);
    assert_eq!(page["itemsPerPage"], 1);
    assert_eq!(page["Resources"].as_array().map(Vec::len), Some(1));
    let renamed = client
        .put(format!("{base}/Users/{id}"))
        .bearer_auth(PUSH_TOKEN)
        .json(&json!({"externalId":"00u-malformed","userName":"stable-rename@example.test"}))
        .send()
        .await?;
    assert_eq!(renamed.status(), StatusCode::OK);
    let renamed_json = renamed.json::<Value>().await?;
    assert_eq!(renamed_json["id"], id);
    let ca_subject = SubjectStore::new(state.backend.clone(), state.audit.clone())?
        .get(&state.cluster, "offline", "workforce", "00u-malformed")
        .await?
        .ok_or("subject")?
        .subject;
    let cert = verified_cert(&ca, &ca_subject, vec!["viewer".into()], false, None).await?;
    assert_eq!(issue(&state, &cert).await?, StatusCode::OK);
    let inactive = client
        .patch(format!("{base}/Users/{id}"))
        .bearer_auth(PUSH_TOKEN)
        .json(&json!({"Operations":[{"op":"replace","path":"active","value":false}]}))
        .send()
        .await?;
    assert_eq!(inactive.status(), StatusCode::OK);
    assert_eq!(issue(&state, &cert).await?, StatusCode::FORBIDDEN);
    let aliases = client
        .patch(format!("{base}/Users/{id}"))
        .bearer_auth(PUSH_TOKEN)
        .json(
            &json!({"Operations":[{"op":"replace","path":"userName","value":"inactive-renamed"}]}),
        )
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    assert_eq!(aliases["userName"], "inactive-renamed");
    assert_eq!(aliases["active"], false);
    let ordinary_active = client
        .patch(format!("{base}/Users/{id}"))
        .bearer_auth(PUSH_TOKEN)
        .json(&json!({"Operations":[{"op":"replace","path":"active","value":true}]}))
        .send()
        .await?;
    assert_eq!(ordinary_active.status(), StatusCode::FORBIDDEN);
    assert_eq!(issue(&state, &cert).await?, StatusCode::FORBIDDEN);
    let (integration, _) = okta::accepted_snapshot(
        &state.backend,
        &state.audit,
        &state.cluster,
        "offline",
        "workforce",
    )
    .await?
    .ok_or("integration")?;
    let operator = verified_cert(&ca, "recovery", vec!["curator".into()], false, None).await?;
    let (status, detail) = operator_call(&state, &operator, "POST", "/reactivate",
        json!({"expected_revision":integration.revision, "upstream_id":"00u-malformed", "denial_generation":1})).await?;
    assert_eq!(
        status,
        StatusCode::NO_CONTENT,
        "{}",
        String::from_utf8_lossy(&detail)
    );
    assert_eq!(issue(&state, &cert).await?, StatusCode::FORBIDDEN);
    let recovered = client
        .get(format!("{base}/Users/{id}"))
        .bearer_auth(PUSH_TOKEN)
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    assert_eq!(recovered["id"], id);
    assert_eq!(recovered["active"], true);
    assert_eq!(recovered["userName"], "inactive-renamed");
    drop(client);
    shutdown.send(()).map_err(|_| "SCIM server stopped")?;
    server.await??;
    let state_mut = Arc::try_unwrap(state).map_err(|_| "server retained state")?;
    let mut state = state_mut;
    let cluster = state.cluster.clone();
    state.scim_credentials = crate::ScimCredentials::from_json(
        &serde_json::json!({
            "offline/workforce": {
                "token": PUSH_TOKEN,
                "cluster": cluster,
                "org_id": integration.org_id,
                "org_origin": integration.org_origin,
                "workforce_app_id": integration.workforce_app_id,
                "immutable_id_attribute": "externalId"
            }
        })
        .to_string(),
    )?;
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let app = workforce_scim_router(Arc::new(state));
    let restart = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let restarted = reqwest::Client::builder().no_proxy().build()?;
    assert_eq!(
        restarted
            .get(format!(
                "http://{addr}/scim/v2/okta/offline/workforce/Users"
            ))
            .bearer_auth(PREVIOUS_TOKEN)
            .send()
            .await?
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        restarted
            .get(format!(
                "http://{addr}/scim/v2/okta/offline/workforce/Users"
            ))
            .bearer_auth(PUSH_TOKEN)
            .send()
            .await?
            .status(),
        StatusCode::OK
    );
    restart.abort();
    let _ = restart.await;
    Ok(())
}
