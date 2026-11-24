use super::*;

async fn single_use_node() -> TestResult<Arc<AuthState>> {
    let (mut state, _) = build().await?;
    let token = AllowedToken::from_plaintext("typed-node", vec!["node".into()], 4)?
        .single_use(true)
        .allowed_node_names(vec!["node-a".into()])
        .authorize(
            state.backend.clone(),
            state.audit.clone(),
            "typed-node-authorization",
            "fixture",
        )
        .await?;
    let validator = Arc::new(TokenValidator::new(vec![token], state.backend.clone()));
    Arc::get_mut(&mut state)
        .ok_or_else(|| std::io::Error::other("join fixture unexpectedly shared"))?
        .validator = validator;
    Ok(state)
}

#[tokio::test]
async fn invalid_join_binding_never_consumes_the_authorized_token() -> TestResult {
    let state = single_use_node().await?;
    let before = state
        .audit
        .search(Some("cert.issued".into()), 0)
        .await?
        .len();
    let invalid = [
        serde_json::json!({"token":"typed-node", "method":"unknown", "target":{"kind":"node","name":"node-a"}}),
        serde_json::json!({"token":"typed-node", "node_name":"node-a", "bot_name":"bot-b"}),
        serde_json::json!({"token":"typed-node", "target":{"kind":"node","name":"node-a"}, "bot_name":"bot-b"}),
        serde_json::json!({"token":"typed-node", "target":{"kind":"bot","name":"node-a"}}),
        serde_json::json!({"token":"typed-node", "target":{"kind":"node","name":"other-node"}}),
        serde_json::json!({"token":"typed-node", "method":"kubernetes", "target":{"kind":"node","name":"node-a"}}),
        serde_json::json!({"token":"typed-node", "target":{"kind":"node","name":"../node-a"}}),
    ];
    for (index, body) in invalid.into_iter().enumerate() {
        let (status, response) = send(
            &state,
            post_with_key("/auth/v1/join", &format!("invalid-join-{index}"), body)?,
        )
        .await?;
        assert!(
            status.is_client_error(),
            "invalid binding {index} returned {status}"
        );
        assert!(serde_json::from_slice::<JoinResp>(&response).is_err());
    }
    assert_eq!(
        state
            .audit
            .search(Some("cert.issued".into()), 0)
            .await?
            .len(),
        before
    );
    let valid = serde_json::json!({
        "token":"typed-node", "target":{"kind":"node","name":"node-a"}
    });
    let (status, response) = send(
        &state,
        post_with_key("/auth/v1/join", "authorized-node-join", valid.clone())?,
    )
    .await?;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&response)
    );
    let joined: JoinResp = serde_json::from_slice(&response)?;
    let identity = parse_cert_der(&pw_ca::pem_to_der(&joined.cert_pem)?)?;
    assert_eq!(identity.identity.username, "node-a");
    assert_eq!(identity.identity.roles, vec!["node"]);
    assert!(identity.renewable);
    let (status, response) =
        send(&state, post_with_key("/auth/v1/join", "second-use", valid)?).await?;
    assert!(status.is_client_error());
    assert!(serde_json::from_slice::<JoinResp>(&response).is_err());
    assert_eq!(
        state
            .audit
            .search(Some("cert.issued".into()), 0)
            .await?
            .len(),
        before + 1
    );
    Ok(())
}

#[tokio::test]
async fn duplicate_target_fields_cannot_select_an_identity() -> TestResult {
    let state = single_use_node().await?;
    let request = request()?
        .method("POST")
        .uri("/auth/v1/join")
        .header("content-type", "application/json")
        .body(axum::body::Body::from(
            r#"{"token":"typed-node","target":{"kind":"node","name":"node-a"},"target":{"kind":"bot","name":"bot-b"}}"#,
        ))?;
    let (status, response) = send(&state, request).await?;
    assert!(status.is_client_error());
    assert!(serde_json::from_slice::<JoinResp>(&response).is_err());
    let (status, _) = send(
        &state,
        post_with_key(
            "/auth/v1/join",
            "after-duplicate",
            serde_json::json!({
                "token":"typed-node", "target":{"kind":"node","name":"node-a"}
            }),
        )?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    Ok(())
}

#[tokio::test]
async fn deactivated_target_cannot_enroll_or_burn_its_join_grant() -> TestResult {
    let state = single_use_node().await?;
    let disabled = scim_req(
        "POST",
        "/scim/v2/Users",
        Some(serde_json::json!({"userName": "node-a", "active": false})),
    )?;
    assert_eq!(send(&state, disabled).await?.0, StatusCode::OK);
    let body = serde_json::json!({
        "token": "typed-node", "target": {"kind": "node", "name": "node-a"}
    });
    let denied = post_with_key("/auth/v1/join", "disabled-node-join", body.clone())?;
    assert_eq!(send(&state, denied).await?.0, StatusCode::FORBIDDEN);

    let enabled = scim_req(
        "POST",
        "/scim/v2/Users",
        Some(serde_json::json!({"userName": "node-a", "active": true})),
    )?;
    assert_eq!(send(&state, enabled).await?.0, StatusCode::OK);
    let rightful = post_with_key("/auth/v1/join", "reactivated-node-join", body)?;
    let (status, response) = send(&state, rightful).await?;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&response)
    );
    let joined: JoinResp = serde_json::from_slice(&response)?;
    assert_eq!(
        parse_cert_der(&pw_ca::pem_to_der(&joined.cert_pem)?)?
            .identity
            .username,
        "node-a"
    );
    Ok(())
}

#[tokio::test]
async fn reactivation_does_not_restore_old_join_outcome_authority() -> TestResult {
    let state = single_use_node().await?;
    let body = serde_json::json!({
        "token": "typed-node", "target": {"kind": "node", "name": "node-a"}
    });
    let operation = "pre-deactivation-join";
    let (status, response) = send(
        &state,
        post_with_key("/auth/v1/join", operation, body.clone())?,
    )
    .await?;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&response)
    );
    for active in [false, true] {
        let request = scim_req(
            "POST",
            "/scim/v2/Users",
            Some(serde_json::json!({"userName": "node-a", "active": active})),
        )?;
        assert_eq!(send(&state, request).await?.0, StatusCode::OK);
        let (status, _) = send(
            &state,
            post_with_key("/auth/v1/join/status", operation, body.clone())?,
        )
        .await?;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    Ok(())
}
