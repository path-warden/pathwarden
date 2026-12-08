//! P18 generic SCIM acceptance against an ephemeral production router.

use pw_adminops::workforce::Store;
use pw_test_support::TestResult;
use reqwest::StatusCode;
use std::sync::Arc;
use std::time::Duration;

#[tokio::test]
async fn generic_scim_sdk_lifecycle() -> TestResult {
    let (mut state, _ca) = super::build().await?;
    let registration = serde_json::json!([{
        "tenant":"p18-tenant",
        "integration":"generic",
        "connector":"generic-fixture",
        "issuer":"https://saml.fixture.test/metadata",
        "client_id":"p18-client",
        "client_secret":"p18-secret",
        "scopes":["scim.read","scim.write"],
        "lists":[{"id":"operators","title":"Operators","roles":["viewer"]}]
    }]);
    let mut registration = registration;
    let mut other = registration[0].clone();
    other["tenant"] = "isolated".into();
    other["connector"] = "other-source".into();
    registration
        .as_array_mut()
        .ok_or("fixture enrollment")?
        .push(other);
    let scope = pw_adminops::workforce::Scope {
        cluster: state.cluster.clone(),
        tenant: "p18-tenant".into(),
        integration: "generic".into(),
    };
    let registry = crate::generic_scim::Registrations::parse(
        &serde_json::to_vec(&registration)?,
        &state.cluster,
    )?;
    let store = Store::new(state.backend.clone(), state.audit.clone());
    registry.enroll(&store).await?;
    Arc::get_mut(&mut state)
        .ok_or("fixture state unexpectedly shared")?
        .generic_workforce = registry;

    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let aliases = pw_webuser::WebUserStore::new(state.backend.clone(), 4, state.audit.clone())?;
    let backend = state.backend.clone();
    let app = crate::generic_scim::router(state);
    let server = tokio::spawn(async move { axum::serve(listener, app).await });
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()?;
    let prefix = format!("http://{addr}/workforce/p18-tenant/generic/scim/v2/");
    let token_url = format!("http://{addr}/workforce/p18-tenant/generic/oauth/token");
    let token = client
        .post(&token_url)
        .basic_auth("p18-client", Some("p18-secret"))
        .form(&[("grant_type", "client_credentials")])
        .send()
        .await?;
    assert_eq!(token.status(), StatusCode::OK);
    let token = token.json::<serde_json::Value>().await?["access_token"]
        .as_str()
        .ok_or("token response omitted access_token")?
        .to_owned();

    super::workforce_acceptance::sdk::check_with_base(addr, &token, Some(&prefix)).await?;
    use serde_json::{json, Value};
    let read = client
        .post(&token_url)
        .basic_auth("p18-client", Some("p18-secret"))
        .form(&[("grant_type", "client_credentials"), ("scope", "scim.read")])
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    let readonly = read["access_token"].as_str().ok_or("missing read token")?;
    let users = format!("{prefix}Users");
    assert_eq!(
        client
            .post(&users)
            .bearer_auth(readonly)
            .json(&json!({}))
            .send()
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );
    let other_users = users.replace("/p18-tenant/", "/isolated/");
    assert_eq!(
        client
            .get(other_users)
            .bearer_auth(&token)
            .send()
            .await?
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let created = client
        .post(&users)
        .bearer_auth(&token)
        .json(&json!({"externalId":"immutable","userName":"label"}))
        .send()
        .await?
        .error_for_status()?;
    let tag = created
        .headers()
        .get("etag")
        .ok_or("no entity tag")?
        .clone();
    let body = created.json::<Value>().await?;
    let id = body["id"].as_str().ok_or("missing id")?;
    let url = format!("{users}/{id}");
    let rename = |name| {
        client
            .patch(&url)
            .bearer_auth(&token)
            .header("if-match", &tag)
            .json(&json!({"Operations":[{"op":"replace","path":"userName","value":name}]}))
            .send()
    };
    let (one, two) = tokio::try_join!(rename("a"), rename("b"))?;
    let mut statuses = [one.status().as_u16(), two.status().as_u16()];
    statuses.sort_unstable();
    assert_eq!(statuses, [200, 412]);
    let fresh = client
        .get(&url)
        .bearer_auth(readonly)
        .send()
        .await?
        .error_for_status()?;
    client
        .patch(&url)
        .bearer_auth(&token)
        .header(
            "if-match",
            fresh.headers().get("etag").ok_or("missing current tag")?,
        )
        .json(&json!({"Operations":[{"op":"replace","path":"userName","value":"after-retry"}]}))
        .send()
        .await?
        .error_for_status()?;
    let groups = format!("{prefix}Groups");
    let group = |title| {
        client
            .post(&groups)
            .bearer_auth(&token)
            .json(&json!({"displayName":title,"members":[{"value":id}]}))
            .send()
    };
    group("Operators").await?.error_for_status()?;
    let admit = || {
        store.admit(
            &scope.cluster,
            "generic-fixture",
            "https://saml.fixture.test/metadata",
            "saml",
            Some("immutable"),
            "after-retry",
        )
    };
    assert!(admit().await?.grant.is_some());
    // Equal labels do not transfer an existing principal. Approval identifies the
    // upstream user, alias revision and exact temporary principal.
    let (prior, _) = aliases
        .bind_federated(
            "generic-fixture",
            "https://saml.fixture.test/metadata",
            None,
            "after-retry",
            &[],
        )
        .await?;
    assert!(admit().await.is_err());
    let alias = aliases.federated_alias("after-retry").await?;
    let mut approval = pw_adminops::workforce::Adoption {
        expected_revision: store.snapshot(&scope).await?.revision,
        user_id: id.into(),
        alias: alias.alias,
        alias_revision: "wrong-generation".into(),
        prior_principal: prior.clone(),
    };
    assert!(store
        .adopt(&scope, &approval, "owner", vec![])
        .await
        .is_err());
    approval.alias_revision = alias.revision.ok_or("missing alias revision")?;
    let legacy = [pw_backend::Condition::Absent {
        key: pw_locks::revocation::subject_key(&prior),
    }];
    backend.watermark(&legacy).await?;
    store.adopt(&scope, &approval, "owner", vec![]).await?;
    assert_eq!(
        admit()
            .await?
            .grant
            .ok_or("expected adopted grant")?
            .username,
        prior
    );
    assert!(backend.watermark(&legacy).await.is_err());
    group(" operators ").await?.error_for_status()?;
    assert!(admit().await.is_err());
    let current = store.snapshot(&scope).await?;
    let cleanup = store
        .disconnect(&scope, current.revision, "owner", vec![])
        .await?;
    let (disabled, release) = store.status(&scope).await?;
    assert!(!disabled.enabled);
    assert_eq!(release.as_ref(), Some(&cleanup.release));
    assert_eq!(cleanup.retained_groups, 2);
    assert_eq!(
        client.get(users).bearer_auth(&token).send().await?.status(),
        StatusCode::FORBIDDEN
    );
    server.abort();
    Ok(())
}
