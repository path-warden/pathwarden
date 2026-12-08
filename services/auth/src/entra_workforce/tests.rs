use super::*;
use axum::{
    extract::{Request, State},
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use pw_ca::Issuer;
use pw_adminops::workforce::Store;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering::SeqCst};
const TENANT: &str = "aaaaaaaa-0000-4000-8000-000000000001";
const APP: &str = "aaaaaaaa-0000-4000-8000-000000000002";
const USER: &str = "aaaaaaaa-0000-4000-8000-000000000003";
const GROUP: &str = "aaaaaaaa-0000-4000-8000-000000000004";
const OTHER: &str = "aaaaaaaa-0000-4000-8000-000000000005";
struct Graph {
    origin: String,
    mode: AtomicU8,
    starts: AtomicUsize,
    tokens: AtomicUsize,
}
async fn token(
    State(g): State<Arc<Graph>>,
    axum::Form(params): axum::Form<std::collections::HashMap<String, String>>,
) -> impl IntoResponse {
    assert_eq!(
        params.get("grant_type").map(String::as_str),
        Some("client_credentials")
    );
    assert_eq!(
        params.get("scope").map(String::as_str),
        Some("https://graph.microsoft.com/.default")
    );
    let n = g.tokens.fetch_add(1, SeqCst);
    Json(json!({"access_token":format!("local-token-{n}"),"token_type":"Bearer"}))
}
async fn api(State(g): State<Arc<Graph>>, req: Request) -> (StatusCode, Json<Value>) {
    assert!(req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.starts_with("Bearer local-token-")));
    let path = req.uri().path();
    let query = req.uri().query().unwrap_or_default();
    let mode = g.mode.load(SeqCst);
    let delta = format!("{}/v1.0/groups/delta?cursor=accepted", g.origin);
    let doc = if path == "/v1.0/groups/delta" {
        if query.contains("accepted") && mode == 3 {
            return (StatusCode::GONE, Json(json!({})));
        }
        if !query.contains("cursor=") {
            g.starts.fetch_add(1, SeqCst);
            json!({"value":[{"id":GROUP}],"@odata.nextLink":format!("{}/v1.0/groups/delta?cursor=page2",g.origin)})
        } else if query.contains("page2") && mode == 0 {
            return (StatusCode::UNAUTHORIZED, Json(json!({})));
        } else {
            json!({"value":[],"@odata.deltaLink":delta})
        }
    } else if path == format!("/v1.0/servicePrincipals/{APP}/appRoleAssignedTo") {
        json!({"value":[{"resourceId":APP,"principalType":"Group","principalId":OTHER}]})
    } else if path == format!("/v1.0/groups/{OTHER}/members/microsoft.graph.user") {
        json!({"value":[{"id":USER}]})
    } else if path == format!("/v1.0/users/{USER}") {
        json!({"id":USER,"userPrincipalName":"alice@example.test","accountEnabled":true})
    } else if path == format!("/v1.0/groups/{GROUP}/transitiveMembers/microsoft.graph.user") {
        if mode == 2 {
            json!({"value":[{"id":OTHER}]})
        } else {
            json!({"value":[{"id":USER},{"id":OTHER}]})
        }
    } else {
        return (StatusCode::NOT_FOUND, Json(json!({})));
    };
    (StatusCode::OK, Json(doc))
}
#[tokio::test]
async fn graph_resume_delta_and_revocation() -> pw_test_support::TestResult {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let origin = format!("http://{}", listener.local_addr()?);
    let graph = Arc::new(Graph {
        origin: origin.clone(),
        mode: AtomicU8::new(0),
        starts: AtomicUsize::new(0),
        tokens: AtomicUsize::new(0),
    });
    let app = Router::new()
        .route("/token", post(token))
        .route("/*path", get(api))
        .with_state(graph.clone());
    let task = tokio::spawn(async move { axum::serve(listener, app).await });
    let r = Reader::new(
        Registration {
            cluster: "test".into(),
            tenant: TENANT.into(),
            integration: "directory".into(),
            connector: "entra".into(),
            issuer: format!("https://login.microsoftonline.com/{TENANT}/v2.0"),
            service_principal_id: APP.into(),
            client_id: OTHER.into(),
            client_secret_env: "test-only".into(),
            list_bindings: vec![ListBinding {
                id: "operators".into(),
                title: "Operators".into(),
                roles: vec!["viewer".into()],
                external_id: GROUP.into(),
            }],
            interval_secs: 5,
            stale_after_secs: 300,
        },
        reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()?,
        "test-only".into(),
        origin.clone(),
        format!("{origin}/token"),
    )?;
    assert!(r
        .continuation(
            "/v1.0/groups/delta",
            "https://example.invalid/v1.0/groups/delta?token=x"
        )
        .is_err());
    let (state, ca) = crate::tests::build_app().await?;
    let backend = state.backend.clone();
    let audit = state.audit.clone();
    let store = Store::new(backend.clone(), audit.clone());
    let enrol = r.enrollment();
    store.enroll_reader(&enrol, &r.fingerprint, "owner").await?;
    let run = || scan::Sync::new(backend.clone(), audit.clone());
    let admit = |subject| {
        store.admit(
            "test",
            "entra",
            &enrol.issuer,
            "oidc",
            Some(subject),
            "alice@example.test",
        )
    };
    assert!(matches!(
        run().run(&r).await,
        Err(Error::Unauthenticated(_))
    ));
    assert!(admit(USER).await.is_err());
    graph.mode.store(1, SeqCst);
    run().run(&r).await?;
    assert_eq!(graph.starts.load(SeqCst), 1);
    let admitted = admit(USER).await?;
    assert_eq!(
        admitted.grant.as_ref().map(|g| g.roles.as_slice()),
        Some(["viewer".to_owned()].as_slice())
    );
    assert!(admit(OTHER).await.is_err());
    let grant = admitted.grant.ok_or("expected Entra grant")?;
    let mut checks = admitted.checks.clone();
    checks.push(pw_backend::Condition::Absent {
        key: pw_locks::revocation::subject_key(&grant.username),
    });
    let pair = ca
        .issue_tls(pw_ca::TlsCertReq {
            operation_id: "graph-before-removal".into(),
            actor: "fixture".into(),
            username: grant.username,
            roles: grant.roles,
            traits: Default::default(),
            cluster: "test".into(),
            ttl: Duration::from_secs(100),
            expires: None,
            renewable: false,
            bot_name: None,
            pinned_ip: None,
            route_to_app: None,
            route_to_database: None,
            route_to_cluster: None,
            bot_instance: None,
            generation: None,
            host_binding: None,
            mfa_verified: false,
            checks,
        })
        .await?;
    let peer = crate::tests::transport_from_pair(&ca, &pair.cert_pem, &pair.key_pem).await?;
    let resource = || {
        let mut req = crate::tests::post("/auth/v1/issue/tls/app", json!({"app_name":"grafana"}))?;
        req.extensions_mut().insert(peer.clone());
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(req)
    };
    let (status, body) = crate::tests::send(&state, resource()?).await?;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    graph.mode.store(2, SeqCst);
    run().run(&r).await?;
    assert!(admit(USER).await.is_err());
    assert!(backend.watermark(&admitted.checks).await.is_err());
    assert_eq!(
        crate::tests::send(&state, resource()?).await?.0,
        StatusCode::FORBIDDEN
    );
    graph.mode.store(3, SeqCst);
    assert!(matches!(
        run().run(&r).await,
        Err(Error::HistoryUnavailable(_))
    ));
    assert!(admit(USER).await.is_err());
    graph.mode.store(1, SeqCst);
    run().run(&r).await?;
    assert_eq!(graph.starts.load(SeqCst), 2);
    assert!(admit(USER).await?.grant.is_some());
    assert_eq!(
        crate::tests::send(&state, resource()?).await?.0,
        StatusCode::FORBIDDEN
    );
    let mut sibling_config = r.config.clone();
    sibling_config.integration = "separate".into();
    sibling_config.connector = "separate-entra".into();
    let sibling = Reader::new(
        sibling_config,
        r.http.clone(),
        r.secret.clone(),
        r.graph.clone(),
        r.token_url.clone(),
    )?;
    const SOURCE: &str = "/sso/connectors/separate-entra";
    store
        .enroll_checked(
            &sibling.enrollment(),
            &sibling.fingerprint,
            "independent-owner",
            vec![pw_backend::Condition::Absent { key: SOURCE.into() }],
        )
        .await?;
    run().run(&sibling).await?;
    let separate = store
        .admit(
            "test",
            "separate-entra",
            &enrol.issuer,
            "oidc",
            Some(USER),
            "alice@example.test",
        )
        .await?;
    assert!(separate.grant.is_some());
    let current = store.snapshot(&r.scope).await?;
    let receipt = store
        .disconnect(&r.scope, current.revision, "operator", vec![])
        .await?;
    assert_eq!(receipt.retained_users, 1);
    let minted = graph.tokens.load(SeqCst);
    assert!(run().run(&r).await.is_err());
    assert_eq!(graph.tokens.load(SeqCst), minted);
    backend.watermark(&separate.checks).await?;
    assert!(admit(USER).await.is_err());
    // A dynamically published replacement cannot inherit a static enrollment.
    backend
        .put(pw_backend::Item::new(SOURCE, b"replacement".to_vec()))
        .await?;
    assert!(store
        .admit(
            "test",
            "separate-entra",
            &enrol.issuer,
            "oidc",
            Some(USER),
            "alice@example.test"
        )
        .await
        .is_err());
    task.abort();
    Ok(())
}
