use super::*;
use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::post,
    Json, Router,
};
use pw_test_support::TestResult;
use serde_json::{json, Value};
use tokio::sync::Mutex;

pub(super) fn edge() -> Edge {
    Edge {
        instance_arn: "arn:aws:sso:::instance/ssoins-0123456789abcdef".into(),
        permission_set_arn:
            "arn:aws:sso:::permissionSet/ssoins-0123456789abcdef/ps-0123456789abcdef".into(),
        account_id: "123456789012".into(),
        principal_type: "GROUP".into(),
        principal_id: "10000000-0000-4000-8000-000000000001".into(),
    }
}
fn registers(endpoint: &str) -> TestResult<Registrations> {
    let creds = CredentialRefs {
        access_key_id_env: "ID".into(),
        secret_access_key_env: "SECRET".into(),
        session_token_env: None,
    };
    let cfg = Config {
        cluster: "test".into(),
        tenant: "acme".into(),
        integration: "aws".into(),
        region: "us-east-1".into(),
        identity_store_id: "d-0123456789".into(),
        reader: creds.clone(),
        writer: Some(creds),
        max_grant_secs: 300,
        edges: BTreeMap::from([(
            "team".into(),
            Allowed {
                edge: edge(),
                requester: "alice".into(),
                reviewer: "bob".into(),
                consenter: "carol".into(),
            },
        )]),
    };
    Ok(Registrations(Arc::new(BTreeMap::from([(
        (cfg.tenant.clone(), cfg.integration.clone()),
        Registration {
            digest: digest(&cfg)?,
            config: cfg,
            client: Client::fixture(endpoint.into()),
        },
    )]))))
}
#[derive(Default)]
struct Remote {
    visible: bool,
    complete: bool,
    lose_reply: bool,
    writes: Vec<String>,
}
async fn aws(
    State(remote): State<Arc<Mutex<Remote>>>,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, Json<Value>) {
    let target = headers
        .get("x-amz-target")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("SWBExternalService."))
        .unwrap_or_default();
    let writer = matches!(
        target,
        "CreateAccountAssignment" | "DeleteAccountAssignment"
    );
    if !client::tests::authentic(&headers, &body, writer) {
        return (StatusCode::UNAUTHORIZED, Json(Value::Null));
    }
    let Ok(v) = serde_json::from_slice::<Value>(&body) else {
        return (StatusCode::BAD_REQUEST, Json(Value::Null));
    };
    let mut r = remote.lock().await;
    let e = edge();
    if v["InstanceArn"] != e.instance_arn {
        return (StatusCode::BAD_REQUEST, Json(Value::Null));
    }
    if target == "ListAccountAssignments" {
        let mut rows = vec![
            json!({"AccountId":e.account_id,"PermissionSetArn":e.permission_set_arn,"PrincipalId":"20000000-0000-4000-8000-000000000002","PrincipalType":"USER"}),
        ];
        if r.visible {
            rows.push(json!({"AccountId":e.account_id,"PermissionSetArn":e.permission_set_arn,"PrincipalId":e.principal_id,"PrincipalType":e.principal_type}));
        }
        return (StatusCode::OK, Json(json!({"AccountAssignments":rows})));
    }
    let grant = matches!(
        target,
        "CreateAccountAssignment" | "DescribeAccountAssignmentCreationStatus"
    );
    let key = if grant {
        "AccountAssignmentCreationStatus"
    } else {
        "AccountAssignmentDeletionStatus"
    };
    let id = if grant {
        "10000000-0000-4000-8000-000000000003"
    } else {
        "10000000-0000-4000-8000-000000000004"
    };
    if writer {
        if v["TargetId"] != e.account_id
            || v["TargetType"] != "AWS_ACCOUNT"
            || v["PermissionSetArn"] != e.permission_set_arn
            || v["PrincipalId"] != e.principal_id
            || v["PrincipalType"] != e.principal_type
        {
            return (StatusCode::BAD_REQUEST, Json(Value::Null));
        }
        r.writes.push(target.into());
        if r.lose_reply {
            return (StatusCode::SERVICE_UNAVAILABLE, Json(Value::Null));
        }
    } else if v[if grant {
        "AccountAssignmentCreationRequestId"
    } else {
        "AccountAssignmentDeletionRequestId"
    }] != id
    {
        return (StatusCode::BAD_REQUEST, Json(Value::Null));
    }
    (
        StatusCode::OK,
        Json(
            json!({(key):{"CreatedDate":1700000000.0,"RequestId":id,"Status":if !writer && r.complete{"SUCCEEDED"}else{"IN_PROGRESS"},"TargetType":"AWS_ACCOUNT","TargetId":e.account_id,"PermissionSetArn":e.permission_set_arn,"PrincipalId":e.principal_id,"PrincipalType":e.principal_type}}),
        ),
    )
}
async fn setup(
    remote: Arc<Mutex<Remote>>,
) -> TestResult<(String, tokio::task::JoinHandle<std::io::Result<()>>)> {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = format!("http://{}/", l.local_addr()?);
    let app = Router::new().route("/", post(aws)).with_state(remote);
    Ok((addr, tokio::spawn(async move { axum::serve(l, app).await })))
}
async fn state(db: &str) -> TestResult<Arc<AuthState>> {
    let (mut s, _) = crate::tests::build().await?;
    let v = Arc::get_mut(&mut s).ok_or("shared test state")?;
    v.backend = pw_backend_sqlite::SqliteBackend::open(db).await?;
    v.audit = Arc::new(pw_audit::BackendLog::new(v.backend.clone()));
    Ok(s)
}
async fn consent(r: &Registrations, s: &AuthState, until: u64) -> TestResult {
    r.enroll(s).await?;
    let run = |actor, cmd| r.execute(s, "acme", "aws", actor, cmd, vec![]);
    run(
        "alice",
        Command::Request {
            revision: 1,
            edge: "team".into(),
            expires_at: until,
        },
    )
    .await?;
    assert!(run(
        "alice",
        Command::Review {
            revision: 2,
            edge: "team".into(),
            approve: true
        }
    )
    .await
    .is_err());
    run(
        "bob",
        Command::Review {
            revision: 2,
            edge: "team".into(),
            approve: true,
        },
    )
    .await?;
    r.find("acme", "aws")?.step(s, "team", now()?).await?;
    let mut wrong = edge();
    wrong.account_id = "000000000000".into();
    assert!(run(
        "carol",
        Command::Consent {
            revision: 3,
            edge: "team".into(),
            tuple: wrong,
            expires_at: until
        }
    )
    .await
    .is_err());
    run(
        "carol",
        Command::Consent {
            revision: 3,
            edge: "team".into(),
            tuple: edge(),
            expires_at: until,
        },
    )
    .await?;
    Ok(())
}
async fn phase(r: &Registration, s: &AuthState) -> TestResult<Phase> {
    Ok(r.load(s)
        .await?
        .0
        .edges
        .get("team")
        .ok_or("missing team")?
        .phase)
}
#[tokio::test]
async fn restart_waits_for_both_operation_success_and_visibility_then_drains_only_owned_tuple(
) -> TestResult {
    let remote = Arc::new(Mutex::new(Remote::default()));
    let (endpoint, task) = setup(remote.clone()).await?;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("aws.sqlite");
    let db = path.to_str().ok_or("db path")?;
    let s = state(db).await?;
    let regs = registers(&endpoint)?;
    let at = now()?;
    let expires = at + 299;
    consent(&regs, &s, expires).await?;
    assert!(remote.lock().await.writes.is_empty());
    regs.find("acme", "aws")?.step(&s, "team", at).await?;
    drop(regs);
    drop(s);
    let s = state(db).await?;
    let regs = registers(&endpoint)?;
    regs.enroll(&s).await?;
    let r = regs.find("acme", "aws")?;
    r.step(&s, "team", at).await?;
    assert_eq!(phase(r, &s).await?, Phase::GrantPending);
    remote.lock().await.complete = true;
    r.step(&s, "team", at).await?;
    r.step(&s, "team", at).await?;
    assert_eq!(phase(r, &s).await?, Phase::GrantReadback);
    remote.lock().await.visible = true;
    r.step(&s, "team", at).await?;
    assert_eq!(phase(r, &s).await?, Phase::Owned);
    r.step(&s, "team", expires).await?;
    r.step(&s, "team", expires).await?;
    r.step(&s, "team", expires).await?;
    assert_eq!(phase(r, &s).await?, Phase::RevokeReadback);
    remote.lock().await.visible = false;
    r.step(&s, "team", expires).await?;
    assert_eq!(phase(r, &s).await?, Phase::Revoked);
    assert_eq!(
        remote.lock().await.writes,
        ["CreateAccountAssignment", "DeleteAccountAssignment"]
    );
    task.abort();
    Ok(())
}
#[tokio::test]
async fn preexisting_and_unconfirmed_edges_never_enter_automatic_delete_or_resubmit() -> TestResult
{
    for preexisting in [true, false] {
        let remote = Arc::new(Mutex::new(Remote {
            visible: preexisting,
            lose_reply: !preexisting,
            ..Default::default()
        }));
        let (endpoint, task) = setup(remote.clone()).await?;
        let (s, _) = crate::tests::build().await?;
        let regs = registers(&endpoint)?;
        let at = now()?;
        consent(&regs, &s, at + 200).await?;
        let r = regs.find("acme", "aws")?;
        assert_eq!(r.step(&s, "team", at).await.is_ok(), preexisting);
        let rev = r.load(&s).await?.0.revision;
        regs.execute(
            &s,
            "acme",
            "aws",
            "operator",
            Command::Disable { revision: rev },
            vec![],
        )
        .await?;
        remote.lock().await.visible = true;
        r.step(&s, "team", at + 300).await?;
        assert_eq!(
            phase(r, &s).await?,
            if preexisting {
                Phase::Preexisting
            } else {
                Phase::GrantDispatchUnconfirmed
            }
        );
        assert_eq!(remote.lock().await.writes.len(), usize::from(!preexisting));
        task.abort();
    }
    Ok(())
}
