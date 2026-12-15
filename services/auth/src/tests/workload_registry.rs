use super::*;
use serde_json::json;

fn definition(name: &str, labels: &[(&str, &str)], id: &str) -> serde_json::Value {
    json!({
        "kind": "workload_identity", "version": "v1",
        "metadata": {"name": name, "labels": labels.iter().map(|(k,v)| (*k,*v)).collect::<std::collections::BTreeMap<_,_>>()},
        "spec": {"spiffe_id": format!("spiffe://test/{id}"), "recipient": {"kubernetes":{"issuer_profile":"local","namespace":"payments","service_account":"api"},"unix_uid": 10001}, "jwt": {"max_ttl": "5m", "audiences": ["ledger"]}}
    })
}

#[tokio::test]
async fn workload_routes_are_disabled_without_trust_domain() -> TestResult {
    let (state, ca) = build_state(false).await?;
    let transport = verified_cert(&ca, "admin", vec!["admin".into()], false, None).await?;
    let mut req = post(
        "/auth/v1/workload/identities",
        definition("payments", &[("team", "payments")], "payments/api"),
    )?;
    req.extensions_mut().insert(transport);
    let (status, _) = send(&state, req).await?;
    assert_eq!(status, StatusCode::NOT_FOUND);
    Ok(())
}

#[tokio::test]
async fn workload_racing_creates_and_scoped_edits() -> TestResult {
    use pw_authclient::workload::StoredDefinition;
    use pw_rbac::{Action, LabelSelector, ResourceKind, Rule};
    let (mut state, ca) = build_state(false).await?;
    required(Arc::get_mut(&mut state), "unique fixture state")?.workload_trust_domain =
        Some("test".into());
    let mut role = viewer_role();
    role.name = "payments-security".into();
    role.allow = vec![Rule {
        resources: vec![ResourceKind::WorkloadIdentity],
        actions: vec![
            Action::Create,
            Action::Delete,
            Action::Write,
            Action::Read,
            Action::List,
        ],
        labels: LabelSelector([("team".into(), "payments".into())].into_iter().collect()),
    }];
    let mut finance = role.clone();
    finance.name = "finance-security".into();
    finance.allow[0]
        .labels
        .0
        .insert("team".into(), "finance".into());
    pw_adminops::roles::create(
        &state.roles,
        &state.audit,
        "fixture",
        finance,
        "workload-finance-role",
        vec![],
    )
    .await?;
    pw_adminops::roles::create(
        &state.roles,
        &state.audit,
        "fixture",
        role,
        "workload-payments-role",
        vec![],
    )
    .await?;
    let writer = verified_cert(
        &ca,
        "operator",
        vec!["admin".into(), "payments-security".into()],
        false,
        None,
    )
    .await?;
    let reader = verified_cert(&ca, "outsider", vec!["viewer".into()], false, None).await?;
    let path = pw_authclient::workload::COLLECTION;
    let request =
        |method: &str, uri: &str, body, caller: &pw_identity::TransportContext| -> TestResult<_> {
            Ok(http::Request::builder()
                .method(method)
                .uri(uri)
                .header("content-type", "application/json")
                .extension(caller.clone())
                .body(axum::body::Body::from(serde_json::to_vec(&body)?))?)
        };
    let make = |name| definition(name, &[("team", "payments")], "payments/api");
    let first = request("POST", path, make("blue"), &writer)?;
    let second = request("POST", path, make("green"), &writer)?;
    let (a, b) = tokio::try_join!(send(&state, first), send(&state, second))?;
    let (winner, loser) = if a.0 == StatusCode::CREATED {
        (a, b)
    } else {
        (b, a)
    };
    assert_eq!(
        winner.0,
        StatusCode::CREATED,
        "{}",
        String::from_utf8_lossy(&winner.1)
    );
    assert_eq!(
        loser.0,
        StatusCode::CONFLICT,
        "{}",
        String::from_utf8_lossy(&loser.1)
    );
    let stored: StoredDefinition = serde_json::from_slice(&winner.1)?;
    let name = &stored.definition.metadata.name;
    let uri = format!("{path}/{name}");
    let hidden = send(&state, request("GET", &uri, json!(null), &reader)?).await?;
    let absent = send(
        &state,
        request("GET", &format!("{path}/missing"), json!(null), &reader)?,
    )
    .await?;
    assert_eq!(hidden.0, StatusCode::NOT_FOUND);
    assert_eq!(hidden, absent);
    let finance = verified_cert(
        &ca,
        "finance",
        vec!["admin".into(), "finance-security".into()],
        false,
        None,
    )
    .await?;
    let relabel = json!({"expected_revision":stored.revision,"definition":definition(name,&[("team","finance")],"payments/api")});
    assert_eq!(
        send(&state, request("PUT", &uri, relabel, &finance)?)
            .await?
            .0,
        StatusCode::FORBIDDEN
    );
    let list = send(&state, request("GET", path, json!(null), &finance)?).await?;
    assert_eq!(list.0, StatusCode::OK);
    assert!(serde_json::from_slice::<Vec<StoredDefinition>>(&list.1)?.is_empty());
    for field in ["name", "spiffe_id"] {
        let mut changed = make(name);
        if field == "name" {
            changed["metadata"]["name"] = json!("different")
        } else {
            changed["spec"]["spiffe_id"] = json!("spiffe://test/another")
        }
        let change = json!({"expected_revision":stored.revision,"definition":changed});
        assert_eq!(
            send(&state, request("PUT", &uri, change, &writer)?)
                .await?
                .0,
            StatusCode::BAD_REQUEST
        );
    }
    for (revision, team, expected) in [
        (&*stored.revision, "finance", StatusCode::FORBIDDEN),
        ("stale", "payments", StatusCode::CONFLICT),
    ] {
        let body = json!({"expected_revision":revision,"definition":definition(name,&[("team",team)],"payments/api")});
        assert_eq!(
            send(&state, request("PUT", &uri, body, &writer)?).await?.0,
            expected
        );
    }
    let response = send(&state, request("GET", &uri, json!(null), &writer)?).await?;
    assert_eq!(response.0, StatusCode::OK);
    let after: StoredDefinition = serde_json::from_slice(&response.1)?;
    assert_eq!(after.revision, stored.revision);
    assert_eq!(after.definition, stored.definition);
    assert_eq!(
        state
            .audit
            .search(Some("workload_identity.created".into()), 10)
            .await?
            .len(),
        1
    );
    // A concurrent new match invalidates selector issuance, but not an unrelated named read.
    use pw_rbac::workload::registry;
    let selected = registry::load(state.backend.as_ref(), name, "test").await?;
    assert_eq!(selected.revision, stored.revision);
    let (_, catalog) = registry::list(state.backend.as_ref(), "test").await?;
    state
        .backend
        .watermark(std::slice::from_ref(&catalog))
        .await?;
    let next = definition("next", &[("team", "payments")], "payments/next");
    assert_eq!(
        send(&state, request("POST", path, next, &writer)?).await?.0,
        StatusCode::CREATED
    );
    state.backend.watermark(&selected.checks).await?;
    assert!(state.backend.watermark(&[catalog]).await.is_err());
    Ok(())
}
