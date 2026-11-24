use super::{control, directory, TestResult};
use pw_okta_client::{ClientConfig, Credential, Error, OktaClient};
use serde_json::{json, Value};
use std::time::Duration;

#[tokio::test]
async fn a04_rejected_cursor_makes_no_token_or_resource_request() -> TestResult {
    let org = tempfile::tempdir()?;
    let other = tempfile::tempdir()?;
    let (_server, meta) = directory(org.path())?;
    let (_other_server, other_meta) = directory(other.path())?;
    let app = meta["app"].as_str().ok_or("missing fixture app")?;
    let origin = meta["origin"].as_str().ok_or("missing fixture origin")?;
    let foreign_origin = other_meta["origin"].as_str().ok_or("missing second origin")?;
    let client = OktaClient::new(ClientConfig {
        workforce_app_id: app.to_owned(),
        origin: origin.parse()?,
        token_path: "/oauth2/v1/token".into(),
        reader: Credential {
            client_id: "reader".into(),
            private_key_pem: meta["key"].as_str().ok_or("missing fixture key")?.as_bytes().to_vec(),
            public_jwk: serde_json::from_value(meta["jwk"].clone())?,
        },
        writer: None,
        ca_cert_pem: Some(meta["ca"].as_str().ok_or("missing fixture CA")?.as_bytes().to_vec()),
        max_retries: 0,
        request_timeout: Duration::from_secs(5),
    })?;
    let cursor = format!("{foreign_origin}/api/v1/apps/{app}/users?after=1&limit=1");
    assert!(matches!(client.assigned_status_page(app, 1, Some(&cursor)).await, Err(Error::CrossOriginPagination)));
    for endpoint in [&org, &other] {
        assert_eq!(control(endpoint.path(), "GET", "/state", &Value::Null)?["management_requests"], json!(0));
    }
    // Positive control: the same cold client can authenticate and read the enrolled app.
    let (users, _) = client.assigned_status_page(app, 1, None).await?;
    assert_eq!(users.first().map(|user| user.id.as_str()), Some("00u-bob"));
    assert!(control(org.path(), "GET", "/state", &Value::Null)?["management_requests"]
        .as_u64().ok_or("missing request counter")? > 0);
    assert_eq!(control(other.path(), "GET", "/state", &Value::Null)?["management_requests"], json!(0));
    Ok(())
}
