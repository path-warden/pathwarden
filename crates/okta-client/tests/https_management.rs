use pw_okta_client::{ClientConfig, Credential, Error, OktaClient, PublicJwk};
use serde::Deserialize;
use std::{
    fs,
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::Duration,
};
use tempfile::TempDir;
use url::Url;

#[derive(Deserialize)]
struct Metadata {
    origin: String,
    key: String,
    replacement_key: String,
    ca: String,
    jwk: PublicJwk,
    replacement_jwk: PublicJwk,
    app: String,
    writer_key: String,
    writer_jwk: PublicJwk,
}

struct Fixture(Child);
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn start_fixture(dir: &TempDir, args: &[&str]) -> Result<(Fixture, Metadata), Box<dyn std::error::Error>> {
    let script = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixture_server.py");
    let mut child = Fixture(
        Command::new("python3")
            .args(["-B", "-I"])
            .arg(script)
            .arg(dir.path())
            .args(args)
            .stdout(Stdio::null())
            .spawn()?,
    );
    let metadata_path = dir.path().join("metadata.json");
    for _ in 0..200 {
        if child.0.try_wait()?.is_some() {
            return Err("fixture exited during setup".into());
        }
        if let Ok(raw) = fs::read_to_string(&metadata_path) {
            return Ok((child, serde_json::from_str(&raw)?));
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    Err("fixture did not publish metadata".into())
}

#[tokio::test]
async fn telemetry_pages_empty_poll_expired_cursor_and_token_only_owner() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let (_fixture, m) = start_fixture(&dir, &["--telemetry"])?;
    let reader = pw_okta_client::telemetry::Reader::new(m.origin.parse()?, Credential {
        client_id: "telemetry".into(), private_key_pem: m.replacement_key.into_bytes(), public_jwk: m.replacement_jwk,
    }, Some(m.ca.as_bytes()))?;
    let first = reader.logs(None, 1).await?;
    assert_eq!(first.events[0].actor.as_deref(), Some("User:00u-synthetic"));
    let stored = serde_json::to_string(&first.events)?;
    assert!(!stored.contains('@') && !stored.contains("NEVER-STORE"));
    let empty = reader.logs(Some(&first.next), 0).await?;
    assert!(empty.events.is_empty()); assert_eq!(first.next, empty.next);
    let expired = format!("{}/api/v1/logs?after=expired", m.origin);
    assert!(reader.logs(Some(&expired), 0).await.is_err_and(|e| e.gap()));
    let facts = reader.inventory(&[m.app]).await?;
    assert!(facts.iter().any(|f| f.kind == "app_direct"));
    assert!(facts.iter().any(|f| f.kind == "app_group"));
    assert!(facts.iter().any(|f| f.kind == "assigned_role" && f.from == "user:00u-token-only" && f.to == "role:assignment-1:APP_ADMIN"));
    assert!(!serde_json::to_string(&facts)?.contains("NEVER-STORE"));
    Ok(())
}

#[tokio::test]
async fn reader_auth_paging_final_page_and_provider_error() -> Result<(), Box<dyn std::error::Error>>
{
    let dir = TempDir::new()?;
    let (_fixture, metadata) = start_fixture(&dir, &[])?;
    let config = ClientConfig {
        workforce_app_id: metadata.app.clone(),
        origin: Url::parse(&metadata.origin)?,
        token_path: "/oauth2/v1/token".into(),
        reader: Credential {
            client_id: "reader".into(),
            private_key_pem: metadata.key.into_bytes(),
            public_jwk: metadata.jwk,
        },
        writer: Some(Credential {
            client_id: "writer".into(),
            private_key_pem: metadata.writer_key.into_bytes(),
            public_jwk: metadata.writer_jwk.clone(),
        }),
        ca_cert_pem: Some(metadata.ca.into_bytes()),
        max_retries: 1,
        request_timeout: Duration::from_secs(5),
    };
    let mut missing = config.clone();
    missing.workforce_app_id = "missing-app".into();
    let public = serde_json::json!({"keys": [&config.reader.public_jwk, &metadata.writer_jwk]});
    let client = OktaClient::new(config)?;
    assert_eq!(client.public_jwks(), public);
    let users = client.assigned_app_users(&metadata.app, 1).await?;
    let (page, cursor) = client.assigned_status_page(&metadata.app, 1, None).await?;
    let cursor = cursor.ok_or("expected continuation cursor")?;
    assert_eq!(page[0].id, "00u-bob");
    assert!(client.confirms_active_assignment(&metadata.app, "00u-bob").await?);
    assert!(!client.confirms_active_assignment(&metadata.app, "00u-missing").await?);
    assert!(matches!(
        client.assigned_status_page(&metadata.app, 1, Some(&cursor.replace("127.0.0.1", "localhost"))).await,
        Err(Error::CrossOriginPagination)
    ));
    assert!(matches!(
        client.assigned_status_page(&metadata.app, 1, Some(&format!("{cursor}&limit=2"))).await,
        Err(Error::InvalidPagination)
    ));
    assert!(matches!(
        client.assigned_status_page(
            &metadata.app,
            1,
            Some(&cursor.replace("/users?after=", "/groups?after=")),
        ).await,
        Err(Error::CrossOriginPagination)
    ));
    assert!(matches!(
        client.assigned_status_page(&metadata.app, 1, Some(&format!("{cursor}&foo=bar"))).await,
        Err(Error::InvalidPagination)
    ));
    let assignments: Vec<_> = users
        .iter()
        .map(|u| (u.id.as_str(), u.scope.as_str()))
        .collect();
    assert_eq!(assignments, [("00u-bob", "USER"), ("00u-alice", "GROUP")]);
    let statuses = client.assigned_app_user_statuses(&metadata.app, 1).await?;
    assert_eq!(statuses.iter().map(|u| u.status).collect::<Vec<_>>(),
               [pw_okta_client::UserStatus::Active, pw_okta_client::UserStatus::Active]);
    assert!(matches!(client.assigned_app_users("other-app", 1).await, Err(Error::InvalidPagination)));
    let error = OktaClient::new(missing)?.assigned_app_users("missing-app", 1).await;
    assert!(matches!(error, Err(Error::Provider { status: 404, code, .. }) if code == "E0000007"));
    Ok(())
}

#[tokio::test]
async fn a04_reader_rotation_requires_fresh_proof_and_preserves_continuity() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let (_fixture, metadata) = start_fixture(&dir, &["--fail-second-page"])?;
    let config = ClientConfig {
        workforce_app_id: metadata.app.clone(),
        origin: Url::parse(&metadata.origin)?,
        token_path: "/oauth2/v1/token".into(),
        reader: Credential { client_id: "reader".into(), private_key_pem: metadata.key.clone().into_bytes(), public_jwk: metadata.jwk.clone() },
        writer: None,
        ca_cert_pem: Some(metadata.ca.into_bytes()),
        max_retries: 1,
        request_timeout: Duration::from_secs(5),
    };
    let candidate = Credential {
        client_id: "reader".into(),
        private_key_pem: metadata.replacement_key.into_bytes(),
        public_jwk: metadata.replacement_jwk.clone(),
    };
    let client = OktaClient::new(config.clone())?;
    let rejected = Credential { client_id: "reader".into(), private_key_pem: metadata.key.into_bytes(), public_jwk: metadata.replacement_jwk.clone() };
    assert!(matches!(client.rotate_reader(rejected).await, Err(Error::ReaderRotationRejected)));
    assert_eq!(client.assigned_app_users(&metadata.app, 2).await?.len(), 2);
    assert!(matches!(client.assigned_app_users(&metadata.app, 1).await, Err(Error::Provider {status: 503, ..})));
    // Rotation proves one assignment and its status; it need not complete an inventory.
    client.rotate_reader(candidate.clone()).await?;
    assert_eq!(client.public_jwks(), serde_json::json!({"keys": [&candidate.public_jwk]}));
    // Unregister only the old public verification key. Already-issued provider tokens
    // may remain valid; test both cold starts, not cached reads.
    fs::remove_file(dir.path().join("reader.pem"))?;
    assert!(matches!(
        OktaClient::new(config.clone())?.assigned_app_user_statuses(&metadata.app, 2).await,
        Err(Error::Provider { status: 401, .. })
    ));
    let restarted = OktaClient::new(ClientConfig { reader: candidate, ..config })?;
    let rows = restarted.assigned_app_user_statuses(&metadata.app, 2).await?;
    assert_eq!(rows.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
               ["00u-bob", "00u-alice"]);
    Ok(())
}

#[tokio::test]
async fn a04_incomplete_workforce_read_does_not_promote_replacement_key() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let (_fixture, metadata) = start_fixture(&dir, &["--deny-users"])?;
    let client = OktaClient::new(ClientConfig {
        workforce_app_id: metadata.app.clone(),
        origin: Url::parse(&metadata.origin)?,
        token_path: "/oauth2/v1/token".into(),
        reader: Credential { client_id: "reader".into(), private_key_pem: metadata.key.into_bytes(), public_jwk: metadata.jwk.clone() },
        writer: None,
        ca_cert_pem: Some(metadata.ca.into_bytes()),
        max_retries: 0,
        request_timeout: Duration::from_secs(5),
    })?;
    let candidate = Credential { client_id: "reader".into(), private_key_pem: metadata.replacement_key.into_bytes(), public_jwk: metadata.replacement_jwk };
    // Listing the app succeeds but reading user status returns 403. Never promote this proof.
    assert!(matches!(client.rotate_reader(candidate).await, Err(Error::ReaderRotationRejected)));
    assert_eq!(client.public_jwks(), serde_json::json!({"keys": [&metadata.jwk]}));
    assert_eq!(client.assigned_app_users(&metadata.app, 2).await?[0].id, "00u-bob");
    Ok(())
}
 
#[tokio::test]
async fn joined_statuses_fail_closed_on_status_and_downstream_faults() -> Result<(), Box<dyn std::error::Error>> {
    for (mode, expected) in [
        (["--suspended"], pw_okta_client::UserStatus::Closed),
        (["--unknown-status"], pw_okta_client::UserStatus::Unknown),
    ] {
        let dir = TempDir::new()?;
        let (_fixture, metadata) = start_fixture(&dir, &mode)?;
        let client = OktaClient::new(ClientConfig {
            workforce_app_id: metadata.app.clone(), origin: Url::parse(&metadata.origin)?,
            token_path: "/oauth2/v1/token".into(),
            reader: Credential { client_id: "reader".into(), private_key_pem: metadata.key.into_bytes(), public_jwk: metadata.jwk },
            writer: None, ca_cert_pem: Some(metadata.ca.into_bytes()), max_retries: 0, request_timeout: Duration::from_secs(5),
        })?;
        assert_eq!(client.assigned_app_user_statuses(&metadata.app, 2).await?[0].status, expected);
    }
    for mode in [["--mismatch-user"], ["--malformed-user"], ["--deny-users"], ["--fail-second-page"]] {
        let dir = TempDir::new()?;
        let (_fixture, metadata) = start_fixture(&dir, &mode)?;
        let client = OktaClient::new(ClientConfig {
            workforce_app_id: metadata.app.clone(), origin: Url::parse(&metadata.origin)?,
            token_path: "/oauth2/v1/token".into(),
            reader: Credential { client_id: "reader".into(), private_key_pem: metadata.key.into_bytes(), public_jwk: metadata.jwk },
            writer: None, ca_cert_pem: Some(metadata.ca.into_bytes()), max_retries: 0, request_timeout: Duration::from_secs(5),
        })?;
        assert!(client.assigned_app_user_statuses(&metadata.app, 1).await.is_err());
    }
    Ok(())
}
