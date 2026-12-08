use pw_audit::{BackendLog, Log};
use pw_backend::Backend;
use pw_ca::{CertAuthority, Encryptor, Issuer, TlsCertReq};
use pw_identity::RouteToApp;
use pw_recording::{BackendRecorder, RecordingStore};
use pw_session::{CloseReason, Recorder, SessionKind, SessionMeta};
use pw_backend_sqlite::SqliteBackend;
use sqlx::Connection;
use std::{
    collections::BTreeMap,
    sync::Arc,
    time::{Duration, Instant},
};
use tempfile::tempdir;
 

fn request(cluster: &str, route_to_app: Option<RouteToApp>, operation_id: &str) -> TlsCertReq {
    TlsCertReq {
        operation_id: operation_id.into(),
        actor: "wp7-drill".into(),
        username: "fixture-owner".into(),
        roles: vec!["pathway-user".into()],
        traits: BTreeMap::from([("logins".into(), vec!["fixture".into()])]),
        cluster: cluster.into(),
        ttl: Duration::from_secs(3600),
        expires: None,
        renewable: false,
        bot_name: None,
        pinned_ip: None,
        route_to_app,
        route_to_database: None,
        route_to_cluster: None,
        bot_instance: None,
        generation: None,
        host_binding: None,
        mfa_verified: false,
        checks: Vec::new(),
    }
}

#[tokio::test]
async fn standalone_cold_sqlite_backup_restore_preserves_authority_and_history(
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let source_path = dir.path().join("source.db");
    let snapshot_path = dir.path().join("snapshot.db");
    let restored_path = dir.path().join("restored.db");
    let cluster = "wp7-standalone-fixture";
    let sealing_key = b"wp7-independent-recovery-sealing-key";
    let enc = Arc::new(Encryptor::from_master(sealing_key)?);

    let source = SqliteBackend::open(source_path.to_str().ok_or("source path")?).await?;
    let source_log = Arc::new(BackendLog::new(source.clone()));
    let source_ca =
        CertAuthority::load_or_init(cluster, enc.clone(), source.clone(), source_log.clone())
            .await?;
    let owner = source_ca
        .issue_tls(request(cluster, None, "fixture-owner-issuance"))
        .await?;
    let source_authority = source_ca.ca_certs(pw_ca::CaType::Tls).await?;

    let source_audit = source_log.search(None, 0).await?;
    let owner_audit = source_audit
        .iter()
        .find(|event| event.operation_id == owner.release_ref.operation_id)
        .cloned()
        .ok_or("owner issuance audit event missing")?;
    let recorder =
        BackendRecorder::new(source.clone(), source_log.clone(), 1024 * 1024).with_flush_bytes(1);
    let meta =
        SessionMeta::new("fixture-recording", SessionKind::SshExec, "fixture-owner", "fixture-host")
            .with_command("printf restored");
    recorder.start(&meta).await?;
    recorder.write("fixture-recording", b"restored transcript\n").await?;
    recorder.close_with("fixture-recording", CloseReason::Normal).await?;

    // Cold backup boundary: all authority, audit, and recording writers are closed first.
    drop(recorder);
    drop(source_ca);
    drop(source_log);
    source.close().await?;
    let mut backup =
        sqlx::SqliteConnection::connect(source_path.to_str().ok_or("source path")?).await?;
    sqlx::query("VACUUM INTO ?")
        .bind(snapshot_path.to_str().ok_or("snapshot path")?)
        .execute(&mut backup)
        .await?;
    backup.close().await?;

    // Recovery key material is supplied independently; the wrong key must not open sealed authority.
    let drill_started = Instant::now();
    std::fs::copy(&snapshot_path, &restored_path)?;
    let restored =
        SqliteBackend::open(restored_path.to_str().ok_or("restored path")?).await?;
    let restored_log = Arc::new(BackendLog::new(restored.clone()));
    let wrong_key = Arc::new(Encryptor::from_master(b"not-the-recovery-key")?);
    assert!(
        CertAuthority::load_or_init(cluster, wrong_key, restored.clone(), restored_log.clone())
            .await
            .is_err()
    );
    let restored_ca =
        CertAuthority::load_or_init(cluster, enc, restored.clone(), restored_log.clone()).await?;
    assert_eq!(
        source_authority,
        restored_ca.ca_certs(pw_ca::CaType::Tls).await?
    );

    let app = restored_ca
        .issue_tls(request(
            cluster,
            Some(RouteToApp {
                name: "fixture-app".into(),
                session_id: "restored-session".into(),
                target_port: 443,
                cluster: cluster.into(),
            }),
            "fixture-app-reissuance",
        ))
        .await?;
    let app_identity = pw_identity::parse_cert_der(&pw_ca::pem_to_der(&app.cert_pem)?)?;
    assert_eq!(app_identity.identity.username, "fixture-owner");
    assert_eq!(
        app_identity.route_to_app,
        Some(RouteToApp {
            name: "fixture-app".into(),
            session_id: "restored-session".into(),
            target_port: 443,
            cluster: cluster.into(),
        })
    );
    assert!(!app_identity.is_expired(std::time::SystemTime::now()));

    let restored_audit = restored_log.search(None, 0).await?;
    assert!(restored_audit.contains(&owner_audit));
    let store = RecordingStore::new(restored.clone());
    let replay = store.stream_events("fixture-recording", 0).await?;
    assert_eq!(
        pw_recording::format::reassemble_output(&replay)?,
        b"restored transcript\n"
    );
    assert!(store
        .export_cast("fixture-recording")
        .await?
        .contains("restored transcript"));
    println!(
        "WP7 local elapsed time (snapshot copy through restore verification): {:?}; snapshot contains commits at the cold-backup boundary",
        drill_started.elapsed()
    );
    restored.close().await?;
    Ok(())
}
