use super::*;
use pw_audit::BackendLog;
use pw_backend::{Backend, Item};
use pw_backend_sqlite::SqliteBackend;
use pw_test_support::TestResult;
use serde_json::{json, Value};

#[path = "../../../../test/okta/rust_fixture.rs"]
mod fixture;

#[tokio::test]
async fn telemetry_worker_preserves_complete_snapshot_rbac_and_assignment_state() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (_provider, m) = fixture::directory_with_args(dir.path(), &["--telemetry"])?;
    let manifest = json!([{"cluster":"cluster","tenant":"north","integration":"secops","org_id":"00o-synthetic","org_origin":m["origin"],"app_ids":[m["app"]],"client_id":"telemetry","private_key_env":"PATHWARD_TELEMETRY_KEY_FIXTURE","public_jwk":m["replacement_jwk"],"ca_cert_pem":m["ca"]}]);
    let mut regs = Registrations::parse_with(&serde_json::to_vec(&manifest)?, "cluster", |_| {
        m["replacement_key"].as_str().map(str::to_owned)
    })?;
    let mut workforce = json!([{"client_id":"workforce","public_jwk":m["jwk"],"writer":{"client_id":"writer","public_jwk":m["writer_jwk"]}}]);
    regs.reject_workforce_reuse(&workforce.to_string())?;
    workforce[0]["writer"]["public_jwk"] = m["replacement_jwk"].clone();
    assert!(regs.reject_workforce_reuse(&workforce.to_string()).is_err());
    workforce[0]["writer"]["public_jwk"] = m["writer_jwk"].clone();
    workforce[0]["client_id"] = json!("telemetry");
    assert!(regs.reject_workforce_reuse(&workforce.to_string()).is_err());
    let db = SqliteBackend::open(dir.path().join("state.db").to_str().ok_or("path")?).await?;
    let store = Store::new(db.clone(), Arc::new(BackendLog::new(db.clone())));
    for key in ["/roles/fixture", "/okta/governance/fixture"] {
        db.put(Item::new(key, b"unmodified".to_vec())).await?;
    }
    let authority = || async {
        let mut rows = Vec::new();
        for prefix in ["/roles/", "/okta/"] {
            for i in db
                .get_range(prefix, &format!("{prefix}\u{10ffff}"), 100)
                .await?
            {
                rows.push((i.key, i.value, i.revision));
            }
        }
        Ok::<_, Error>(rows)
    };
    let before = authority().await?;
    let upstream = || fixture::control(dir.path(), "GET", "/state", &Value::Null);
    let assignments = upstream()?;
    regs.enroll(&store).await?;
    let entry =
        Arc::get_mut(regs.entries.first_mut().ok_or("entry")?).ok_or("shared fixture entry")?;
    entry.interval = 0; // Drive consecutive polls explicitly, without a wall-clock sleep.
    entry.tick(&store, &Stream::Log).await?;
    entry.tick(&store, &Stream::Inventory).await?;
    let complete = store.view(&entry.scope, now()?).await?;
    assert_eq!(complete.events.len(), 1);
    assert!(complete
        .paths
        .iter()
        .any(|p| p.via == "user:00u-token-only"));
    fixture::control(
        dir.path(),
        "POST",
        "/faults",
        &json!({"single_row_pages":true,"partial_page":1}),
    )?;
    entry.tick(&store, &Stream::Inventory).await?;
    entry.tick(&store, &Stream::Log).await?;
    let partial = store.view(&entry.scope, now()?).await?;
    assert!(partial.inventory.stale && !partial.log.stale);
    assert_eq!(partial.events, complete.events);
    assert_eq!(partial.facts, complete.facts);
    assert_eq!(authority().await?, before);
    let after = upstream()?;
    for key in ["app_direct", "app_groups", "group_members"] {
        assert_eq!(after[key], assignments[key]);
    }
    assert_eq!(after["grant_arrived"], false);
    assert_eq!(after["revoke_arrived"], false);
    Ok(())
}
