use pw_backend::MemoryBackend;
use pw_database::{
    CapturePolicy, DatabaseNamePolicy, DatabaseProtocol, DatabaseResource, DatabaseResourceStore,
    IdentityMapping, RelaySelector, SessionPolicy, TlsPolicy, UpstreamEndpoint,
};
use pw_test_support::TestResult;

fn resource(name: &str) -> DatabaseResource {
    DatabaseResource {
        name: name.into(),
        enabled: true,
        protocol: DatabaseProtocol::PostgreSql,
        relay_selector: RelaySelector::Named("relay-a".into()),
        upstream: UpstreamEndpoint {
            host: "postgres.internal".into(),
            port: 5432,
        },
        tls: TlsPolicy {
            server_name: "postgres.internal".into(),
            ca_bundle_ref: "database-ca".into(),
        },
        identity_mapping: IdentityMapping::Fixed("readonly".into()),
        database_policy: DatabaseNamePolicy::Exact(["app".into()].into()),
        credential_provider: "client-ca".into(),
        session_policy: SessionPolicy {
            max_ttl_secs: 60,
            terminate_existing_on_security_change: true,
        },
        capture_policy: CapturePolicy::default(),
    }
}

#[tokio::test]
async fn create_get_list_disable_and_delete_round_trip() -> TestResult {
    let store = DatabaseResourceStore::new(MemoryBackend::new());
    let created = store.create(resource("payments")).await?;
    assert!(!created.revision.is_empty());

    let fetched = store.get("payments").await?;
    assert_eq!(fetched.resource, created.resource);
    assert_eq!(fetched.revision, created.revision);

    let listed = store.list().await?;
    assert_eq!(listed, vec![created.clone()]);

    let disabled = store.disable("payments", &created.revision).await?;
    assert!(!disabled.resource.enabled);
    assert_ne!(disabled.revision, created.revision);

    store.delete("payments", &disabled.revision).await?;
    assert!(store.list().await?.is_empty());
    Ok(())
}

#[tokio::test]
async fn stale_or_invalid_updates_fail_without_overwriting_current_resource() -> TestResult {
    let store = DatabaseResourceStore::new(MemoryBackend::new());
    let created = store.create(resource("payments")).await?;

    let mut updated = created.resource.clone();
    updated.capture_policy.enabled = true;
    let fresh = store
        .compare_and_swap("payments", &created.revision, updated.clone())
        .await?;

    let stale = store
        .compare_and_swap("payments", &created.revision, resource("payments"))
        .await;
    assert!(stale.is_err());
    assert_eq!(store.get("payments").await?.resource, updated);

    let mut invalid = updated;
    invalid.tls.ca_bundle_ref.clear();
    assert!(store
        .compare_and_swap("payments", &fresh.revision, invalid)
        .await
        .is_err());
    assert_eq!(store.get("payments").await?.revision, fresh.revision);
    Ok(())
}

#[tokio::test]
async fn resource_names_cannot_escape_the_database_resource_keyspace() -> TestResult {
    let store = DatabaseResourceStore::new(MemoryBackend::new());
    let mut invalid = resource("../app");
    assert!(store.create(invalid.clone()).await.is_err());

    invalid.name = "valid".into();
    store.create(invalid).await?;
    assert_eq!(store.list().await?.len(), 1);
    Ok(())
}

#[tokio::test]
async fn sqlite_store_preserves_resource_lifecycle_and_cas() -> TestResult {
    let store = DatabaseResourceStore::new(pw_backend_sqlite::SqliteBackend::memory().await?);
    let created = store.create(resource("sqlite-payments")).await?;
    let mut updated = created.resource.clone();
    updated.capture_policy.enabled = true;
    let updated = store
        .compare_and_swap("sqlite-payments", &created.revision, updated)
        .await?;
    assert!(updated.resource.capture_policy.enabled);
    store.delete("sqlite-payments", &updated.revision).await?;
    assert!(store.get("sqlite-payments").await.is_err());
    Ok(())
}

#[tokio::test]
#[ignore = "requires PATHWARD_TEST_PG_URL"]
async fn postgres_store_preserves_resource_lifecycle_and_cas() -> TestResult {
    let url = std::env::var("PATHWARD_TEST_PG_URL")?;
    let store = DatabaseResourceStore::new(pw_backend_pg::PgBackend::connect(&url).await?);
    let created = store.create(resource("pg-payments")).await?;
    let mut updated = created.resource.clone();
    updated.capture_policy.enabled = true;
    let updated = store
        .compare_and_swap("pg-payments", &created.revision, updated)
        .await?;
    assert!(updated.resource.capture_policy.enabled);
    store.delete("pg-payments", &updated.revision).await?;
    assert!(store.get("pg-payments").await.is_err());
    Ok(())
}
