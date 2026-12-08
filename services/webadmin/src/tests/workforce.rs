use pw_adminops::workforce::{Change, Enrollment, Group, List, Mode, Scope, Store, User};
use pw_audit::{BackendLog, Log};
use pw_backend::{Backend, Condition, MemoryBackend};
use pw_ca::{CertAuthority, Encryptor, Issuer, TlsCertReq};
use pw_errs::Result;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

#[tokio::test]
async fn signed_workforce_predicate_is_rejected_after_deactivation_and_reprovision() -> Result<()> {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
    let store = Store::new(backend.clone(), audit.clone());
    let scope = Scope {
        cluster: "cluster".into(),
        tenant: "tenant".into(),
        integration: "saml".into(),
    };
    let enrollment = Enrollment {
        scope: scope.clone(),
        connector: "connector".into(),
        issuer: "https://issuer.example/metadata".into(),
        mode: Mode::Scim,
        lists: vec![List {
            id: "operators".into(),
            title: "Operators".into(),
            roles: vec!["operator".into()],
        }],
    };
    let mut snapshot = store.enroll(&enrollment, "test").await?;
    snapshot = store
        .change(
            &scope,
            snapshot.revision,
            Change::PutUser(User {
                id: "user-1".into(),
                external_id: "persistent-nameid".into(),
                user_name: "alice".into(),
                active: true,
            }),
            "test",
        )
        .await?;
    snapshot = store
        .change(
            &scope,
            snapshot.revision,
            Change::PutGroup(Group {
                id: "group-1".into(),
                external_id: None,
                display_name: "Operators".into(),
                members: vec!["user-1".into()],
            }),
            "test",
        )
        .await?;
    let decision = store
        .admit(
            "cluster",
            "connector",
            "https://issuer.example/metadata",
            "saml",
            Some("persistent-nameid"),
            "alice",
        )
        .await?;
    let grant = decision
        .grant
        .ok_or_else(|| pw_errs::Error::internal("expected workforce identity"))?;
    assert_ne!(grant.username, "alice");
    assert_eq!(grant.roles, ["operator"]);
    backend.watermark(&decision.checks).await?;
    let ca = CertAuthority::load_or_init(
        "cluster",
        Encryptor::from_master(&[42; 32])?,
        backend.clone(),
        audit.clone(),
    )
    .await?;
    let mut signed_checks = decision.checks.clone();
    signed_checks.push(Condition::Absent {
        key: pw_locks::revocation::subject_key(&grant.username),
    });
    let issued = ca
        .issue_tls(TlsCertReq {
            operation_id: "workforce-signed-resource".into(),
            actor: grant.username.clone(),
            username: grant.username,
            roles: grant.roles,
            traits: BTreeMap::new(),
            cluster: "cluster".into(),
            ttl: Duration::from_secs(300),
            expires: Some(SystemTime::now() + Duration::from_secs(300)),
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
            checks: signed_checks,
        })
        .await?;
    let fingerprint = pw_identity::certificate_fingerprint(&pw_ca::pem_to_der(&issued.cert_pem)?);
    let origin = pw_ca::credential_origin(backend.as_ref(), audit.as_ref(), &fingerprint).await?;
    let resource_checks = origin.authority_conditions();
    backend.watermark(&resource_checks).await?;

    snapshot = store
        .change(
            &scope,
            snapshot.revision,
            Change::PutUser(User {
                id: "user-1".into(),
                external_id: "persistent-nameid".into(),
                user_name: "alice".into(),
                active: false,
            }),
            "test",
        )
        .await?;
    assert!(store
        .admit(
            "cluster",
            "connector",
            "https://issuer.example/metadata",
            "saml",
            Some("persistent-nameid"),
            "alice",
        )
        .await
        .is_err());
    assert!(backend.watermark(&resource_checks).await.is_err());

    let mut user = snapshot.users["user-1"].clone();
    user.active = true;
    let active = store
        .change(&scope, snapshot.revision, Change::PutUser(user), "test")
        .await?;
    let mut group = active.groups["group-1"].clone();
    group.members.push("user-1".into());
    store
        .change(&scope, active.revision, Change::PutGroup(group), "test")
        .await?;
    assert!(store
        .admit(
            "cluster",
            "connector",
            &enrollment.issuer,
            "saml",
            Some("persistent-nameid"),
            "alice"
        )
        .await?
        .grant
        .is_some());
    assert!(backend.watermark(&resource_checks).await.is_err());
    Ok(())
}

#[tokio::test]
async fn entra_admission_requires_the_verified_object_id_subject() -> Result<()> {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
    let store = Store::new(backend, audit);
    let scope = Scope {
        cluster: "cluster".into(),
        tenant: "tenant".into(),
        integration: "entra".into(),
    };
    let enrollment = Enrollment {
        scope: scope.clone(),
        connector: "connector".into(),
        issuer: "https://login.microsoftonline.com/tenant/v2.0".into(),
        mode: Mode::Entra,
        lists: vec![List {
            id: "group-object-id".into(),
            title: "Operators".into(),
            roles: vec!["operator".into()],
        }],
    };
    let snapshot = store.enroll(&enrollment, "test").await?;
    let users = BTreeMap::from([(
        "user-object-id".into(),
        User {
            id: "user-object-id".into(),
            external_id: "user-object-id".into(),
            user_name: "entra-user".into(),
            active: true,
        },
    )]);
    let groups = BTreeMap::from([(
        "group-object-id".into(),
        Group {
            id: "group-object-id".into(),
            external_id: Some("group-object-id".into()),
            display_name: "Operators".into(),
            members: vec!["user-object-id".into()],
        },
    )]);
    store
        .publish_graph(
            &scope,
            snapshot.revision,
            users,
            groups,
            i64::MAX,
            "graph-reader",
        )
        .await?;
    let accepted = store
        .admit(
            "cluster",
            "connector",
            &enrollment.issuer,
            "oidc",
            Some("user-object-id"),
            "entra-user",
        )
        .await?;
    assert!(accepted
        .grant
        .is_some_and(|g| g.roles == ["operator"] && g.username != "entra-user"));
    assert!(store
        .admit(
            "cluster",
            "connector",
            &enrollment.issuer,
            "oidc",
            Some("pairwise-subject"),
            "entra-user"
        )
        .await
        .is_err());
    Ok(())
}
