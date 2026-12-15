//! Runs against the two real projected tokens in the Kubernetes enrollment qualification lane.
use super::*;
use crate::workload_issuer::{issue, Format, WorkloadIssue};
use pw_backend::Item;
use pw_ca::workload::{ActiveSigner, Purpose};
use pw_identity::{AuthContext, TransportContext};
use pw_rbac::workload::{registry, IssuanceQuery, WorkloadIdentityDefinition};
use rcgen::{CertificateParams, KeyPair, PKCS_ML_DSA_87};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

const ACTIVE: &str = "/workload/signers/test/jwt/active";
fn custody_sign(
    signer: &ActiveSigner,
    id: &str,
    audience: &str,
    expires: SystemTime,
) -> pw_errs::Result<Vec<u8>> {
    signer
        .sign_jwt(id, &[audience.to_owned()], expires)
        .map(String::into_bytes)
}
struct Attempt<'a> {
    operation: &'a str,
    uid: u32,
    token: &'a str,
    audience: &'a str,
    expires: SystemTime,
}
async fn attempt(
    state: &AuthState,
    peer: &AuthContext,
    input: Attempt<'_>,
    sign: impl FnOnce() -> pw_errs::Result<Vec<u8>>,
) -> pw_errs::Result<Vec<u8>> {
    let active = state
        .ca
        .active_workload_signer("test", Purpose::Jwt)
        .await?;
    issue(
        state,
        peer,
        WorkloadIssue {
            operation: input.operation,
            query: &IssuanceQuery::Named("api".into()),
            local_peer_uid: input.uid,
            assertion: input.token,
            format: Format::Jwt {
                audiences: &[input.audience.into()],
            },
            requested_expiry: input.expires,
        },
        &active,
        |_, _| sign(),
    )
    .await
}
async fn release_observations(state: &AuthState, release: &str) -> TestResult<(usize, usize)> {
    let events = state
        .audit
        .search(Some("workload.issuer_result_released".into()), 10_000)
        .await?
        .into_iter()
        .filter(|event| event.operation_id == release)
        .count();
    let key = format!(
        "/workload/issuer/results/{:x}",
        Sha256::digest(release.as_bytes())
    );
    let results = match state.backend.get(&key).await {
        Ok(_) => 1,
        Err(pw_errs::Error::NotFound(_)) => 0,
        Err(error) => return Err(error.into()),
    };
    Ok((events, results))
}

fn audit_digest(parts: &[&str]) -> String {
    let mut hash = Sha256::new();
    for part in parts {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part.as_bytes());
    }
    format!("{:x}", hash.finalize())
}

async fn assert_old_revision_witness(
    state: &AuthState,
    release: &str,
    key: &str,
    revision: &str,
) -> TestResult {
    let path = format!(
        "/audit/intents/{}/{}",
        audit_digest(&[release]),
        audit_digest(&["release"])
    );
    let intent = state.backend.get(&path).await?;
    let value: serde_json::Value = serde_json::from_slice(&intent.value)?;
    let witnessed = value
        .get("checks")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|checks| {
            checks.iter().any(|check| {
                check.get("Revision").is_some_and(|entry| {
                    entry.get("key").and_then(serde_json::Value::as_str) == Some(key)
                        && entry.get("revision").and_then(serde_json::Value::as_str)
                            == Some(revision)
                })
            })
        });
    assert!(witnessed, "missing old revision witness for {key}");
    Ok(())
}

async fn deterministic_boundary(
    state: &AuthState,
    child: &TransportContext,
    projection: &str,
    row: Item,
) -> TestResult {
    let peer = required(child.auth_context(), "missing issuer child")?;
    let fingerprint = required(peer.certificate_fingerprint(), "missing child fingerprint")?;
    let mode = std::env::var("PATHWARD_WI11_BOUNDARY")
        .map_err(|_| std::io::Error::other("PATHWARD_WI11_BOUNDARY is required"))?;
    let (authority, format_name) = mode
        .split_once(':')
        .ok_or_else(|| std::io::Error::other("boundary mode must be authority:format"))?;
    if !matches!(authority, "role" | "definition") || !matches!(format_name, "jwt" | "x509") {
        return Err(std::io::Error::other("invalid boundary mode").into());
    }
    let expiry = SystemTime::now() + Duration::from_secs(60);
    let csr_key = KeyPair::generate_for(&PKCS_ML_DSA_87)?;
    let csr = CertificateParams::default()
        .serialize_request(&csr_key)?
        .pem()?;
    let purpose = if format_name == "jwt" {
        Purpose::Jwt
    } else {
        Purpose::X509
    };
    let signer = state.ca.active_workload_signer("test", purpose).await?;
    let original = if authority == "role" {
        state.backend.get("/roles/workload-issuer").await?
    } else {
        row
    };
    let audiences = vec!["ledger".to_string()];
    let format = if format_name == "jwt" {
        Format::Jwt {
            audiences: &audiences,
        }
    } else {
        Format::X509 { csr: &csr }
    };
    let control_operation = format!("wi11-boundary-control-{authority}-{format_name}");
    let bytes = issue(
        state,
        peer,
        WorkloadIssue {
            operation: &control_operation,
            query: &IssuanceQuery::Named("api".into()),
            local_peer_uid: 10001,
            assertion: projection,
            format,
            requested_expiry: expiry,
        },
        &signer,
        |_, _| Ok(b"wi11-inert-callback".to_vec()),
    )
    .await?;
    assert_eq!(bytes, b"wi11-inert-callback");
    let scoped = |id: &str| -> pw_errs::Result<String> {
        Ok(format!(
            "wi-issue:{}",
            pw_ca::canonical_digest(&(fingerprint, id))?
        ))
    };
    let release = scoped(&control_operation)?;
    let (events, results) = release_observations(state, &release).await?;
    assert_eq!((events, results), (1, 1));
    assert_old_revision_witness(state, &release, &original.key, &original.revision).await?;
    println!(
        "WI11_BOUNDARY {}",
        serde_json::json!({"case":"control","format":format_name,"operation_id":release,
            "policy_key":original.key,"signing_revision":original.revision,
            "accepted_events":events,"stored_results":results,"returned_bytes":true})
    );

    let operation = format!("wi11-boundary-{authority}-{format_name}");
    let format = if format_name == "jwt" {
        Format::Jwt {
            audiences: &audiences,
        }
    } else {
        Format::X509 { csr: &csr }
    };
    let callback_reached = Arc::new(AtomicBool::new(false));
    let old_revision = original.revision.clone();
    let backend = state.backend.clone();
    let edit = original.clone();
    let generation_key = "/authority/generation/roles";
    let role_edit = if authority == "role" {
        let mut role = required(
            state.roles.get("workload-issuer").await?,
            "missing test role",
        )?
        .role;
        role.session_ttl = Some(61);
        Some((role, state.backend.get(generation_key).await?.revision))
    } else {
        None
    };
    let old_generation = role_edit.as_ref().map(|(_, rev)| rev.clone());
    let reached = callback_reached.clone();
    let original_revision = old_revision.clone();
    let result = issue(
        state,
        peer,
        WorkloadIssue {
            operation: &operation,
            query: &IssuanceQuery::Named("api".into()),
            local_peer_uid: 10001,
            assertion: projection,
            format,
            requested_expiry: expiry,
        },
        &signer,
        move |_, _| {
            let inert = b"wi11-inert-callback".to_vec();
            reached.store(true, Ordering::SeqCst);
            let runtime = tokio::runtime::Handle::current();
            let changed = std::thread::scope(|scope| {
                scope
                    .spawn(move || {
                        runtime.block_on(async move {
                            if let Some((role, _)) = role_edit {
                                pw_adminops::roles::put(
                                    &state.roles,
                                    &state.audit,
                                    "fixture",
                                    role,
                                    "wi11-boundary-role-edit",
                                    vec![],
                                )
                                .await?;
                                return backend.get(&edit.key).await;
                            }
                            let mut definition: WorkloadIdentityDefinition =
                                serde_json::from_slice(&edit.value).map_err(|_| {
                                    pw_errs::Error::internal("boundary definition decode failed")
                                })?;
                            definition
                                .metadata
                                .labels
                                .insert("wi11-boundary".into(), "edited".into());
                            let value = serde_json::to_vec(&definition).map_err(|_| {
                                pw_errs::Error::internal("boundary definition encode failed")
                            })?;
                            backend.put(Item::new(edit.key, value)).await
                        })
                    })
                    .join()
            })
            .map_err(|_| pw_errs::Error::internal("boundary edit failed"))??;
            if changed.revision == original_revision {
                return Err(pw_errs::Error::internal(
                    "boundary edit did not advance revision",
                ));
            }
            Ok(inert)
        },
    )
    .await;
    assert!(
        callback_reached.load(Ordering::SeqCst),
        "{authority}/{format_name} did not reach callback"
    );
    let conflict_key = match &result {
        Err(pw_errs::Error::AlreadyExists(message)) => message
            .strip_prefix("conditional batch check failed: ")
            .ok_or("not a revision conflict")?,
        Err(error) => {
            return Err(std::io::Error::other(format!(
                "{authority}/{format_name} unexpected release error: {error}"
            ))
            .into())
        }
        Ok(_) => {
            return Err(
                std::io::Error::other("boundary release unexpectedly returned bytes").into(),
            );
        }
    };
    let edited_revision = state.backend.get(&original.key).await?.revision;
    assert_ne!(edited_revision, old_revision);
    let release = scoped(&operation)?;
    assert_old_revision_witness(state, &release, &original.key, &old_revision).await?;
    if conflict_key == generation_key && authority == "role" {
        // An accepted role edit writes both keys in one commit. Neither a generation
        // change on its own nor an unrelated admission conflict is a witness.
        assert_eq!(
            state.backend.get(generation_key).await?.revision,
            edited_revision
        );
        assert_old_revision_witness(
            state,
            &release,
            generation_key,
            required(old_generation.as_deref(), "missing role generation")?,
        )
        .await?;
    } else {
        assert_eq!(conflict_key, original.key);
    }
    let (events, results) = release_observations(state, &release).await?;
    assert_eq!((events, results), (0, 0));
    println!(
        "WI11_BOUNDARY {}",
        serde_json::json!({"case":authority,"format":format_name,"operation_id":release,
            "policy_key":original.key,"accepted_events":events,"stored_results":results,"returned_bytes":false,
            "conflict":conflict_key,"signing_revision":old_revision,"edited_revision":edited_revision})
    );
    Ok(())
}
pub(super) async fn qualify(
    state: &Arc<AuthState>,
    ca: &CertAuthority,
    parent: &TransportContext,
    pod: &str,
    projection: &str,
    wrong: &str,
    other_pod: &str,
) -> TestResult<TransportContext> {
    let profile = required(
        state.workload_bot_profiles.values().next(),
        "missing test profile",
    )?;
    let d: WorkloadIdentityDefinition = serde_json::from_value(
        json!({"kind":"workload_identity","version":"v1","metadata":{"name":"api","labels":{"team":"payments"}},"spec":{"spiffe_id":"spiffe://test/payments/api","recipient":{"kubernetes":{"issuer_profile":profile.name,"namespace":profile.namespace,"service_account":profile.service_account},"unix_uid":10001},"x509":{"max_ttl":"15m"},"jwt":{"max_ttl":"5m","audiences":["ledger"]}}}),
    )?;
    d.validate("test")?;
    let row = state
        .backend
        .create(Item::new(registry::key("api"), serde_json::to_vec(&d)?))
        .await?;
    let owner = state
        .backend
        .create(Item::new(
            registry::index(&d.spec.spiffe_id),
            b"api".to_vec(),
        ))
        .await?;
    let mut ledger = d.clone();
    ledger.metadata.name = "ledger".into();
    ledger.spec.spiffe_id = "spiffe://test/ledger".into();
    ledger.spec.recipient.unix_uid = 10002;
    ledger.validate("test")?;
    state
        .backend
        .create(Item::new(
            registry::key("ledger"),
            serde_json::to_vec(&ledger)?,
        ))
        .await?;
    state
        .backend
        .create(Item::new(
            registry::index(&ledger.spec.spiffe_id),
            b"ledger".to_vec(),
        ))
        .await?;
    state
        .backend
        .create(Item::new(
            "/workload_identity/trust_domain",
            b"test".to_vec(),
        ))
        .await?;
    state
        .backend
        .create(Item::new("/workload_identity/enabled", br#""pending""#))
        .await?;
    ca.init_workload_signers("test").await?;
    let key = state.backend.get(ACTIVE).await?;
    let kp = KeyPair::generate_for(&PKCS_ML_DSA_87)?;
    let csr = CertificateParams::default().serialize_request(&kp)?.pem()?;
    let request = |transport: &TransportContext| -> TestResult<_> {
        let mut r = post(
            "/auth/v1/workload/delegate",
            json!({"binding":"local","pod_uid":pod,"operation_id":"integration-child","delegated_role":"workload-issuer","csr_pem":csr}),
        )?;
        r.extensions_mut().insert(transport.clone());
        Ok(r)
    };
    let browser = verified_cert(ca, "alice", vec!["admin".into()], false, None).await?;
    // Even a cluster-issued certificate with the reserved role is not an accepted issuer grant.
    let unbound = verified_cert(
        ca,
        "payments",
        vec![pw_identity::WORKLOAD_ISSUER_ROLE.into()],
        false,
        None,
    )
    .await?;
    let mut svid = CertificateParams::default();
    svid.subject_alt_names.push(rcgen::SanType::URI(
        "spiffe://test/payments/api".try_into()?,
    ));
    let foreign_key = KeyPair::generate_for(&PKCS_ML_DSA_87)?;
    let foreign_cert = svid.self_signed(&foreign_key)?;
    assert!(
        transport_from_pair(ca, &foreign_cert.pem(), &foreign_key.serialize_pem())
            .await
            .is_err()
    );
    let relay = verified_cert(ca, "relay", vec!["relay".into()], false, None).await?;
    for ordinary in [&browser, &relay] {
        assert!(send(state, request(ordinary)?).await?.0.is_client_error());
    }
    let (status, body) = send(state, request(parent)?).await?;
    assert_eq!(
        status,
        StatusCode::OK,
        "issuer delegation: {}",
        String::from_utf8_lossy(&body)
    );
    let response: serde_json::Value = serde_json::from_slice(&body)?;
    let transport = transport_from_pair(
        ca,
        required(response["cert_pem"].as_str(), "missing issuer cert")?,
        &kp.serialize_pem(),
    )
    .await?;
    let child = required(transport.auth_context(), "missing child transport")?;
    // The real delegated holder can issue, but cannot change its source policy,
    // even using a well-formed definition inside the issuer's label scope.
    let mut escalated = d.clone();
    escalated.metadata.name = "issuer-self-created".into();
    let mut edit = post(
        "/auth/v1/workload/identities",
        serde_json::to_value(escalated)?,
    )?;
    edit.extensions_mut().insert(transport.clone());
    assert_eq!(send(state, edit).await?.0, StatusCode::FORBIDDEN);
    if std::env::var_os("PATHWARD_WI11_BOUNDARY").is_some() {
        deterministic_boundary(state, &transport, projection, row).await?;
        return Ok(transport);
    }
    if std::env::var("PATHWARD_WI04_RACE").as_deref() == Ok("rotation") {
        super::workload_control::qualify_rotation(
            state, &browser, &transport, projection, other_pod,
        )
        .await?;
        return Ok(transport);
    }
    let mut ordinary = post("/auth/v1/issue/tls", json!({"renew":true}))?;
    ordinary.extensions_mut().insert(transport.clone());
    assert!(send(state, ordinary).await?.0.is_client_error());
    let ttl = if std::env::var_os("PATHWARD_WI11_CHECK_EXPIRY").is_some() {
        10
    } else {
        60
    };
    let expiry = SystemTime::now() + Duration::from_secs(ttl);
    let input = |operation, uid, token, audience| Attempt {
        operation,
        uid,
        token,
        audience,
        expires: expiry,
    };
    let active = ca.active_workload_signer("test", Purpose::Jwt).await?;
    let signer_id = d.spec.spiffe_id.clone();
    let sign = || custody_sign(&active, &signer_id, "ledger", expiry);
    let endpoint_request = |operation: &str, query: serde_json::Value| -> TestResult<_> {
        let mut request = post(
            "/auth/v1/workload/issue",
            json!({
                "operation_id": operation,
                "query": query,
                "assertion_jwt": projection,
                "local_peer_uid": 10001,
                "profile": {"jwt": {"audiences": ["ledger"]}},
                "requested_expiry": expiry,
            }),
        )?;
        request.extensions_mut().insert(transport.clone());
        Ok(request)
    };
    let fixture = std::env::var_os("PATHWARD_WI06_FIXTURE_DIR").map(std::path::PathBuf::from);
    let denied = endpoint_request("wrong-recipient", json!({"name":"ledger"}))?;
    assert_eq!(send(state, denied).await?.0, StatusCode::FORBIDDEN);
    assert!(!state
        .audit
        .search(Some("workload.issue_denied".into()), 1)
        .await?
        .is_empty());
    for (operation, query) in [
        ("endpoint-named", json!({"name": "api"})),
        ("endpoint-selector", json!({"labels": {"team": "payments"}})),
    ] {
        let (status, body) = send(state, endpoint_request(operation, query)?).await?;
        assert_eq!(status, StatusCode::OK, "workload issue endpoint: {body:?}");
        let response: serde_json::Value = serde_json::from_slice(&body)?;
        assert_eq!(response["credentials"].as_array().map(Vec::len), Some(1));
        assert!(response["credentials"][0]["spiffe_id"].as_str().is_some());
        assert!(response["credentials"][0]["credential"].as_str().is_some());
        assert!(!response["expires_at"].is_null());
        if operation == "endpoint-named" {
            if let Some(dir) = &fixture {
                std::fs::write(
                    dir.join("jwt.txt"),
                    response["credentials"][0]["credential"]
                        .as_str()
                        .ok_or("missing jwt")?,
                )?;
            }
        }
    }
    for (name, file, uid, expected) in [
        ("api", "payments", 10001, &d.spec.spiffe_id),
        ("ledger", "ledger", 10002, &ledger.spec.spiffe_id),
    ] {
        let key = KeyPair::generate_for(&PKCS_ML_DSA_87)?;
        let csr = CertificateParams::default()
            .serialize_request(&key)?
            .pem()?;
        let mut req = post(
            "/auth/v1/workload/issue",
            json!({
                "operation_id": format!("endpoint-x509-{name}"), "query":{"name":name},
                "assertion_jwt":projection, "local_peer_uid":uid, "profile":{"x509":{"csr_pem":csr}},
                "requested_expiry":expiry
            }),
        )?;
        req.extensions_mut().insert(transport.clone());
        let (status, body) = send(state, req).await?;
        assert_eq!(status, StatusCode::OK, "X.509 issuance for {name}");
        let response: pw_authclient::workload_svid::IssueResponse = serde_json::from_slice(&body)?;
        let [cred] = response.credentials.as_slice() else {
            return Err("unexpected X.509 response count".into());
        };
        assert_eq!(&cred.spiffe_id, expected);
        assert!(
            transport_from_pair(ca, &cred.credential, &key.serialize_pem())
                .await
                .is_err()
        );
        if let Some(dir) = &fixture {
            std::fs::write(dir.join(format!("{file}.pem")), &cred.credential)?;
            std::fs::write(dir.join(format!("{file}-key.pem")), key.serialize_pem())?;
        }
    }
    let mut bundle = http::Request::builder()
        .method("GET")
        .uri("/auth/v1/workload/bundles/test")
        .body(axum::body::Body::empty())?;
    bundle.extensions_mut().insert(transport.clone());
    let (status, body) = send(state, bundle).await?;
    assert_eq!(status, StatusCode::OK, "workload bundle endpoint: {body:?}");
    if let Some(dir) = &fixture {
        // Same signer and audience, different authorized UID and subject. The
        // independent receiver must reject this valid JWT on caller policy.
        let mut req = post(
            "/auth/v1/workload/issue",
            json!({
                "operation_id":"endpoint-jwt-ledger", "query":{"name":"ledger"},
                "assertion_jwt":projection, "local_peer_uid":10002,
                "profile":{"jwt":{"audiences":["ledger"]}}, "requested_expiry":expiry
            }),
        )?;
        req.extensions_mut().insert(transport.clone());
        let (status, payload) = send(state, req).await?;
        assert_eq!(status, StatusCode::OK);
        let issued: pw_authclient::workload_svid::IssueResponse = serde_json::from_slice(&payload)?;
        let [credential] = issued.credentials.as_slice() else {
            return Err("expected one ledger JWT".into());
        };
        assert_eq!(credential.spiffe_id, ledger.spec.spiffe_id);
        std::fs::write(dir.join("ledger.jwt"), &credential.credential)?;
        std::fs::write(dir.join("bundle.json"), &body)?;
        std::fs::write(
            dir.join("cluster-ca.pem"),
            ca.ca_certs(pw_ca::CaType::Tls).await?.join(""),
        )?;
    }
    let bundle: serde_json::Value = serde_json::from_slice(&body)?;
    assert!(bundle
        .get("keys")
        .and_then(serde_json::Value::as_array)
        .is_some());
    let mut denied_bundle = http::Request::builder()
        .method("GET")
        .uri("/auth/v1/workload/bundles/test")
        .body(axum::body::Body::empty())?;
    denied_bundle.extensions_mut().insert(parent.clone());
    assert!(send(state, denied_bundle).await?.0.is_client_error());
    let first = attempt(
        state,
        child,
        input("response-loss", 10001, projection, "ledger"),
        sign,
    )
    .await?;
    assert_eq!(
        first,
        attempt(
            state,
            child,
            input("response-loss", 10001, projection, "ledger"),
            || Err(pw_errs::Error::internal("unexpected signing on replay"))
        )
        .await?
    );
    for (uid, token, aud) in [
        (0, projection, "ledger"),
        (999, projection, "ledger"),
        (10001, wrong, "ledger"),
        (10001, other_pod, "ledger"),
        (10001, projection, "payroll"),
    ] {
        assert!(
            attempt(state, child, input("forbidden", uid, token, aud), sign)
                .await
                .is_err()
        );
    }
    for unauthorized in [parent, &relay, &browser, &unbound] {
        assert!(attempt(
            state,
            required(unauthorized.auth_context(), "missing peer")?,
            input("ordinary", 10001, projection, "ledger"),
            sign
        )
        .await
        .is_err());
    }
    // Each destructive authority change gets its own enrolled replica fixture. Rewriting
    // identical bytes at a new revision must fence a signature just as deletion would.
    let principal = required(parent.auth_context(), "missing parent transport")?;
    let cert = required(principal.certificate(), "missing parent certificate")?;
    let instance = required(cert.bot_instance.as_ref(), "missing instance")?;
    let fp = required(child.certificate_fingerprint(), "missing child fingerprint")?;
    let origin = pw_ca::credential_origin(state.backend.as_ref(), state.audit.as_ref(), fp).await?;
    let target = std::env::var("PATHWARD_WI04_RACE").ok();
    let mutations = match target.as_deref() {
        None => vec![(key, "race-signer")],
        Some(case) => {
            if case == "owner" || case == "definition" {
                vec![(if case == "owner" { owner } else { row }, case)]
            } else {
                let key = match case {
                    "bot" => pw_credentials::bot_key("payments"),
                    "instance" => pw_credentials::bot_instance_key("payments", instance),
                    "binding" => format!("/workload_identity/k8s_profiles/{}", profile.name),
                    "claim" => crate::workload_enrollment::enrollment_key(&profile.name, pod),
                    "role" => "/roles/workload-issuer".into(),
                    "lock" => "/locks/payments".into(),
                    "epoch" => pw_locks::revocation::subject_key("payments"),
                    "child" => format!("/workload/issuer-children/{fp}"),
                    "grant" => format!("/workload/delegations/{}", origin.operation_id),
                    _ => return Err("unknown WI04 race".into()),
                };
                let item = match state.backend.get(&key).await {
                    Ok(item) => item,
                    Err(pw_errs::Error::NotFound(_)) if case == "lock" => Item::new(
                        key,
                        serde_json::to_vec(&pw_locks::Lock::new("payments", "qualification"))?,
                    ),
                    Err(pw_errs::Error::NotFound(_)) if case == "epoch" => Item::new(key, vec![]),
                    Err(e) => return Err(e.into()),
                };
                vec![(item, case)]
            }
        }
    };
    for (old, operation) in mutations {
        let mut reached_signer = false;
        let change = || {
            let signed = sign()?;
            reached_signer = true;
            let backend = state.backend.clone();
            let runtime = tokio::runtime::Handle::current();
            std::thread::scope(|s| {
                s.spawn(move || runtime.block_on(backend.put(Item::new(old.key, old.value))))
                    .join()
            })
            .map_err(|_| pw_errs::Error::internal("test writer failed"))??;
            Ok(signed)
        };
        assert!(attempt(
            state,
            child,
            input(operation, 10001, projection, "ledger"),
            change
        )
        .await
        .is_err());
        assert!(reached_signer, "race {operation} did not reach signing");
        assert!(attempt(
            state,
            child,
            input("response-loss", 10001, projection, "ledger"),
            sign
        )
        .await
        .is_err());
    }
    Ok(transport)
}
pub(super) async fn obsolete(state: &AuthState, child: &TransportContext) -> TestResult {
    let peer = required(child.auth_context(), "missing obsolete child")?;
    // Check the child itself, independently of the signer's deliberately corrupted
    // revision in the signer-race lane.
    assert!(crate::workload_issuer::admit_child(state, peer)
        .await
        .is_err());
    Ok(())
}
