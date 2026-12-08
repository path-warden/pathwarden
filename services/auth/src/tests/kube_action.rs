use super::*;
use ring::signature::{Ed25519KeyPair, KeyPair};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn approved_kube_leaf(
    state: &Arc<AuthState>,
    ca: &CertAuthority,
    native: &pw_identity::TransportContext,
    key: &str,
) -> TestResult<pw_identity::TransportContext> {
    let signer = Ed25519KeyPair::from_seed_unchecked(&[37; 32]).map_err(|_| "requester key")?;
    let intent = pw_authclient::NativeActionRequest {
        target_digest: pw_ca::canonical_digest(&"workloads")?,
        action_digest: pw_ca::canonical_digest(&("kubernetes.connect", 60_u64))?,
        context: "kubernetes".into(),
        kind: "kubernetes".into(),
        requester_key: hex::encode(signer.public_key().as_ref()),
        operation_id: Some(headless::native_operation(
            native.source_binding(),
            "kubeconfig",
            key,
        )),
        ttl_secs: 60,
    };
    let mut start = post(
        "/auth/v1/actions/native/start",
        serde_json::to_value(&intent)?,
    )?;
    start.extensions_mut().insert(native.clone());
    let (status, body) = send(state, start).await?;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let challenge: pw_authclient::NativeActionStart = serde_json::from_slice(&body)?;
    let sig = signer.sign(&pw_authclient::Client::verify_native_signing_payload(
        &challenge, &intent,
    )?);
    pw_adminops::actions::approve_provider(
        &state.backend,
        &challenge.id,
        &pw_sso::registry::FreshAuthentication {
            username: "alice".into(),
            subject_binding: "work|alice".into(),
        },
        vec![],
    )
    .await?;
    let mut changed = post_with_key(
        "/kube/v1/kubeconfig",
        key,
        serde_json::json!({
            "ttl_secs": 120, "challenge_id": challenge.id, "requester_signature": sig.as_ref(),
        }),
    )?;
    changed.extensions_mut().insert(native.clone());
    assert_eq!(send(state, changed).await?.0, StatusCode::FORBIDDEN);
    let mut issue = post_with_key(
        "/kube/v1/kubeconfig",
        key,
        serde_json::json!({
            "ttl_secs": 60, "challenge_id": challenge.id, "requester_signature": sig.as_ref(),
        }),
    )?;
    issue.extensions_mut().insert(native.clone());
    let (status, body) = send(state, issue).await?;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let response: KubeconfigResp = serde_json::from_slice(&body)?;
    verified_identity(
        ca,
        &response.credentials.cert_pem,
        &response.credentials.key_pem,
    )
    .await
}

#[tokio::test]
async fn kube_action_forwards_only_one_connection_to_the_approved_target() -> TestResult {
    let (state, ca, native, session) = headless::native_fixture().await?;
    let leaf = approved_kube_leaf(&state, &ca, &native, "kube-op").await?;
    let context = leaf.auth_context().ok_or("missing verified leaf")?;
    assert!(state.checker.check_unlabelled_kube_relay(context.identity()).await.is_err());
    let authorizer = |name: &str| pw_kube::KubeAuthorizer {
        backend: state.backend.clone(),
        audit: state.audit.clone(),
        roles: state.roles.clone(),
        locks: state.locks.clone(),
        cluster: pw_rbac::KubeCluster {
            name: name.into(),
            labels: [("name".into(), name.into())].into(),
        },
        role_kube_groups: Default::default(),
    };
    assert!(authorizer("other")
        .authorize_connection(context)
        .await
        .is_err());
    let allowed = Arc::new(authorizer("workloads"));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?.to_string();
    let runtime = pw_session::guard::SessionRuntime::new(state.backend.clone());
    let (mut client, server) = tokio::io::duplex(8192);
    let serve = pw_kube::serve_kube_transport(server, &leaf, allowed.clone(), &runtime, addr, None);
    let traffic = async move {
        client
            .write_all(b"GET /api HTTP/1.1\r\nHost: kube\r\nContent-Length: 0\r\n\r\n")
            .await?;
        let (stream, _) = listener.accept().await?;
        let mut upstream = tokio::io::BufReader::new(stream);
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            if tokio::io::AsyncBufReadExt::read_until(&mut upstream, b'\n', &mut head).await? == 0 {
                return Err(std::io::Error::other("truncated upstream request"));
            }
        }
        assert!(String::from_utf8_lossy(&head)
            .to_lowercase()
            .contains("impersonate-user: alice\r\n"));
        upstream
            .get_mut()
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await?;
        let mut client = tokio::io::BufReader::new(client);
        let mut response_head = Vec::new();
        while !response_head.ends_with(b"\r\n\r\n") {
            if tokio::io::AsyncBufReadExt::read_until(&mut client, b'\n', &mut response_head).await? == 0 {
                return Err(std::io::Error::other("truncated proxy response"));
            }
        }
        let mut body = [0; 2];
        client.read_exact(&mut body).await?;
        assert_eq!(&body, b"ok");
        Ok::<_, std::io::Error>(())
    };
    let (served, received) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(serve, traffic)
    })
    .await?;
    served?;
    received?;
    runtime.shutdown().await?;
    assert!(allowed.authorize_connection(context).await.is_err());

    let unused = approved_kube_leaf(&state, &ca, &native, "unused-kube-op").await?;
    state.web_sessions.revoke(native.auth_context().ok_or("missing device context")?, &session).await?;
    assert!(allowed.authorize_connection(unused.auth_context().ok_or("missing second leaf")?).await.is_err());
    Ok(())
}
