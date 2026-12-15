//! Live WI08: real Kubernetes proof, production connector, real Auth router and unmodified SDK.
use super::*;
use pw_backend::Item;
use pw_rbac::workload::{registry, WorkloadIdentityDefinition};
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use serde_json::json;
use std::{path::Path, time::Duration};
use tokio::{net::TcpListener, process::Command};

pub(super) async fn qualify(
    state: &Arc<AuthState>,
    ca: &CertAuthority,
    root: &Path,
    binary: &Path,
) -> TestResult {
    let uid: u32 = String::from_utf8(Command::new("id").arg("-u").output().await?.stdout)?
        .trim()
        .parse()?;
    if uid == 0 {
        return Err("WI08 requires a non-root peer to prove positive admission".into());
    }
    let profile = state
        .workload_bot_profiles
        .values()
        .next()
        .ok_or("no projected profile")?;
    let d: WorkloadIdentityDefinition = serde_json::from_value(
        json!({"kind":"workload_identity","version":"v1","metadata":{"name":"live","labels":{"team":"payments"}},"spec":{"spiffe_id":"spiffe://test/live","recipient":{"kubernetes":{"issuer_profile":profile.name,"namespace":profile.namespace,"service_account":profile.service_account},"unix_uid":uid},"x509":{"max_ttl":"15m"},"jwt":{"max_ttl":"5m","audiences":["ledger"]}}}),
    )?;
    d.validate("test")?;
    state
        .backend
        .create(Item::new(registry::key("live"), serde_json::to_vec(&d)?))
        .await?;
    state
        .backend
        .create(Item::new(
            registry::index(&d.spec.spiffe_id),
            b"live".to_vec(),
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
    let server = ca
        .issue_tls(TlsCertReq {
            host_binding: None,
            operation_id: "wi08-local-server".into(),
            actor: "system".into(),
            expires: None,
            username: "localhost".into(),
            roles: vec!["proxy".into()],
            traits: Default::default(),
            cluster: "test".into(),
            ttl: Duration::from_secs(3600),
            renewable: false,
            bot_name: None,
            pinned_ip: None,
            route_to_app: None,
            route_to_cluster: None,
            bot_instance: None,
            generation: None,
            mfa_verified: false,
            route_to_database: None,
            checks: vec![],
        })
        .await?;
    let roots = ca.ca_certs(CaType::Tls).await?;
    std::fs::write(root.join("ca.pem"), roots.join(""))?;
    let mut trust = rustls::RootCertStore::empty();
    for pem in roots {
        trust.add(CertificateDer::from_pem_slice(pem.as_bytes())?)?;
    }
    let provider = pw_tls::crypto_provider();
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(trust),
        provider.clone(),
    )
    .allow_unauthenticated()
    .build()?;
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![CertificateDer::from_pem_slice(server.cert_pem.as_bytes())?],
            PrivateKeyDer::from_pem_slice(server.key_pem.as_bytes())?,
        )?;
    tls.alpn_protocols = vec![pw_mux::ALPN_AUTH.to_vec()];
    let accept = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let app = router(state.clone());
    let blackhole = root.join("blackhole-auth");
    let task = tokio::spawn(async move {
        while let Ok((tcp, ip)) = listener.accept().await {
            let accept = accept.clone();
            let app = app.clone();
            let blackhole = blackhole.clone();
            tokio::spawn(async move {
                let tls = accept.accept(tcp).await?;
                if blackhole.exists() {
                    std::fs::write(blackhole.with_file_name("blackhole-observed"), b"blocked")?;
                    tokio::time::sleep(Duration::from_secs(40)).await;
                    return Ok::<_, Box<dyn std::error::Error + Send + Sync>>(());
                }
                let peer = pw_identity::TransportContext::from_tls(tls.get_ref().1, Some(ip.ip()))?;
                pw_proxy::auth_proxy::handle_auth_conn(tls, app, peer).await?;
                Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
            });
        }
    });
    let remove_request = root.join("remove-definition");
    let remove_done = root.join("remove-definition.done");
    let replacement_request = root.join("replacement-definition");
    let replacement_done = root.join("replacement-definition.done");
    let mut replacement = d.clone();
    replacement.spec.spiffe_id = "spiffe://test/replaced".into();
    let monitor_backend = state.backend.clone();
    let monitor_request = remove_request.clone();
    let monitor_done = remove_done.clone();
    let replacement_request_task = replacement_request.clone();
    let replacement_done_task = replacement_done.clone();
    let mut monitor = tokio::spawn(async move {
        loop {
            if monitor_request.exists() {
                monitor_backend.delete(&registry::key("live")).await?;
                monitor_backend
                    .delete(&registry::index("spiffe://test/live"))
                    .await?;
                std::fs::write(&monitor_done, b"removed")?;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        loop {
            if replacement_request_task.exists() {
                monitor_backend
                    .create(Item::new(
                        registry::key("live"),
                        serde_json::to_vec(&replacement)?,
                    ))
                    .await?;
                monitor_backend
                    .create(Item::new(
                        registry::index(&replacement.spec.spiffe_id),
                        b"live".to_vec(),
                    ))
                    .await?;
                std::fs::write(&replacement_done_task, b"replaced")?;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    });
    let shared = root.join("run");
    std::fs::create_dir(&shared)?;
    let socket = shared.join("api.sock");
    let connector_config = root.join("connector.json");
    let sdk =
        std::env::var_os("PATHWARD_WI08_CLIENT").ok_or("stock SDK test binary is required")?;
    for mode in ["issuer", "receiver"] {
        let mut peer = json!({"uid":uid,"bundles":true,"validate_audiences":["ledger"]});
        if mode == "issuer" {
            peer["query"] = json!({"name":"live"});
        }
        let config = json!({"proxy_addr":format!("localhost:{port}"),"ca_pem":root.join("ca.pem"),"destination_dir":root.join("agent"),"workload_enrollment":{"binding":"local","join_token_file":root.join("join.jwt"),"issue_token_file":root.join("issue.jwt"),"api":{"socket":socket,"trust_domain":"test","delegated_role":"workload-issuer","peers":[peer]}}});
        std::fs::write(&connector_config, serde_json::to_vec(&config)?)?;
        let mut child = Command::new(binary)
            .args(["workload", "--config"])
            .arg(&connector_config)
            .kill_on_drop(true)
            .spawn()?;
        let sdk_test = Command::new(&sdk)
            .args(["-test.v", "-test.run", "^TestLiveRustEndpoint$"])
            .env("PATHWARD_WI08_SOCKET", &socket)
            .env("PATHWARD_WI08_MODE", mode)
            .env("PATHWARD_WI08_FIXTURE", root)
            .kill_on_drop(true)
            .spawn()?;
        tokio::select! {
            status = child.wait() => {
                return Err(format!("connector exited before {mode} SDK checks: {}", status?).into());
            }
            status = tokio::time::timeout(Duration::from_secs(60), sdk_test.wait_with_output()) => {
                if !status??.status.success() {
                    return Err(format!("stock SDK {mode} checks failed").into());
                }
            }
        }
        child.kill().await?;
        if mode == "issuer" {
            tokio::time::timeout(Duration::from_secs(2), &mut monitor).await???;
        }
    }
    task.abort();
    Ok(())
}
