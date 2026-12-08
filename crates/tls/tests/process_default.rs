use pw_test_support::TestResult;
use rustls::pki_types::PrivatePkcs8KeyDer;
use std::{net::Ipv4Addr, sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

// Separate executable: installing a process-wide provider must not affect other tests.
#[tokio::test]
async fn ordinary_reqwest_client_negotiates_mlkem1024() -> TestResult {
    pw_tls::install_crypto_provider()?;
    let cert = rcgen::generate_simple_self_signed(vec![Ipv4Addr::LOCALHOST.to_string()])?;
    let server = rustls::ServerConfig::builder_with_provider(pw_tls::crypto_provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
        )?;
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .add_root_certificate(reqwest::Certificate::from_der(cert.cert.der())?)
        .build()?;
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let served = tokio::spawn(async move {
        let (stream, _) = listener.accept().await?;
        let mut tls = tokio_rustls::TlsAcceptor::from(Arc::new(server))
            .accept(stream)
            .await?;
        let group = tls
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(|kx| kx.name());
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            header.push(tls.read_u8().await?);
        }
        tls.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            .await?;
        tls.shutdown().await?;
        std::io::Result::Ok(group)
    });
    assert_eq!(
        client
            .get(format!("https://{addr}/"))
            .send()
            .await?
            .status(),
        204
    );
    assert_eq!(served.await??, Some(rustls::NamedGroup::MLKEM1024));
    Ok(())
}
