//! Browser web ingress bridge (specs/admin-console-completion; Requirement 4).
//!
//! The proxy terminates TLS and, for the browser (`h2`/`http/1.1`) ALPN, hands the connection to the
//! unified Axum web app built in `pw-webadmin` (login/portal/SSO always; the admin console merged in
//! when enabled). The bespoke single-shot responder that used to live here is retired: this module is
//! now just the bridge — read one HTTP/1.1 request off the terminated TLS stream, run it through the
//! injected `axum::Router` via a `tower` oneshot, and write the response back with `Connection: close`.

use pw_errs::{Error, Result};
use pw_identity::TransportContext;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Serve one HTTP/1.1 request from the browser over terminated TLS.
pub async fn serve_web<S>(
    mut stream: S,
    web: Option<axum::Router>,
    transport: TransportContext,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // Read the request head (until the blank line).
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = stream
            .read(&mut byte)
            .await
            .map_err(|e| Error::unavailable(format!("web read: {e}")))?;
        if n == 0 {
            return Ok(());
        }
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
        if head.len() > 16 * 1024 {
            break;
        }
    }

    let text = String::from_utf8_lossy(&head);
    let mut request_parts = text.lines().next().unwrap_or("").split_whitespace();
    let method = request_parts.next().unwrap_or("GET").to_string();
    let path = request_parts.next().unwrap_or("/").to_string();

    let Some(router) = web else {
        return write_simple(
            &mut stream,
            503,
            "Service Unavailable",
            "web app not configured",
        )
        .await;
    };

    // Read the request body if present, then bridge to the axum app. The body length is bounded by a
    // hard cap so an attacker-controlled `Content-Length` cannot drive an unbounded allocation
    // (login forms and admin JSON are tiny); an over-large request is rejected without allocating.
    let content_length = match header_value(&text, "content-length") {
        Some(value) => value
            .trim()
            .parse::<usize>()
            .map_err(|e| Error::bad_parameter(format!("invalid content-length: {e}")))?,
        None => 0,
    };
    if content_length > MAX_BODY_BYTES {
        return write_simple(
            &mut stream,
            413,
            "Payload Too Large",
            "request body too large",
        )
        .await;
    }
    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        stream
            .read_exact(&mut body)
            .await
            .map_err(|e| Error::unavailable(format!("web body read: {e}")))?;
    }
    bridge(&mut stream, router, &method, &path, &text, body, transport).await
}

/// Maximum browser request body the ingress will buffer (1 MiB). Caps allocation from a client's
/// `Content-Length`; the admin console only ever sends small forms/JSON.
const MAX_BODY_BYTES: usize = 1024 * 1024;

/// Find a request header value (case-insensitive) in the raw request head.
fn header_value(head: &str, name: &str) -> Option<String> {
    head.lines().skip(1).find_map(|line| {
        let (k, v) = line.split_once(':')?;
        if k.trim().eq_ignore_ascii_case(name) {
            Some(v.trim().to_string())
        } else {
            None
        }
    })
}

/// Parse request headers (everything after the request line) into name/value pairs.
fn parse_headers(head: &str) -> Vec<(String, String)> {
    head.lines()
        .skip(1)
        .take_while(|l| !l.is_empty())
        .filter_map(|line| {
            let (k, v) = line.split_once(':')?;
            Some((k.trim().to_string(), v.trim().to_string()))
        })
        .collect()
}

/// Bridge a request into the axum `router` via a oneshot `tower` call, then write the response back
/// over the stream with `Connection: close`.
async fn bridge<S>(
    stream: &mut S,
    router: axum::Router,
    method: &str,
    path: &str,
    head: &str,
    body: Vec<u8>,
    transport: TransportContext,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    use tower::ServiceExt;

    let mut builder = http::Request::builder().method(method).uri(path);
    for (k, v) in parse_headers(head) {
        if k.eq_ignore_ascii_case("connection")
            || k.eq_ignore_ascii_case("content-length")
            || k.eq_ignore_ascii_case(pw_identity::HEADER_VERIFIED_CERT)
            || k.eq_ignore_ascii_case(pw_identity::HEADER_CLIENT_IP)
        {
            continue;
        }
        builder = builder.header(k, v);
    }
    let mut req = builder
        .body(axum::body::Body::from(body))
        .map_err(|e| Error::internal(format!("web request build: {e}")))?;
    req.extensions_mut().insert(transport);

    let resp = router
        .oneshot(req)
        .await
        .map_err(|e| Error::internal(format!("web route: {e}")))?;

    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = axum::body::to_bytes(resp.into_body(), 8 * 1024 * 1024)
        .await
        .map_err(|e| Error::internal(format!("web body: {e}")))?;

    let reason = status.canonical_reason().unwrap_or("");
    let mut out = format!(
        "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        status.as_u16(),
        reason,
        bytes.len()
    );
    for (name, value) in headers.iter() {
        if name == http::header::CONTENT_LENGTH || name == http::header::CONNECTION {
            continue;
        }
        match value.to_str() {
            Ok(v) => out.push_str(&format!("{}: {}\r\n", name.as_str(), v)),
            Err(error) => {
                tracing::debug!(%error, header = %name, "omitting non-text response header")
            }
        }
    }
    out.push_str("\r\n");
    stream
        .write_all(out.as_bytes())
        .await
        .map_err(|e| Error::unavailable(format!("web head write: {e}")))?;
    stream
        .write_all(&bytes)
        .await
        .map_err(|e| Error::unavailable(format!("web body write: {e}")))?;
    stream
        .shutdown()
        .await
        .map_err(|e| Error::unavailable(format!("web shutdown: {e}")))?;
    Ok(())
}

/// Write a minimal plain-text HTTP/1.1 response (used when no web app is configured).
async fn write_simple<S>(stream: &mut S, code: u16, reason: &str, body: &str) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    let out = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(out.as_bytes())
        .await
        .map_err(|e| Error::unavailable(format!("web write: {e}")))?;
    stream
        .shutdown()
        .await
        .map_err(|e| Error::unavailable(format!("web shutdown: {e}")))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_test_support::TestResult;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::{ClientConfig, RootCertStore, ServerConfig};
    async fn anonymous_transport() -> TestResult<TransportContext> {
        let cert = rcgen::generate_simple_self_signed(vec!["web.test".to_string()])?;
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let mut roots = RootCertStore::empty();
        roots.add(cert_der.clone())?;
        let client = ClientConfig::builder_with_provider(pw_tls::crypto_provider())
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let server = ServerConfig::builder_with_provider(pw_tls::crypto_provider())
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(
                vec![cert_der],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der())),
            )?;
        pw_test_support::transport_context(server, client, "web.test", None).await
    }
    #[tokio::test]
    async fn bridges_request_into_router() -> TestResult {
        let router = axum::Router::new().route("/web/login", axum::routing::get(|| async { "ok" }));
        let (client, server) = tokio::io::duplex(8192);
        let transport = anonymous_transport().await?;
        let server_task =
            tokio::spawn(async move { serve_web(server, Some(router), transport).await });
        let mut client = client;
        client
            .write_all(b"GET /web/login HTTP/1.1\r\nHost: x\r\n\r\n")
            .await?;
        let mut buf = Vec::new();
        client.read_to_end(&mut buf).await?;
        assert!(String::from_utf8_lossy(&buf).starts_with("HTTP/1.1 200"));
        server_task.await??;
        Ok(())
    }
    #[tokio::test]
    async fn posts_body_through_to_router() -> TestResult {
        let router = axum::Router::new().route(
            "/web/login",
            axum::routing::post(|body: String| async move { format!("got:{body}") }),
        );
        let (client, server) = tokio::io::duplex(8192);
        let transport = anonymous_transport().await?;
        let server_task =
            tokio::spawn(async move { serve_web(server, Some(router), transport).await });
        let mut client = client;
        client
            .write_all(b"POST /web/login HTTP/1.1\r\nHost: x\r\nContent-Length: 9\r\n\r\nuser=root")
            .await?;
        let mut buf = Vec::new();
        client.read_to_end(&mut buf).await?;
        assert!(String::from_utf8_lossy(&buf).contains("got:user=root"));
        server_task.await??;
        Ok(())
    }
    #[tokio::test]
    async fn oversized_content_length_is_rejected_without_allocating() -> TestResult {
        let router =
            axum::Router::new().route("/web/login", axum::routing::post(|| async { "ok" }));
        let (client, server) = tokio::io::duplex(8192);
        let transport = anonymous_transport().await?;
        let server_task =
            tokio::spawn(async move { serve_web(server, Some(router), transport).await });
        let mut client = client;
        client
            .write_all(b"POST /web/login HTTP/1.1\r\nHost: x\r\nContent-Length: 4000000000\r\n\r\n")
            .await?;
        let mut buf = Vec::new();
        client.read_to_end(&mut buf).await?;
        assert!(String::from_utf8_lossy(&buf).starts_with("HTTP/1.1 413"));
        server_task.await??;
        Ok(())
    }
    #[tokio::test]
    async fn no_web_app_returns_503() -> TestResult {
        let (client, server) = tokio::io::duplex(8192);
        let transport = anonymous_transport().await?;
        let server_task = tokio::spawn(async move { serve_web(server, None, transport).await });
        let mut client = client;
        client
            .write_all(b"GET /web/login HTTP/1.1\r\nHost: x\r\n\r\n")
            .await?;
        let mut buf = Vec::new();
        client.read_to_end(&mut buf).await?;
        assert!(String::from_utf8_lossy(&buf).starts_with("HTTP/1.1 503"));
        server_task.await??;
        Ok(())
    }
}
