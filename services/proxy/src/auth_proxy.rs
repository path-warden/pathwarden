//! HTTP-aware forwarding of `pathward-auth` connections to the auth service (Requirement 1.4, 2.1-2.2).
//!
//! The auth service has no TLS of its own; the proxy terminates TLS for the `pathward-auth` ALPN and
//! forwards HTTP requests to it. Unlike a raw byte splice, this forwarder is HTTP-aware so it can,
//! per request:
//!   * STRIP any client-supplied `X-Pathward-Verified-Cert` / `X-Pathward-Client-IP` header — a
//!     client must never be able to assert its own identity or source IP; and
//!   * INJECT the values the proxy vouches for: the base64(DER) of the TLS-verified client
//!     certificate (when one was presented and thus CA-verified at the TLS layer) and the real peer
//!     source IP.
//!
//! The auth service trusts those two headers precisely because this forwarder is the only path to it
//! and always strips the inbound copies before injecting the verified values.

use base64::Engine;
use bytes::Bytes;
use http::{HeaderValue, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use pw_errs::{Error, Result};
use pw_identity::{HEADER_CLIENT_IP, HEADER_VERIFIED_CERT};
use std::net::IpAddr;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

/// Serve one terminated-TLS `pathward-auth` client connection, forwarding its HTTP requests to the
/// auth service at `auth_addr` with the trusted identity headers rewritten. `peer_cert_der` is the
/// CA-verified client leaf certificate (if the peer presented one); `peer_ip` is the real source IP.
pub async fn handle_auth_conn<S>(
    client: S,
    auth_addr: &str,
    peer_cert_der: Option<Vec<u8>>,
    peer_ip: Option<IpAddr>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let verified_cert =
        peer_cert_der.map(|der| base64::engine::general_purpose::STANDARD.encode(der));
    let client_ip = peer_ip.map(|ip| ip.to_string());
    let auth_addr = auth_addr.to_string();

    let io = TokioIo::new(client);
    let service = service_fn(move |req: Request<Incoming>| {
        let auth_addr = auth_addr.clone();
        let verified_cert = verified_cert.clone();
        let client_ip = client_ip.clone();
        async move {
            Ok::<_, std::convert::Infallible>(
                forward(
                    req,
                    &auth_addr,
                    verified_cert.as_deref(),
                    client_ip.as_deref(),
                )
                .await,
            )
        }
    });

    hyper::server::conn::http1::Builder::new()
        .serve_connection(io, service)
        .await
        .map_err(|e| Error::unavailable(format!("auth forward serve: {e}")))?;
    Ok(())
}

/// Forward one request, rewriting the trusted headers. Upstream failures become a 502 so the
/// connection service itself never errors (keeping other requests on a keep-alive connection alive).
async fn forward(
    req: Request<Incoming>,
    auth_addr: &str,
    verified_cert: Option<&str>,
    client_ip: Option<&str>,
) -> Response<Full<Bytes>> {
    match forward_inner(req, auth_addr, verified_cert, client_ip).await {
        Ok(resp) => resp,
        Err(e) => {
            tracing::debug!("auth forward: {e}");
            let mut resp = Response::new(Full::new(Bytes::from_static(b"auth upstream error")));
            *resp.status_mut() = StatusCode::BAD_GATEWAY;
            resp
        }
    }
}

async fn forward_inner(
    req: Request<Incoming>,
    auth_addr: &str,
    verified_cert: Option<&str>,
    client_ip: Option<&str>,
) -> Result<Response<Full<Bytes>>> {
    let (mut parts, body) = req.into_parts();

    // Anti-spoof: unconditionally drop any client-supplied trusted headers before injecting ours.
    parts.headers.remove(HEADER_VERIFIED_CERT);
    parts.headers.remove(HEADER_CLIENT_IP);
    if let Some(cert) = verified_cert {
        let v = HeaderValue::from_str(cert)
            .map_err(|e| Error::internal(format!("verified-cert header: {e}")))?;
        parts.headers.insert(HEADER_VERIFIED_CERT, v);
    }
    if let Some(ip) = client_ip {
        let v = HeaderValue::from_str(ip)
            .map_err(|e| Error::internal(format!("client-ip header: {e}")))?;
        parts.headers.insert(HEADER_CLIENT_IP, v);
    }

    let body_bytes = body
        .collect()
        .await
        .map_err(|e| Error::unavailable(format!("read request body: {e}")))?
        .to_bytes();

    let tcp = TcpStream::connect(auth_addr)
        .await
        .map_err(|e| Error::unavailable(format!("dial auth {auth_addr}: {e}")))?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .map_err(|e| Error::unavailable(format!("auth handshake: {e}")))?;
    tokio::spawn(async move {
        if let Err(error) = conn.await {
            tracing::debug!(%error, "auth upstream connection ended with an error");
        }
    });

    let out_req = Request::from_parts(parts, Full::new(body_bytes));
    let resp = sender
        .send_request(out_req)
        .await
        .map_err(|e| Error::unavailable(format!("auth send: {e}")))?;
    let (rparts, rbody) = resp.into_parts();
    let rbytes = rbody
        .collect()
        .await
        .map_err(|e| Error::unavailable(format!("read auth response: {e}")))?
        .to_bytes();
    Ok(Response::from_parts(rparts, Full::new(rbytes)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_test_support::TestResult;
    use std::net::{IpAddr, Ipv4Addr};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// A mock auth upstream that captures the request headers it received and replies 200 with a body
    /// echoing the `x-pathward-verified-cert` and `x-pathward-client-ip` values it saw.
    async fn mock_auth() -> TestResult<(std::net::SocketAddr, tokio::task::JoinHandle<TestResult>)>
    {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await?;
            let mut buf = Vec::new();
            let mut tmp = [0u8; 1024];
            // Read until the header terminator (requests here have no body).
            loop {
                let n = sock.read(&mut tmp).await?;
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let head = String::from_utf8_lossy(&buf).to_lowercase();
            let seen = |name: &str| -> String {
                head.lines()
                    .find_map(|l| l.strip_prefix(&format!("{name}: ")))
                    .unwrap_or("<none>")
                    .trim()
                    .to_string()
            };
            let body = format!(
                "cert={}|ip={}",
                seen("x-pathward-verified-cert"),
                seen("x-pathward-client-ip")
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes()).await?;
            sock.shutdown().await?;
            Ok(())
        });
        Ok((addr, task))
    }

    #[tokio::test]
    async fn strips_forged_headers_and_injects_verified_identity() -> TestResult {
        let (auth, auth_task) = mock_auth().await?;
        let (proxy_side, mut test_side) = tokio::io::duplex(8192);

        let cert_der = vec![0xDE, 0xAD, 0xBE, 0xEF];
        let expected_cert_b64 = base64::engine::general_purpose::STANDARD.encode(&cert_der);
        let real_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));
        let auth_addr = format!("127.0.0.1:{}", auth.port());

        let proxy = tokio::spawn(async move {
            handle_auth_conn(proxy_side, &auth_addr, Some(cert_der), Some(real_ip)).await
        });

        // The client forges both trusted headers; the forwarder must overwrite them.
        let req = "GET /auth/v1/whoami HTTP/1.1\r\n\
                   Host: cluster\r\n\
                   x-pathward-verified-cert: FORGED-CERT\r\n\
                   x-pathward-client-ip: 9.9.9.9\r\n\
                   Content-Length: 0\r\n\
                   Connection: close\r\n\r\n";
        test_side.write_all(req.as_bytes()).await?;

        let mut resp = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            test_side.read_to_end(&mut resp),
        )
        .await??;
        let resp = String::from_utf8_lossy(&resp);

        assert!(
            resp.contains(&format!("cert={expected_cert_b64}")),
            "must inject the verified cert, got: {resp}"
        );
        assert!(
            !resp.contains("FORGED-CERT"),
            "forged cert header must be stripped: {resp}"
        );
        assert!(
            resp.contains("ip=203.0.113.5"),
            "must inject the real client ip: {resp}"
        );
        assert!(
            !resp.contains("9.9.9.9"),
            "forged ip header must be stripped: {resp}"
        );

        proxy.await??;
        auth_task.await??;
        Ok(())
    }

    #[tokio::test]
    async fn no_peer_cert_injects_no_cert_header() -> TestResult {
        let (auth, auth_task) = mock_auth().await?;
        let (proxy_side, mut test_side) = tokio::io::duplex(8192);
        let auth_addr = format!("127.0.0.1:{}", auth.port());

        // Unauthenticated path (e.g. join/ca-certs): no peer cert → no verified-cert header injected,
        // and any client-supplied one is still stripped.
        let proxy =
            tokio::spawn(async move { handle_auth_conn(proxy_side, &auth_addr, None, None).await });

        let req = "GET /auth/v1/ca/certs HTTP/1.1\r\n\
                   Host: cluster\r\n\
                   x-pathward-verified-cert: FORGED-CERT\r\n\
                   Content-Length: 0\r\n\
                   Connection: close\r\n\r\n";
        test_side.write_all(req.as_bytes()).await?;
        let mut resp = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            test_side.read_to_end(&mut resp),
        )
        .await??;
        let resp = String::from_utf8_lossy(&resp);

        assert!(
            resp.contains("cert=<none>"),
            "no cert must be injected when peer presented none: {resp}"
        );
        assert!(
            !resp.contains("FORGED-CERT"),
            "forged cert header must still be stripped: {resp}"
        );

        proxy.await??;
        auth_task.await??;
        Ok(())
    }
}
