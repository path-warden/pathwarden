//! HTTP reverse-proxy with JWT injection for `http://` apps (design.md §3.10; Requirement 13.3).
//!
//! For HTTP applications the relay does not raw-bridge bytes — it terminates HTTP/1.1, injects a
//! short-lived app JWT ([`JWT_HEADER`]) plus `X-Forwarded-*` headers on **every** request, and
//! forwards to the upstream, streaming the response back. Injecting per request (not once per
//! connection) ensures keep-alive requests stay authenticated.
//!
//! Before injecting, any inbound copy of the headers the relay is responsible for is stripped, so a
//! client cannot spoof the JWT assertion or the forwarding metadata (Requirement 5.3).
//!
//! This is a focused HTTP/1.1 implementation (Content-Length framed bodies, the common app case).

use pw_errs::{Error, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

const HEADER_END: &[u8] = b"\r\n\r\n";
/// The single, pathwarden-branded identity-assertion header name (Requirement 5.2, 5.5).
pub const JWT_HEADER: &str = "Pathward-Jwt-Assertion";

/// Headers the relay owns and therefore strips from inbound requests before injecting its own, so a
/// client cannot spoof them (Requirement 5.3).
const RESERVED_HEADERS: &[&str] = &[
    JWT_HEADER,
    "X-Forwarded-Host",
    "X-Forwarded-Proto",
    "X-Forwarded-For",
];

/// Read one HTTP message (head + Content-Length-framed body) from `r`. Returns `None` on clean EOF
/// before any bytes (connection closed between requests).
async fn read_message<R: AsyncRead + Unpin>(r: &mut R) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    // Read until the blank line terminating the headers.
    loop {
        let n = r
            .read(&mut byte)
            .await
            .map_err(|e| Error::unavailable(format!("http read: {e}")))?;
        if n == 0 {
            if head.is_empty() {
                return Ok(None);
            }
            return Err(Error::bad_parameter("http: connection closed mid-headers"));
        }
        head.push(byte[0]);
        if head.ends_with(HEADER_END) {
            break;
        }
        if head.len() > 64 * 1024 {
            return Err(Error::bad_parameter("http: headers too large"));
        }
    }

    let content_length = content_length(&head);
    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        r.read_exact(&mut body)
            .await
            .map_err(|e| Error::unavailable(format!("http body read: {e}")))?;
    }
    Ok(Some((head, body)))
}

/// Parse the `Content-Length` header value (case-insensitive); 0 if absent.
fn content_length(head: &[u8]) -> usize {
    let text = String::from_utf8_lossy(head);
    for line in text.split("\r\n") {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                return value.trim().parse::<usize>().unwrap_or(0);
            }
        }
    }
    0
}

/// Remove any inbound occurrences of the `reserved` header names from `head` (case-insensitive), so a
/// client cannot spoof headers the relay is responsible for setting (Requirement 5.3). The request
/// line and the terminating blank line (which have no `:`-delimited name) are preserved.
fn strip_headers(head: &[u8], reserved: &[&str]) -> Vec<u8> {
    let text = String::from_utf8_lossy(head);
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive("\r\n") {
        let name = line.split_once(':').map(|(n, _)| n.trim());
        let is_reserved = name
            .map(|n| reserved.iter().any(|r| n.eq_ignore_ascii_case(r)))
            .unwrap_or(false);
        if !is_reserved {
            out.push_str(line);
        }
    }
    out.into_bytes()
}

/// The value of the request's `Host` header, if present.
fn request_host(head: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(head);
    for line in text.split("\r\n") {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("host") {
                return Some(value.trim().to_string());
            }
        }
    }
    None
}

/// Insert headers (each `Name: Value`) just before the blank line that ends `head`.
fn inject_headers(head: &[u8], extra: &[(&str, &str)]) -> Vec<u8> {
    // `head` ends with "\r\n\r\n"; drop the final "\r\n" so we can append more headers + blank line.
    let trimmed = &head[..head.len().saturating_sub(2)];
    let mut out = trimmed.to_vec();
    for (k, v) in extra {
        out.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out
}

/// Proxy a single request/response with JWT injection. Returns `false` on clean EOF (no more
/// requests), `true` after a request was proxied.
async fn proxy_once<D>(
    downstream: &mut D,
    upstream_addr: &str,
    jwt: &str,
    host: &str,
) -> Result<bool>
where
    D: AsyncRead + AsyncWrite + Unpin,
{
    let Some((head, body)) = read_message(downstream).await? else {
        return Ok(false);
    };
    // Strip any client-supplied copies of the headers we own, then inject the trusted values. The
    // forwarded host reflects the request's own `Host` (falling back to the app's cluster hostname),
    // never a placeholder such as the app name (Requirement 5.3-5.4).
    let stripped = strip_headers(&head, RESERVED_HEADERS);
    let fwd_host = request_host(&head).unwrap_or_else(|| host.to_string());
    let new_head = inject_headers(
        &stripped,
        &[
            (JWT_HEADER, jwt),
            ("X-Forwarded-Host", &fwd_host),
            ("X-Forwarded-Proto", "https"),
        ],
    );

    let mut upstream = TcpStream::connect(upstream_addr)
        .await
        .map_err(|e| Error::unavailable(format!("upstream dial {upstream_addr}: {e}")))?;
    upstream
        .write_all(&new_head)
        .await
        .map_err(|e| Error::unavailable(format!("upstream write: {e}")))?;
    upstream
        .write_all(&body)
        .await
        .map_err(|e| Error::unavailable(format!("upstream body: {e}")))?;

    // Relay the response (head + Content-Length body) back downstream.
    let Some((resp_head, resp_body)) = read_message(&mut upstream).await? else {
        return Err(Error::unavailable("upstream closed before responding"));
    };
    downstream
        .write_all(&resp_head)
        .await
        .map_err(|e| Error::unavailable(format!("response write: {e}")))?;
    downstream
        .write_all(&resp_body)
        .await
        .map_err(|e| Error::unavailable(format!("response body: {e}")))?;
    downstream
        .flush()
        .await
        .map_err(|e| Error::unavailable(format!("flush: {e}")))?;
    Ok(true)
}

/// Serve an HTTP reverse proxy on `downstream`, injecting `jwt` on every request and forwarding to
/// `upstream_addr` (host:port), until the downstream connection closes.
pub async fn serve_http<D>(
    mut downstream: D,
    upstream_addr: &str,
    jwt: &str,
    host: &str,
) -> Result<()>
where
    D: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        match proxy_once(&mut downstream, upstream_addr, jwt, host).await {
            Ok(true) => continue,
            Ok(false) => return Ok(()),
            Err(e) => return Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_test_support::TestResult;
    use tokio::net::TcpListener;

    /// An upstream that echoes the received request headers in its response body.
    async fn header_echo_upstream() -> TestResult<String> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = format!("127.0.0.1:{}", listener.local_addr()?.port());
        tokio::spawn(async move {
            loop {
                let (mut sock, _) = match listener.accept().await {
                    Ok(connection) => connection,
                    Err(error) => {
                        tracing::debug!(%error, "HTTP echo listener stopped");
                        return;
                    }
                };
                tokio::spawn(async move {
                    loop {
                        let (head, _body) = match read_message(&mut sock).await {
                            Ok(Some(message)) => message,
                            Ok(None) => return,
                            Err(error) => {
                                tracing::debug!(%error, "HTTP echo request read failed");
                                return;
                            }
                        };
                        let body = head; // echo the request head as the body
                        let resp =
                            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
                        if let Err(error) = sock.write_all(resp.as_bytes()).await {
                            tracing::debug!(%error, "HTTP echo response head write failed");
                            return;
                        }
                        if let Err(error) = sock.write_all(&body).await {
                            tracing::debug!(%error, "HTTP echo response body write failed");
                            return;
                        }
                    }
                });
            }
        });
        Ok(addr)
    }

    #[tokio::test]
    async fn injects_jwt_header_on_each_request() -> TestResult {
        let upstream = header_echo_upstream().await?;
        let (client_side, server_side) = tokio::io::duplex(8192);
        let up = upstream.clone();
        let proxy = tokio::spawn(async move {
            serve_http(server_side, &up, "the-jwt-token", "app.example.com").await
        });

        let mut client = client_side;
        // Send two requests on the same connection (keep-alive).
        for _ in 0..2 {
            client
                .write_all(b"GET /x HTTP/1.1\r\nHost: app\r\nContent-Length: 0\r\n\r\n")
                .await?;
            let (head, body) = read_message(&mut client)
                .await?
                .ok_or_else(|| std::io::Error::other("proxy response ended early"))?;
            assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200 OK"));
            let echoed = String::from_utf8_lossy(&body).to_lowercase();
            assert!(
                echoed.contains("pathward-jwt-assertion: the-jwt-token"),
                "JWT must be injected; got: {echoed}"
            );
            // X-Forwarded-Host reflects the request's own Host header, not the app name.
            assert!(echoed.contains("x-forwarded-host: app"));
        }
        drop(client);
        proxy.await??;
        Ok(())
    }

    #[tokio::test]
    async fn strips_forged_reserved_headers() -> TestResult {
        // Guardrail (Requirement 9.1 / 5.3): a client forging the JWT and forwarding headers must not
        // reach the upstream — the relay strips them and injects its own trusted values.
        let upstream = header_echo_upstream().await?;
        let (client_side, server_side) = tokio::io::duplex(8192);
        let up = upstream.clone();
        let proxy = tokio::spawn(async move {
            serve_http(server_side, &up, "real-token", "fallback.example").await
        });

        let mut client = client_side;
        client
            .write_all(
                b"GET /x HTTP/1.1\r\nHost: app.internal\r\n\
                  Pathward-Jwt-Assertion: forged\r\n\
                  X-Forwarded-Host: evil.example\r\n\
                  X-Forwarded-For: 6.6.6.6\r\n\
                  Content-Length: 0\r\n\r\n",
            )
            .await?;
        let (_head, body) = read_message(&mut client)
            .await?
            .ok_or_else(|| std::io::Error::other("proxy response ended early"))?;
        let echoed = String::from_utf8_lossy(&body).to_lowercase();

        // Exactly one JWT header, and it is the injected token — not the forged one.
        assert_eq!(
            echoed.matches("pathward-jwt-assertion:").count(),
            1,
            "one JWT header: {echoed}"
        );
        assert!(echoed.contains("pathward-jwt-assertion: real-token"));
        assert!(
            !echoed.contains("forged"),
            "forged JWT must be stripped: {echoed}"
        );
        // Forwarded host is the request's real Host, and the forged forwarding headers are gone.
        assert!(echoed.contains("x-forwarded-host: app.internal"));
        assert!(
            !echoed.contains("evil.example"),
            "forged X-Forwarded-Host stripped: {echoed}"
        );
        assert!(
            !echoed.contains("6.6.6.6"),
            "forged X-Forwarded-For stripped: {echoed}"
        );

        drop(client);
        proxy.await??;
        Ok(())
    }

    #[test]
    fn content_length_parsing() {
        assert_eq!(
            content_length(b"GET / HTTP/1.1\r\nContent-Length: 42\r\n\r\n"),
            42
        );
        assert_eq!(
            content_length(b"GET / HTTP/1.1\r\ncontent-length: 7\r\n\r\n"),
            7
        );
        assert_eq!(content_length(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"), 0);
    }

    #[test]
    fn header_injection_preserves_structure() -> TestResult {
        let head = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n";
        let out = inject_headers(head, &[("A", "1")]);
        let s = String::from_utf8(out)?;
        assert_eq!(s, "GET / HTTP/1.1\r\nHost: x\r\nA: 1\r\n\r\n");
        Ok(())
    }
}
