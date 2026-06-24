//! HTTP reverse-proxy with JWT injection for `http://` apps (design.md §3.10; Requirement 13.3).
//!
//! For HTTP applications the relay does not raw-bridge bytes — it terminates HTTP/1.1, injects a
//! short-lived app JWT (`Teleport-Jwt-Assertion`) plus `X-Forwarded-*` headers on **every** request,
//! and forwards to the upstream, streaming the response back. Injecting per request (not once per
//! connection) ensures keep-alive requests stay authenticated.
//!
//! This is a focused HTTP/1.1 implementation (Content-Length framed bodies, the common app case).

use pw_errs::{Error, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

const HEADER_END: &[u8] = b"\r\n\r\n";
const JWT_HEADER: &str = "Teleport-Jwt-Assertion";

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
async fn proxy_once<D>(downstream: &mut D, upstream_addr: &str, jwt: &str, host: &str) -> Result<bool>
where
    D: AsyncRead + AsyncWrite + Unpin,
{
    let Some((head, body)) = read_message(downstream).await? else {
        return Ok(false);
    };
    let new_head = inject_headers(
        &head,
        &[
            (JWT_HEADER, jwt),
            ("X-Forwarded-Host", host),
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
pub async fn serve_http<D>(mut downstream: D, upstream_addr: &str, jwt: &str, host: &str) -> Result<()>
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
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    /// An upstream that echoes the received request headers in its response body.
    async fn header_echo_upstream() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    while let Ok(Some((head, _body))) = read_message(&mut sock).await {
                        let body = head; // echo the request head as the body
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                            body.len()
                        );
                        if sock.write_all(resp.as_bytes()).await.is_err()
                            || sock.write_all(&body).await.is_err()
                        {
                            break;
                        }
                    }
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn injects_jwt_header_on_each_request() {
        let upstream = header_echo_upstream().await;
        let (client_side, server_side) = tokio::io::duplex(8192);
        let up = upstream.clone();
        let proxy = tokio::spawn(async move {
            let _ = serve_http(server_side, &up, "the-jwt-token", "app.example.com").await;
        });

        let mut client = client_side;
        // Send two requests on the same connection (keep-alive).
        for _ in 0..2 {
            client
                .write_all(b"GET /x HTTP/1.1\r\nHost: app\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            let (head, body) = read_message(&mut client).await.unwrap().unwrap();
            assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200 OK"));
            let echoed = String::from_utf8_lossy(&body).to_lowercase();
            assert!(
                echoed.contains("teleport-jwt-assertion: the-jwt-token"),
                "JWT must be injected; got: {echoed}"
            );
            assert!(echoed.contains("x-forwarded-host: app.example.com"));
        }
        drop(client);
        let _ = proxy.await;
    }

    #[test]
    fn content_length_parsing() {
        assert_eq!(content_length(b"GET / HTTP/1.1\r\nContent-Length: 42\r\n\r\n"), 42);
        assert_eq!(content_length(b"GET / HTTP/1.1\r\ncontent-length: 7\r\n\r\n"), 7);
        assert_eq!(content_length(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"), 0);
    }

    #[test]
    fn header_injection_preserves_structure() {
        let head = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n";
        let out = inject_headers(head, &[("A", "1")]);
        let s = String::from_utf8(out).unwrap();
        assert_eq!(s, "GET / HTTP/1.1\r\nHost: x\r\nA: 1\r\n\r\n");
    }
}
