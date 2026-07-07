//! Forward a kube API request to the upstream API server with impersonation (Requirement 12.2).
//!
//! The service terminates HTTP/1.1, strips **any** inbound `Impersonate-*` header (so a caller can
//! never self-impersonate — identity is the certificate, not a header, Requirement 12.1), injects the
//! trusted `Impersonate-User` / `Impersonate-Group` headers computed from the caller's roles, and
//! forwards to the upstream, streaming the response back. Injecting per request (not once per
//! connection) keeps keep-alive requests authenticated. This is a focused HTTP/1.1 implementation
//! (Content-Length framed bodies), mirroring the application relay's `http_proxy`.

use pw_errs::{Error, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

const HEADER_END: &[u8] = b"\r\n\r\n";
/// Header-name prefix the service owns; any inbound header starting with it is stripped before the
/// trusted impersonation headers are injected (covers `Impersonate-User/Group/Uid/Extra-*`).
const IMPERSONATE_PREFIX: &str = "impersonate-";

/// Read one HTTP message (head + Content-Length-framed body). `None` on clean EOF before any bytes.
async fn read_message<R: AsyncRead + Unpin>(r: &mut R) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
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

/// Remove any inbound `Impersonate-*` header (case-insensitive) from `head`, so a client cannot
/// self-impersonate (Requirement 12.1). The request line and terminating blank line are preserved.
fn strip_impersonation(head: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(head);
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive("\r\n") {
        let is_impersonate = line
            .split_once(':')
            .map(|(name, _)| name.trim().to_ascii_lowercase().starts_with(IMPERSONATE_PREFIX))
            .unwrap_or(false);
        if !is_impersonate {
            out.push_str(line);
        }
    }
    out.into_bytes()
}

/// Insert headers (each `Name: Value`) just before the blank line that ends `head`.
fn inject_headers(head: &[u8], extra: &[(String, String)]) -> Vec<u8> {
    // `head` ends with "\r\n\r\n"; drop the final "\r\n" so we can append more headers + blank line.
    let trimmed = &head[..head.len().saturating_sub(2)];
    let mut out = trimmed.to_vec();
    for (k, v) in extra {
        out.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out
}

/// Proxy a single request/response, injecting the impersonation `headers`. Returns `false` on clean
/// EOF (no more requests), `true` after a request was proxied.
async fn proxy_once<D>(
    downstream: &mut D,
    upstream_addr: &str,
    headers: &[(String, String)],
) -> Result<bool>
where
    D: AsyncRead + AsyncWrite + Unpin,
{
    let Some((head, body)) = read_message(downstream).await? else {
        return Ok(false);
    };
    let stripped = strip_impersonation(&head);
    let new_head = inject_headers(&stripped, headers);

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

/// Serve an impersonating HTTP reverse proxy on `downstream`, injecting `headers` (the computed
/// `Impersonate-*` set) on every request and forwarding to `upstream_addr` (the API server host:port)
/// until the downstream connection closes.
pub async fn serve_kube_http<D>(
    mut downstream: D,
    upstream_addr: &str,
    headers: &[(String, String)],
) -> Result<()>
where
    D: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        match proxy_once(&mut downstream, upstream_addr, headers).await {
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
                        let body = head;
                        let resp =
                            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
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

    fn headers() -> Vec<(String, String)> {
        vec![
            ("Impersonate-User".to_string(), "alice".to_string()),
            ("Impersonate-Group".to_string(), "developers".to_string()),
            ("Impersonate-Group".to_string(), "viewers".to_string()),
        ]
    }

    #[tokio::test]
    async fn injects_impersonation_headers_on_each_request() {
        let upstream = header_echo_upstream().await;
        let (client_side, server_side) = tokio::io::duplex(8192);
        let up = upstream.clone();
        let proxy = tokio::spawn(async move {
            let _ = serve_kube_http(server_side, &up, &headers()).await;
        });

        let mut client = client_side;
        for _ in 0..2 {
            client
                .write_all(b"GET /api HTTP/1.1\r\nHost: kube\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            let (head, body) = read_message(&mut client).await.unwrap().unwrap();
            assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200 OK"));
            let echoed = String::from_utf8_lossy(&body).to_lowercase();
            assert!(echoed.contains("impersonate-user: alice"), "user injected: {echoed}");
            assert_eq!(echoed.matches("impersonate-group:").count(), 2, "both groups: {echoed}");
        }
        drop(client);
        let _ = proxy.await;
    }

    #[tokio::test]
    async fn strips_client_supplied_impersonation() {
        // Requirement 12.1: a caller forging Impersonate-* must not reach the API server; the service
        // strips inbound copies and injects only its own trusted, RBAC-derived values.
        let upstream = header_echo_upstream().await;
        let (client_side, server_side) = tokio::io::duplex(8192);
        let up = upstream.clone();
        let proxy = tokio::spawn(async move {
            let _ = serve_kube_http(server_side, &up, &headers()).await;
        });

        let mut client = client_side;
        client
            .write_all(
                b"GET /api HTTP/1.1\r\nHost: kube\r\n\
                  Impersonate-User: cluster-admin\r\n\
                  Impersonate-Group: system:masters\r\n\
                  Content-Length: 0\r\n\r\n",
            )
            .await
            .unwrap();
        let (_head, body) = read_message(&mut client).await.unwrap().unwrap();
        let echoed = String::from_utf8_lossy(&body).to_lowercase();

        assert!(!echoed.contains("cluster-admin"), "forged user stripped: {echoed}");
        assert!(!echoed.contains("system:masters"), "forged group stripped: {echoed}");
        assert!(echoed.contains("impersonate-user: alice"), "trusted user injected: {echoed}");
        assert_eq!(echoed.matches("impersonate-user:").count(), 1, "exactly one user header");

        drop(client);
        let _ = proxy.await;
    }

    #[test]
    fn strip_impersonation_preserves_other_headers() {
        let head = b"GET / HTTP/1.1\r\nHost: x\r\nImpersonate-User: bob\r\nAccept: */*\r\n\r\n";
        let out = String::from_utf8(strip_impersonation(head)).unwrap();
        assert!(out.contains("Host: x"));
        assert!(out.contains("Accept: */*"));
        assert!(!out.contains("Impersonate-User"));
    }
}
