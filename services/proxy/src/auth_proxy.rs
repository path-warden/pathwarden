//! TCP-proxying of `pathward-auth` connections to the auth service (design.md §2.5; Requirement 1.5).
//!
//! The auth service has no TLS of its own. The proxy terminates TLS for the `pathward-auth` ALPN
//! and forwards the plaintext HTTP bytes to `auth_addr`, copying in both directions until either
//! side closes.

use pw_errs::{Error, Result};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

/// Bidirectionally copy `client` (an already-terminated TLS stream) to the auth service at
/// `auth_addr`.
pub async fn handle_auth_conn<S>(mut client: S, auth_addr: &str) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut upstream = TcpStream::connect(auth_addr)
        .await
        .map_err(|e| Error::unavailable(format!("dial auth {auth_addr}: {e}")))?;
    tokio::io::copy_bidirectional(&mut client, &mut upstream)
        .await
        .map_err(|e| Error::unavailable(format!("auth proxy copy: {e}")))?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn forwards_bytes_to_upstream_and_back() {
        // Upstream "auth" echoes a fixed response after reading a request.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 64];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                assert_eq!(&buf[..n], b"GET /auth/v1/ca/certs");
                let _ = sock.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await;
            }
        });

        // Simulate the terminated TLS client side with an in-memory duplex pipe.
        let (client_side, mut test_side) = tokio::io::duplex(1024);
        let auth_addr = format!("127.0.0.1:{}", addr.port());
        let proxy = tokio::spawn(async move { handle_auth_conn(client_side, &auth_addr).await });

        test_side.write_all(b"GET /auth/v1/ca/certs").await.unwrap();
        // Close our write half so the proxy's client->upstream copy sees EOF; otherwise
        // copy_bidirectional (which waits for both directions to close) would hang.
        test_side.shutdown().await.unwrap();
        let mut resp = Vec::new();
        test_side.read_to_end(&mut resp).await.unwrap();
        assert!(resp.starts_with(b"HTTP/1.1 200 OK"));
        proxy.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn unreachable_auth_is_unavailable() {
        let (client_side, _test_side) = tokio::io::duplex(16);
        // Port 1 is not listening.
        let err = handle_auth_conn(client_side, "127.0.0.1:1").await.unwrap_err();
        assert!(matches!(err, Error::Unavailable(_)));
    }
}
