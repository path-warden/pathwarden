//! Minimal HTTP/1.1-over-Unix-socket client for the Firecracker API (design.md §3.4).
//!
//! Firecracker exposes a REST API on a per-VM Unix domain socket; configuration is a series of `PUT`
//! requests with JSON bodies, each answered with `204 No Content`. We hand-roll the few requests we
//! need rather than pull a full HTTP stack.

use pw_errs::{Error, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

/// Issue a `PUT <path>` with a JSON `body` to the Firecracker API socket; succeed on any 2xx.
pub async fn put(socket: &str, path: &str, body: &[u8]) -> Result<()> {
    request(socket, "PUT", path, Some(body)).await
}

/// Issue a `GET <path>` and return the (status_is_2xx, body) pair.
pub async fn get(socket: &str, path: &str) -> Result<(bool, Vec<u8>)> {
    raw(socket, "GET", path, None).await
}

async fn request(socket: &str, method: &str, path: &str, body: Option<&[u8]>) -> Result<()> {
    let (ok, resp) = raw(socket, method, path, body).await?;
    if ok {
        Ok(())
    } else {
        Err(Error::unavailable(format!(
            "firecracker {method} {path}: {}",
            String::from_utf8_lossy(&resp)
        )))
    }
}

async fn raw(
    socket: &str,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
) -> Result<(bool, Vec<u8>)> {
    let mut stream = UnixStream::connect(socket)
        .await
        .map_err(|e| Error::unavailable(format!("firecracker socket {socket}: {e}")))?;
    let body = body.unwrap_or(&[]);
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(head.as_bytes())
        .await
        .map_err(|e| Error::unavailable(format!("firecracker write head: {e}")))?;
    if !body.is_empty() {
        stream
            .write_all(body)
            .await
            .map_err(|e| Error::unavailable(format!("firecracker write body: {e}")))?;
    }
    stream
        .flush()
        .await
        .map_err(|e| Error::unavailable(format!("firecracker flush: {e}")))?;

    let mut buf = Vec::new();
    stream
        .read_to_end(&mut buf)
        .await
        .map_err(|e| Error::unavailable(format!("firecracker read: {e}")))?;
    let text = String::from_utf8_lossy(&buf);
    let ok = text.starts_with("HTTP/1.1 2") || text.starts_with("HTTP/1.0 2");
    // Split off the body after the header terminator for callers that need it.
    let body = match text.split_once("\r\n\r\n") {
        Some((_, b)) => b.as_bytes().to_vec(),
        None => Vec::new(),
    };
    Ok((ok, body))
}
