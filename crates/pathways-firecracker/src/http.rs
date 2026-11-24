//! Minimal HTTP/1.1-over-Unix-socket client for the Firecracker API (design.md §3.4).
//!
//! Firecracker exposes a REST API on a per-VM Unix domain socket; configuration is a series of `PUT`
//! requests with JSON bodies, each answered with `204 No Content`. We hand-roll the few requests we
//! need rather than pull a full HTTP stack.

use pw_errs::{Error, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

/// Issue a `PUT <path>` with a JSON `body` to the Firecracker API socket; succeed on any 2xx.
pub async fn put(
    socket: &str,
    path: &str,
    body: &[u8],
    fence: &dyn pw_pathways::EffectFence,
) -> Result<()> {
    fence.check()?;
    request(socket, "PUT", path, Some(body), fence).await?;
    Ok(())
}
/// Issue a `GET <path>` and return the (status_is_2xx, body) pair.
pub async fn get(
    socket: &str,
    path: &str,
    fence: &dyn pw_pathways::EffectFence,
) -> Result<(bool, Vec<u8>)> {
    fence.check()?;
    raw(socket, "GET", path, None, fence).await
}

async fn request(
    socket: &str,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    fence: &dyn pw_pathways::EffectFence,
) -> Result<()> {
    let (ok, resp) = raw(socket, method, path, body, fence).await?;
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
    fence: &dyn pw_pathways::EffectFence,
) -> Result<(bool, Vec<u8>)> {
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        raw_inner(socket, method, path, body, fence),
    )
    .await
    .map_err(|_| Error::unavailable(format!("firecracker {method} {path} timed out")))?
}

async fn raw_inner(
    socket: &str,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    fence: &dyn pw_pathways::EffectFence,
) -> Result<(bool, Vec<u8>)> {
    fence.check()?;
    let mut stream = UnixStream::connect(socket)
        .await
        .map_err(|e| Error::unavailable(format!("firecracker socket {socket}: {e}")))?;
    let body = body.unwrap_or(&[]);
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    fence.check()?;
    stream
        .write_all(head.as_bytes())
        .await
        .map_err(|e| Error::unavailable(format!("firecracker write head: {e}")))?;
    if !body.is_empty() {
        fence.check()?;
        stream
            .write_all(body)
            .await
            .map_err(|e| Error::unavailable(format!("firecracker write body: {e}")))?;
    }
    fence.check()?;
    stream
        .flush()
        .await
        .map_err(|e| Error::unavailable(format!("firecracker flush: {e}")))?;

    fence.check()?;
    let response = read_response(&mut stream).await?;
    fence.check()?;
    Ok(response)
}

async fn read_response(stream: &mut UnixStream) -> Result<(bool, Vec<u8>)> {
    const MAX_HEADER: usize = 16 * 1024;
    const MAX_BODY: usize = 128 * 1024;
    let mut buffer = Vec::with_capacity(4096);
    let mut chunk = [0u8; 1024];
    let (header_length, body_length, status) = loop {
        let mut headers = [httparse::EMPTY_HEADER; 32];
        let mut response = httparse::Response::new(&mut headers);
        match response.parse(&buffer).map_err(Error::unavailable)? {
            httparse::Status::Complete(header_length) => {
                let status = response.code.ok_or_else(|| Error::unavailable("missing API status"))?;
                if !(200..600).contains(&status) {
                    return Err(Error::unavailable("unexpected API response status"));
                }
                let mut length = None;
                for header in response.headers.iter() {
                    if header.name.eq_ignore_ascii_case("transfer-encoding") {
                        return Err(Error::unavailable("unsupported API response transfer encoding"));
                    }
                    if header.name.eq_ignore_ascii_case("content-length") {
                        if length.is_some() {
                            return Err(Error::unavailable("duplicate API response length"));
                        }
                        let value = std::str::from_utf8(header.value).map_err(Error::unavailable)?;
                        if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                            return Err(Error::unavailable("invalid API response length"));
                        }
                        length = Some(value.parse::<usize>().map_err(Error::unavailable)?);
                    }
                }
                let length = match length {
                    Some(length) => length,
                    None if status == 204 || status == 304 => 0,
                    None => return Err(Error::unavailable("missing API response length")),
                };
                if length > MAX_BODY || (status == 204 && length != 0) {
                    return Err(Error::unavailable("invalid or oversized API response body"));
                }
                break (header_length, length, status);
            }
            httparse::Status::Partial => {}
        }
        let available = MAX_HEADER.saturating_sub(buffer.len()).min(chunk.len());
        if available == 0 {
            return Err(Error::unavailable("oversized API response header"));
        }
        let count = stream.read(&mut chunk[..available]).await.map_err(Error::unavailable)?;
        if count == 0 {
            return Err(Error::unavailable("truncated API response header"));
        }
        buffer.extend_from_slice(&chunk[..count]);
    };
    let total = header_length + body_length;
    if buffer.len() > total {
        return Err(Error::unavailable("unexpected trailing API response data"));
    }
    let received = buffer.len();
    buffer.resize(total, 0);
    stream.read_exact(&mut buffer[received..]).await.map_err(Error::unavailable)?;
    buffer.copy_within(header_length..total, 0);
    buffer.truncate(body_length);
    Ok(((200..300).contains(&status), buffer))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn complete_response_does_not_wait_for_keepalive_eof() -> Result<()> {
        let (mut client, mut server) = UnixStream::pair().map_err(Error::unavailable)?;
        server.write_all(b"HTTP/1.1 200 \r\nConnection: keep-alive\r\nContent-Length: 19\r\n\r\n{\"state\":\"Running\"}")
            .await.map_err(Error::unavailable)?;
        let (ok, body) = tokio::time::timeout(std::time::Duration::from_millis(250), read_response(&mut client))
            .await.map_err(Error::unavailable)??;
        assert!(ok);
        assert_eq!(body, br#"{"state":"Running"}"#);
        Ok(())
    }

    #[tokio::test]
    async fn malformed_or_unbounded_responses_fail_closed() -> Result<()> {
        for response in [
            &b"HTTP/1.1 200 OK\r\nContent-Length: 131073\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nx"[..],
            &b"HTTP/1.1 204 No Content\r\nContent-Length: 1\r\n\r\nx"[..],
        ] {
            let (mut client, mut server) = UnixStream::pair().map_err(Error::unavailable)?;
            server.write_all(response).await.map_err(Error::unavailable)?;
            server.shutdown().await.map_err(Error::unavailable)?;
            assert!(read_response(&mut client).await.is_err());
        }
        Ok(())
    }
}
