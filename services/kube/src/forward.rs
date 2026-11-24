//! Forward a kube API request to the upstream API server with impersonation (Requirement 12.2).
//!
//! The service terminates HTTP/1.1, strips **any** inbound `Impersonate-*` header (so a caller can
//! never self-impersonate — identity is the certificate, not a header, Requirement 12.1), injects the
//! trusted `Impersonate-User` / `Impersonate-Group` headers computed from the caller's roles, and
//! forwards to the upstream, streaming the response back. Injecting per request (not once per
//! connection) keeps keep-alive requests authenticated. This is a focused HTTP/1.1 implementation
//! (Content-Length framed bodies), mirroring the application relay's `http_proxy`.
//!
//! Interactive `kubectl exec` / `port-forward` negotiate an HTTP Upgrade (SPDY or websocket): the
//! client sends `Connection: Upgrade`, the API server replies `101 Switching Protocols`, and the
//! connection then carries raw bidirectional protocol frames. On a `101` the forwarder abandons HTTP
//! framing and splices the two connections together so the session streams until either side closes.

use pw_audit::{events, AuditEvent, Log};
use pw_errs::{Error, Result};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

const HEADER_END: &[u8] = b"\r\n\r\n";

/// A `kubectl` subresource operation recognized on the request path, for auditing (Requirement 12.4).
#[derive(Debug, Clone, PartialEq, Eq)]
enum KubeOpKind {
    Exec,
    PortForward,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct KubeOp {
    kind: KubeOpKind,
    namespace: String,
    pod: String,
}

/// Audit context for the kube forwarder: the shared log plus the caller/cluster identity, so
/// exec/port-forward events carry who did what and where (Requirement 12.4).
#[derive(Clone)]
pub struct KubeAuditCtx {
    pub log: Arc<dyn Log>,
    pub user: String,
    pub cluster: String,
}

impl KubeAuditCtx {
    fn event(&self, kind: &str, op: &KubeOp) -> AuditEvent {
        AuditEvent::new(kind)
            .with("user", &self.user)
            .with("cluster", &self.cluster)
            .with("namespace", &op.namespace)
            .with("pod", &op.pod)
    }
    async fn emit_start(&self, op: &KubeOp) {
        let kind = match op.kind {
            KubeOpKind::Exec => events::KUBE_EXEC,
            KubeOpKind::PortForward => events::KUBE_PORTFORWARD,
        };
        if let Err(error) = self.log.emit(self.event(kind, op)).await {
            tracing::warn!(%error, "failed to emit kube operation start audit event");
        }
    }
    async fn emit_end(&self, op: &KubeOp) {
        if let Err(error) = self.log.emit(self.event(events::KUBE_EXEC_END, op)).await {
            tracing::warn!(%error, "failed to emit kube operation end audit event");
        }
    }
}

/// Extract the request-target path from an HTTP request head (`METHOD PATH HTTP/x` on the first line).
fn request_path(head: &[u8]) -> String {
    let text = String::from_utf8_lossy(head);
    text.lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("")
        .to_string()
}

/// Classify a request path as a `kubectl` exec / port-forward subresource, extracting the namespace
/// and pod: `/api/v1/namespaces/<ns>/pods/<pod>/{exec,portforward}` (query string ignored). `None` for
/// any other request (which is forwarded without an audit event).
fn classify_kube_request(path: &str) -> Option<KubeOp> {
    let path = path.split('?').next().unwrap_or(path);
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let ns_i = segs.iter().position(|s| *s == "namespaces")?;
    let pods_i = segs.iter().position(|s| *s == "pods")?;
    let namespace = segs.get(ns_i + 1)?.to_string();
    let pod = segs.get(pods_i + 1)?.to_string();
    let kind = match *segs.get(pods_i + 2)? {
        "exec" => KubeOpKind::Exec,
        "portforward" => KubeOpKind::PortForward,
        _ => return None,
    };
    Some(KubeOp {
        kind,
        namespace,
        pod,
    })
}
/// Header-name prefix the service owns; any inbound header starting with it is stripped before the
/// trusted impersonation headers are injected (covers `Impersonate-User/Group/Uid/Extra-*`).
const IMPERSONATE_PREFIX: &str = "impersonate-";

/// Read an HTTP head — bytes through the terminating `\r\n\r\n`. `None` on clean EOF before any bytes.
async fn read_head<R: AsyncRead + Unpin>(r: &mut R) -> Result<Option<Vec<u8>>> {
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
    Ok(Some(head))
}

/// Read the Content-Length-framed body described by `head` from `r`.
async fn read_body<R: AsyncRead + Unpin>(r: &mut R, head: &[u8]) -> Result<Vec<u8>> {
    let len = content_length(head)?;
    let mut body = vec![0u8; len];
    if len > 0 {
        r.read_exact(&mut body)
            .await
            .map_err(|e| Error::unavailable(format!("http body read: {e}")))?;
    }
    Ok(body)
}

/// Read one HTTP message (head + Content-Length-framed body). `None` on clean EOF before any bytes.
async fn read_message<R: AsyncRead + Unpin>(r: &mut R) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
    let Some(head) = read_head(r).await? else {
        return Ok(None);
    };
    let body = read_body(r, &head).await?;
    Ok(Some((head, body)))
}

/// First value of header `name` (case-insensitive) from `head`, trimmed. `None` if absent.
fn header_value(head: &[u8], name: &str) -> Option<String> {
    let text = String::from_utf8_lossy(head);
    for line in text.split("\r\n") {
        if let Some((n, v)) = line.split_once(':') {
            if n.trim().eq_ignore_ascii_case(name) {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

/// Parse the `Content-Length` header value (case-insensitive); 0 if absent or unparseable.
fn content_length(head: &[u8]) -> Result<usize> {
    match header_value(head, "content-length") {
        Some(value) => value
            .parse::<usize>()
            .map_err(|error| Error::bad_parameter(format!("invalid content-length: {error}"))),
        None => Ok(0),
    }
}

/// True if `head` negotiates an HTTP Upgrade (the exec/port-forward SPDY or websocket handshake),
/// i.e. its `Connection:` header lists an `upgrade` token (case-insensitive).
fn is_upgrade(head: &[u8]) -> bool {
    header_value(head, "connection")
        .map(|v| {
            v.split(',')
                .any(|t| t.trim().eq_ignore_ascii_case("upgrade"))
        })
        .unwrap_or(false)
}

/// Parse the numeric status code from a response head (`HTTP/1.1 <code> ...`). `None` if malformed.
fn status_code(head: &[u8]) -> Option<u16> {
    let text = String::from_utf8_lossy(head);
    let value = text.lines().next()?.split_whitespace().nth(1)?;
    match value.parse::<u16>() {
        Ok(status) => Some(status),
        Err(error) => {
            tracing::debug!(%error, %value, "malformed upstream HTTP status");
            None
        }
    }
}

/// Remove any inbound `Impersonate-*` header (case-insensitive) from `head`, so a client cannot
/// self-impersonate (Requirement 12.1). The request line and terminating blank line are preserved.
fn strip_impersonation(head: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(head);
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive("\r\n") {
        let is_impersonate = line
            .split_once(':')
            .map(|(name, _)| {
                name.trim()
                    .to_ascii_lowercase()
                    .starts_with(IMPERSONATE_PREFIX)
            })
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
    authorizer: &crate::KubeAuthorizer,
    headers: &[(String, String)],
    conditions: &[pw_backend::Condition],
    audit: Option<&KubeAuditCtx>,
) -> Result<bool>
where
    D: AsyncRead + AsyncWrite + Unpin,
{
    let Some((head, body)) = read_message(downstream).await? else {
        return Ok(false);
    };
    authorizer.backend.watermark(conditions).await?;
    // Audit exec/port-forward by request path (Requirement 12.4). Classification is on the path, so it
    // works regardless of the upgrade protocol the streaming body would use.
    let op = classify_kube_request(&request_path(&head));
    if let (Some(ctx), Some(op)) = (audit, &op) {
        ctx.emit_start(op).await;
    }
    let stripped = strip_impersonation(&head);
    let new_head = inject_headers(&stripped, headers);

    let mut upstream = TcpStream::connect(upstream_addr)
        .await
        .map_err(|e| Error::unavailable(format!("upstream dial {upstream_addr}: {e}")))?;
    authorizer.backend.watermark(conditions).await?;
    upstream
        .write_all(&new_head)
        .await
        .map_err(|e| Error::unavailable(format!("upstream write: {e}")))?;
    upstream
        .write_all(&body)
        .await
        .map_err(|e| Error::unavailable(format!("upstream body: {e}")))?;

    // Interactive exec / port-forward path: the client requested an HTTP Upgrade (SPDY or websocket).
    // If the API server switches protocols we stop HTTP framing entirely and splice the two
    // connections so the session streams both directions until either side closes. If the upgrade is
    // refused (any non-101 status, e.g. an RBAC 403) we fall through and relay it as an ordinary
    // response so the request/response loop continues.
    if is_upgrade(&head) {
        let Some(resp_head) = read_head(&mut upstream).await? else {
            return Err(Error::unavailable("upstream closed before responding"));
        };
        if status_code(&resp_head) == Some(101) {
            downstream
                .write_all(&resp_head)
                .await
                .map_err(|e| Error::unavailable(format!("response write: {e}")))?;
            downstream
                .flush()
                .await
                .map_err(|e| Error::unavailable(format!("flush: {e}")))?;
            tokio::io::copy_bidirectional(downstream, &mut upstream)
                .await
                .map_err(|e| Error::unavailable(format!("stream copy: {e}")))?;
            // The interactive session ended — pair an exec start with its end (Requirement 12.4).
            if let (Some(ctx), Some(op)) = (audit, &op) {
                if op.kind == KubeOpKind::Exec {
                    ctx.emit_end(op).await;
                }
            }
            // An upgraded connection can carry no further HTTP requests.
            return Ok(false);
        }
        // Upgrade refused: relay the framed response and keep serving.
        let resp_body = read_body(&mut upstream, &resp_head).await?;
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
        return Ok(true);
    }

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
    // The exec request/response cycle completed — pair the start event with an end (Requirement 12.4).
    if let (Some(ctx), Some(op)) = (audit, &op) {
        if op.kind == KubeOpKind::Exec {
            ctx.emit_end(op).await;
        }
    }
    Ok(true)
}

/// Serve a kube connection under one shared [`pw_session::guard::SessionGuard`].
///
/// Admission happens before the first upstream dial. The guard then owns the downstream stream and
/// the upgraded copy task, so expiry, authority revocation, and runtime shutdown all close both
/// directions and wait for cleanup before acknowledging the stopped session.
pub async fn serve_kube_http_guarded<D>(
    downstream: D,
    upstream_addr: String,
    authorizer: Arc<crate::KubeAuthorizer>,
    context: pw_identity::AuthContext,
    runtime: &pw_session::guard::SessionRuntime,
    audit: Option<KubeAuditCtx>,
    parent: Option<pw_session::guard::SessionGuard>,
) -> Result<()>
where
    D: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let identity = context.identity().clone();
    let (headers, checks) = authorizer.authorize(&identity).await?;
    let conditions = checks.conditions().to_vec();
    let expiry = context.expires_at();
    let guard = pw_session::guard::SessionGuard::admit(runtime, context, checks, expiry).await?;
    let guard = match parent {
        Some(parent) => parent.require_authority(guard)?,
        None => guard,
    };
    guard
        .run_until_cancelled(async move {
            let mut downstream = downstream;
            loop {
                match proxy_once(
                    &mut downstream,
                    &upstream_addr,
                    &authorizer,
                    &headers,
                    &conditions,
                    audit.as_ref(),
                )
                .await?
                {
                    true => continue,
                    false => return Ok(()),
                }
            }
        })
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_locks::LockStore;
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
                        tracing::debug!(%error, "kube header-echo listener stopped");
                        return;
                    }
                };
                tokio::spawn(async move {
                    loop {
                        let (head, _body) = match read_message(&mut sock).await {
                            Ok(Some(message)) => message,
                            Ok(None) => return,
                            Err(error) => {
                                tracing::debug!(%error, "kube header-echo read failed");
                                return;
                            }
                        };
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
        Ok(addr)
    }

    /// An upstream that grants an HTTP Upgrade: it reads the request head, replies `101`, echoes the
    /// received request head (so a test can inspect the injected headers), then mirrors every
    /// subsequent byte back — modelling the bidirectional exec/port-forward stream.
    async fn upgrade_echo_upstream() -> TestResult<String> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = format!("127.0.0.1:{}", listener.local_addr()?.port());
        tokio::spawn(async move {
            loop {
                let (mut sock, _) = match listener.accept().await {
                    Ok(connection) => connection,
                    Err(error) => {
                        tracing::debug!(%error, "kube upgrade-echo listener stopped");
                        return;
                    }
                };
                tokio::spawn(async move {
                    let Ok(Some(head)) = read_head(&mut sock).await else {
                        return;
                    };
                    let resp = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: SPDY/3.1\r\n\r\n";
                    if sock.write_all(resp).await.is_err() || sock.write_all(&head).await.is_err() {
                        return;
                    }
                    let mut buf = [0u8; 1024];
                    loop {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if sock.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
        Ok(addr)
    }

    /// An upstream that refuses every upgrade with a framed `403` (no protocol switch).
    async fn forbidden_upstream() -> TestResult<String> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = format!("127.0.0.1:{}", listener.local_addr()?.port());
        tokio::spawn(async move {
            loop {
                let (mut sock, _) = match listener.accept().await {
                    Ok(connection) => connection,
                    Err(error) => {
                        tracing::debug!(%error, "kube forbidden listener stopped");
                        return;
                    }
                };
                tokio::spawn(async move {
                    loop {
                        match read_message(&mut sock).await {
                            Ok(Some(_)) => {}
                            Ok(None) => return,
                            Err(error) => {
                                tracing::debug!(%error, "kube forbidden request read failed");
                                return;
                            }
                        }
                        let resp = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 6\r\n\r\ndenied";
                        if sock.write_all(resp).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        Ok(addr)
    }

    async fn serve_test_http<D>(
        downstream: D,
        upstream: &str,
        audit: Option<&KubeAuditCtx>,
    ) -> Result<()>
    where
        D: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let authorizer = crate::tests::authorizer(std::collections::BTreeMap::from([(
            "kube-dev".into(),
            vec!["developers".into(), "viewers".into()],
        )]))
        .await
        .map_err(|error| Error::internal(format!("test authority: {error}")))?;
        let transport = crate::tests::authenticated_transport()
            .await
            .map_err(|error| Error::internal(format!("test transport: {error}")))?;
        let context = transport
            .auth_context()
            .cloned()
            .ok_or_else(|| Error::unauthenticated("test TLS context missing"))?;
        let runtime = pw_session::guard::SessionRuntime::new(authorizer.backend.clone());
        let result = serve_kube_http_guarded(
            downstream,
            upstream.to_owned(),
            Arc::new(authorizer),
            context,
            &runtime,
            audit.cloned(),
            None,
        )
        .await;
        runtime.shutdown().await?;
        result
    }

    #[tokio::test]
    async fn injects_impersonation_headers_on_each_request() -> TestResult {
        let upstream = header_echo_upstream().await?;
        let (client_side, server_side) = tokio::io::duplex(8192);
        let up = upstream.clone();
        let proxy = tokio::spawn(async move { serve_test_http(server_side, &up, None).await });

        let mut client = client_side;
        for _ in 0..2 {
            client
                .write_all(b"GET /api HTTP/1.1\r\nHost: kube\r\nContent-Length: 0\r\n\r\n")
                .await?;
            let (head, body) = read_message(&mut client)
                .await?
                .ok_or_else(|| std::io::Error::other("kube response ended early"))?;
            assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200 OK"));
            let echoed = String::from_utf8_lossy(&body).to_lowercase();
            assert!(
                echoed.contains("impersonate-user: alice"),
                "user injected: {echoed}"
            );
            assert_eq!(
                echoed.matches("impersonate-group:").count(),
                2,
                "both groups: {echoed}"
            );
        }
        drop(client);
        proxy.await??;
        Ok(())
    }

    #[tokio::test]
    async fn strips_client_supplied_impersonation() -> TestResult {
        // Requirement 12.1: a caller forging Impersonate-* must not reach the API server; the service
        // strips inbound copies and injects only its own trusted, RBAC-derived values.
        let upstream = header_echo_upstream().await?;
        let (client_side, server_side) = tokio::io::duplex(8192);
        let up = upstream.clone();
        let proxy = tokio::spawn(async move { serve_test_http(server_side, &up, None).await });

        let mut client = client_side;
        client
            .write_all(
                b"GET /api HTTP/1.1\r\nHost: kube\r\n\
                  Impersonate-User: cluster-admin\r\n\
                  Impersonate-Group: system:masters\r\n\
                  Content-Length: 0\r\n\r\n",
            )
            .await?;
        let (_head, body) = read_message(&mut client)
            .await?
            .ok_or_else(|| std::io::Error::other("kube response ended early"))?;
        let echoed = String::from_utf8_lossy(&body).to_lowercase();

        assert!(
            !echoed.contains("cluster-admin"),
            "forged user stripped: {echoed}"
        );
        assert!(
            !echoed.contains("system:masters"),
            "forged group stripped: {echoed}"
        );
        assert!(
            echoed.contains("impersonate-user: alice"),
            "trusted user injected: {echoed}"
        );
        assert_eq!(
            echoed.matches("impersonate-user:").count(),
            1,
            "exactly one user header"
        );

        drop(client);
        proxy.await??;
        Ok(())
    }

    #[test]
    fn strip_impersonation_preserves_other_headers() -> TestResult {
        let head = b"GET / HTTP/1.1\r\nHost: x\r\nImpersonate-User: bob\r\nAccept: */*\r\n\r\n";
        let out = String::from_utf8(strip_impersonation(head))?;
        assert!(out.contains("Host: x"));
        assert!(out.contains("Accept: */*"));
        assert!(!out.contains("Impersonate-User"));
        Ok(())
    }

    #[test]
    fn classifies_exec_and_portforward_paths() -> TestResult {
        let exec =
            classify_kube_request("/api/v1/namespaces/prod/pods/web-0/exec?command=sh&stdin=true")
                .ok_or_else(|| std::io::Error::other("exec request was not classified"))?;
        assert_eq!(exec.kind, KubeOpKind::Exec);
        assert_eq!(exec.namespace, "prod");
        assert_eq!(exec.pod, "web-0");

        let pf = classify_kube_request("/api/v1/namespaces/kube-system/pods/dns-1/portforward")
            .ok_or_else(|| std::io::Error::other("port-forward request was not classified"))?;
        assert_eq!(pf.kind, KubeOpKind::PortForward);
        assert_eq!(pf.namespace, "kube-system");
        assert_eq!(pf.pod, "dns-1");
        Ok(())
    }

    #[test]
    fn ignores_non_subresource_paths() {
        // Ordinary API calls (list/get) produce no audit op.
        assert!(classify_kube_request("/api/v1/namespaces/prod/pods").is_none());
        assert!(classify_kube_request("/api/v1/namespaces/prod/pods/web-0/log").is_none());
        assert!(classify_kube_request("/healthz").is_none());
    }

    #[test]
    fn request_path_extracts_target() {
        assert_eq!(
            request_path(b"POST /api/v1/x HTTP/1.1\r\nHost: k\r\n\r\n"),
            "/api/v1/x"
        );
        assert_eq!(request_path(b"garbage"), "");
    }

    #[tokio::test]
    async fn exec_request_emits_start_and_end_audit_events() -> TestResult {
        // Requirement 12.4: a forwarded exec emits kube.exec then kube.exec.end, carrying identity.
        let upstream = header_echo_upstream().await?;
        let backend: Arc<dyn pw_backend::Backend> = pw_backend::MemoryBackend::new();
        let log = Arc::new(pw_audit::BackendLog::new(backend));
        let ctx = KubeAuditCtx {
            log: log.clone(),
            user: "alice".into(),
            cluster: "kube-1".into(),
        };
        let (client_side, server_side) = tokio::io::duplex(8192);
        let up = upstream.clone();
        let proxy =
            tokio::spawn(async move { serve_test_http(server_side, &up, Some(&ctx)).await });

        let mut client = client_side;
        client
            .write_all(
                b"POST /api/v1/namespaces/prod/pods/web-0/exec?command=sh HTTP/1.1\r\n\
                  Host: kube\r\nContent-Length: 0\r\n\r\n",
            )
            .await?;
        let _response = read_message(&mut client).await?;
        drop(client);
        proxy.await??;

        let start = log.search(Some("kube.exec".into()), 0).await?;
        assert_eq!(start.len(), 1, "one kube.exec start event");
        assert_eq!(
            start[0].fields.get("user").map(String::as_str),
            Some("alice")
        );
        assert_eq!(
            start[0].fields.get("pod").map(String::as_str),
            Some("web-0")
        );
        assert_eq!(
            start[0].fields.get("namespace").map(String::as_str),
            Some("prod")
        );
        let end = log.search(Some("kube.exec.end".into()), 0).await?;
        assert_eq!(end.len(), 1, "one kube.exec.end event");
        Ok(())
    }

    #[tokio::test]
    async fn ordinary_request_emits_no_audit_event() -> TestResult {
        let upstream = header_echo_upstream().await?;
        let backend: Arc<dyn pw_backend::Backend> = pw_backend::MemoryBackend::new();
        let log = Arc::new(pw_audit::BackendLog::new(backend));
        let ctx = KubeAuditCtx {
            log: log.clone(),
            user: "alice".into(),
            cluster: "kube-1".into(),
        };
        let (client_side, server_side) = tokio::io::duplex(8192);
        let up = upstream.clone();
        let proxy =
            tokio::spawn(async move { serve_test_http(server_side, &up, Some(&ctx)).await });
        let mut client = client_side;
        client
            .write_all(b"GET /api/v1/namespaces/prod/pods HTTP/1.1\r\nHost: k\r\nContent-Length: 0\r\n\r\n")
            .await?;
        let _response = read_message(&mut client).await?;
        drop(client);
        proxy.await??;

        assert!(
            log.search(None, 0).await?.is_empty(),
            "no audit events for a plain list"
        );
        Ok(())
    }

    #[test]
    fn detects_upgrade_and_status_code() {
        assert!(is_upgrade(
            b"GET / HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: SPDY/3.1\r\n\r\n"
        ));
        // Token match tolerates a comma-list and case.
        assert!(is_upgrade(
            b"GET / HTTP/1.1\r\nConnection: keep-alive, upgrade\r\n\r\n"
        ));
        assert!(!is_upgrade(
            b"GET / HTTP/1.1\r\nConnection: keep-alive\r\n\r\n"
        ));
        assert!(!is_upgrade(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"));

        assert_eq!(
            status_code(b"HTTP/1.1 101 Switching Protocols\r\n\r\n"),
            Some(101)
        );
        assert_eq!(status_code(b"HTTP/1.1 403 Forbidden\r\n\r\n"), Some(403));
        assert_eq!(status_code(b"garbage\r\n\r\n"), None);
    }

    #[tokio::test]
    async fn upgrade_request_switches_to_bidirectional_stream() -> TestResult {
        // Requirement 12: an exec Upgrade that the API server accepts (101) becomes a raw two-way
        // stream. The injected impersonation headers must still reach the upstream on the request.
        let upstream = upgrade_echo_upstream().await?;
        let (client_side, server_side) = tokio::io::duplex(8192);
        let up = upstream.clone();
        let proxy = tokio::spawn(async move { serve_test_http(server_side, &up, None).await });

        let mut client = client_side;
        client
            .write_all(
                b"POST /api/v1/namespaces/prod/pods/web-0/exec?command=sh HTTP/1.1\r\n\
                  Host: kube\r\nConnection: Upgrade\r\nUpgrade: SPDY/3.1\r\n\
                  Impersonate-User: cluster-admin\r\nContent-Length: 0\r\n\r\n",
            )
            .await?;

        // The 101 is relayed back verbatim.
        let resp_head = read_head(&mut client)
            .await?
            .ok_or_else(|| std::io::Error::other("upgrade response ended early"))?;
        assert_eq!(status_code(&resp_head), Some(101), "protocol switched");

        // The upstream echoes the request head it received: trusted identity injected, forgery stripped.
        let echoed_req = read_head(&mut client)
            .await?
            .ok_or_else(|| std::io::Error::other("echoed upgrade request ended early"))?;
        let echoed = String::from_utf8_lossy(&echoed_req).to_lowercase();
        assert!(
            echoed.contains("impersonate-user: alice"),
            "trusted user injected: {echoed}"
        );
        assert!(
            !echoed.contains("cluster-admin"),
            "forged user stripped: {echoed}"
        );

        // Post-upgrade bytes stream both ways.
        client.write_all(b"hello stream").await?;
        let mut back = [0u8; 12];
        client.read_exact(&mut back).await?;
        assert_eq!(&back, b"hello stream", "raw frames echoed after upgrade");

        drop(client);
        proxy.await??;
        Ok(())
    }

    #[tokio::test]
    async fn exec_upgrade_emits_start_and_end_audit_events() -> TestResult {
        // Requirement 12.4: a streamed exec still emits kube.exec on start and kube.exec.end when the
        // interactive session closes.
        let upstream = upgrade_echo_upstream().await?;
        let backend: Arc<dyn pw_backend::Backend> = pw_backend::MemoryBackend::new();
        let log = Arc::new(pw_audit::BackendLog::new(backend));
        let ctx = KubeAuditCtx {
            log: log.clone(),
            user: "alice".into(),
            cluster: "kube-1".into(),
        };
        let (client_side, server_side) = tokio::io::duplex(8192);
        let up = upstream.clone();
        let proxy =
            tokio::spawn(async move { serve_test_http(server_side, &up, Some(&ctx)).await });

        let mut client = client_side;
        client
            .write_all(
                b"POST /api/v1/namespaces/prod/pods/web-0/exec?command=sh HTTP/1.1\r\n\
                  Host: kube\r\nConnection: Upgrade\r\nUpgrade: SPDY/3.1\r\nContent-Length: 0\r\n\r\n",
            )
            .await?;
        // Drain the 101 and echoed head, then close to end the session.
        let _response = read_head(&mut client).await?;
        let _echoed = read_head(&mut client).await?;
        drop(client);
        proxy.await??;

        let start = log.search(Some("kube.exec".into()), 0).await?;
        assert_eq!(start.len(), 1, "one kube.exec start event");
        assert_eq!(
            start[0].fields.get("pod").map(String::as_str),
            Some("web-0")
        );
        let end = log.search(Some("kube.exec.end".into()), 0).await?;
        assert_eq!(end.len(), 1, "one kube.exec.end after the stream closed");
        Ok(())
    }

    #[tokio::test]
    async fn refused_upgrade_is_relayed_as_framed_response() -> TestResult {
        // A non-101 upgrade response (e.g. RBAC 403) is forwarded as an ordinary framed response and
        // the request/response loop continues to serve further requests.
        let upstream = forbidden_upstream().await?;
        let (client_side, server_side) = tokio::io::duplex(8192);
        let up = upstream.clone();
        let proxy = tokio::spawn(async move { serve_test_http(server_side, &up, None).await });

        let mut client = client_side;
        for _ in 0..2 {
            client
                .write_all(
                    b"POST /api/v1/namespaces/prod/pods/web-0/exec HTTP/1.1\r\n\
                      Host: kube\r\nConnection: Upgrade\r\nUpgrade: SPDY/3.1\r\nContent-Length: 0\r\n\r\n",
                )
                .await?;
            let (head, body) = read_message(&mut client)
                .await?
                .ok_or_else(|| std::io::Error::other("refused upgrade response ended early"))?;
            assert_eq!(status_code(&head), Some(403), "refusal relayed");
            assert_eq!(&body, b"denied", "refusal body relayed");
        }
        drop(client);
        proxy.await??;
        Ok(())
    }
    #[tokio::test]
    async fn guarded_transport_upgrade_closes_on_second_replica_revocation() -> TestResult {
        exercise_guarded_upgrade(UpgradeRevocation::Lock).await
    }

    #[tokio::test]
    async fn guarded_transport_upgrade_closes_before_account_deletion_succeeds() -> TestResult {
        exercise_guarded_upgrade(UpgradeRevocation::AccountDeletion).await
    }

    enum UpgradeRevocation {
        Lock,
        AccountDeletion,
    }

    async fn exercise_guarded_upgrade(revocation: UpgradeRevocation) -> TestResult {
        // Use a completed TLS handshake and require both live I/O owners to close before the
        // second replica can acknowledge the restrictive transition.
        let authorizer = Arc::new(
            crate::tests::authorizer(std::collections::BTreeMap::from([(
                "kube-dev".into(),
                vec!["developers".into()],
            )]))
            .await?,
        );
        let backend = authorizer.backend.clone();
        let second_locks = pw_locks::BackendLockStore::new(backend.clone()).await?;
        let audit: Arc<dyn pw_audit::Log> = Arc::new(pw_audit::BackendLog::new(backend.clone()));
        let runtime = Arc::new(pw_session::guard::SessionRuntime::new(backend.clone()));
        let transport = Arc::new(crate::tests::authenticated_transport().await?);

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let upstream_addr = format!("127.0.0.1:{}", listener.local_addr()?.port());
        let (upstream_closed, upstream_closed_rx) = tokio::sync::oneshot::channel();
        let upstream_task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await?;
            let _request = read_head(&mut socket)
                .await?
                .ok_or_else(|| std::io::Error::other("upgrade request ended early"))?;
            socket
                .write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\n\
                      Connection: Upgrade\r\nUpgrade: SPDY/3.1\r\n\r\n",
                )
                .await?;
            let mut buffer = [0u8; 1024];
            loop {
                match socket.read(&mut buffer).await? {
                    0 => break,
                    count => socket.write_all(&buffer[..count]).await?,
                }
            }
            let _ = upstream_closed.send(());
            pw_test_support::TestResult::Ok(())
        });

        let (client_side, server_side) = tokio::io::duplex(8192);
        let runtime_for_task = runtime.clone();
        let transport_for_task = transport.clone();
        let authorizer_for_task = authorizer.clone();
        let proxy = tokio::spawn(async move {
            crate::serve_kube_transport(
                server_side,
                &transport_for_task,
                authorizer_for_task,
                runtime_for_task.as_ref(),
                upstream_addr,
                None,
            )
            .await
        });

        let mut client = client_side;
        client
            .write_all(
                b"POST /api/v1/namespaces/prod/pods/web-0/exec?command=sh HTTP/1.1\r\n\
                  Host: kube\r\nConnection: Upgrade\r\nUpgrade: SPDY/3.1\r\n\
                  Content-Length: 0\r\n\r\n",
            )
            .await?;
        let response = read_head(&mut client)
            .await?
            .ok_or_else(|| std::io::Error::other("upgrade response ended early"))?;
        assert_eq!(status_code(&response), Some(101));
        client.write_all(b"live frame").await?;
        let mut echoed = [0u8; 10];
        client.read_exact(&mut echoed).await?;
        assert_eq!(&echoed, b"live frame");

        let locking = tokio::spawn(async move {
            match revocation {
                UpgradeRevocation::AccountDeletion => {
                    pw_adminops::accounts::AccountLifecycle::new(backend, audit, None)?
                        .deactivate(
                            pw_adminops::accounts::AccountDeactivation::DeleteScim("alice"),
                            "operator",
                            "kube-account-deletion",
                            Vec::new(),
                        )
                        .await
                }
                UpgradeRevocation::Lock => second_locks
                    .create_audited(
                        pw_locks::Lock::new("alice", "incident"),
                        audit,
                        pw_audit::AuditIntent::new(
                            pw_audit::AuditEvent::new("lock.created")
                                .for_operation("kube-upgrade-revocation", "commit"),
                            Vec::new(),
                            None,
                        ),
                    )
                    .await
                    .map(|_| ()),
            }
        });

        let mut closed = [0u8; 1];
        assert_eq!(
            tokio::time::timeout(std::time::Duration::from_secs(5), client.read(&mut closed))
                .await??,
            0,
            "revocation closes client live I/O"
        );
        tokio::time::timeout(std::time::Duration::from_secs(5), upstream_closed_rx).await??;
        tokio::time::timeout(std::time::Duration::from_secs(5), locking).await???;
        drop(client);
        assert!(proxy.await?.is_err());
        assert!(upstream_task.await?.is_ok());
        runtime.shutdown().await?;
        Ok(())
    }
}
